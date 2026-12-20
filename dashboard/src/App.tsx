import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { Copy, Check, Search, Download } from "lucide-react";
import type { Finding, IgnoreEntry, RuleDefinition, ScanReport, Severity } from "./types";
import { PREVIEW_REPORT, PREVIEW_RULES } from "./data/previewData";
import { GlassButton } from "./glass/GlassButton";
import { GlassLens, GlassSurface } from "./glass/GlassSurface";

type NavId = "findings" | "rules" | "ignore" | "sarif";
type SevFilter = "all" | "critical" | "high" | "medium" | "low" | "review";

const SEV_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low"
};

/* Short wording for warnings the scanner is known to send; anything else shows its own message. */
const WARNING_SHORT: Record<string, string> = {
  R11_OFFLINE_SKIPPED: "CVE check skipped (offline)"
};

const MIN_SCAN_FEEDBACK_MS = 350;

const WORKFLOW_SNIPPET = `name: Vigil Security Check
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "24"
      - run: npx tsx src/cli.ts scan . --format sarif --out vigil.sarif --fail-on high
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: vigil.sarif
          category: vigil`;

/* Identifiers such as NEXT_PUBLIC_, sb_publishable_* or headers() read better as inline code. */
const IDENT_RE = /(\b[A-Z][A-Z0-9]*_[A-Z0-9_*]*|\bsb_[a-z_*]+|\b[\w.]+\(\))/g;

function Prose({ text }: { text: string }) {
  const parts = text.split(IDENT_RE);
  return <>{parts.map((p, i) => (i % 2 === 1 ? <code key={i}>{p}</code> : p))}</>;
}

const SQL_START = /^(ALTER|CREATE|SELECT|INSERT|UPDATE|DELETE|DROP|GRANT) [A-Z]/;

/* Fix guidance arrives in three shapes: a sentence, a code snippet, or "Sentence:\ncode". */
function splitFix(fix: string): { intro: string | null; code: string | null } {
  const nl = fix.indexOf("\n");
  if (nl !== -1 && fix.slice(0, nl).trimEnd().endsWith(":")) {
    return { intro: fix.slice(0, nl).trim(), code: fix.slice(nl + 1) };
  }
  if (SQL_START.test(fix)) return { intro: null, code: fix };
  return { intro: fix, code: null };
}

function shortPath(p: string) {
  const parts = p.split(/[\\/]/).filter(Boolean);
  return parts.slice(-2).join("/") || p;
}

/* Paths break only after a slash, and the line number stays attached to the file name. */
function Loc({ file, line }: { file: string; line: number }) {
  const parts = file.split("/");
  return (
    <>
      {parts.map((part, i) =>
        i < parts.length - 1 ? (
          <span key={i}>
            {part}/<wbr />
          </span>
        ) : (
          <span key={i} className="nowrap">
            {part}:{line}
          </span>
        )
      )}
    </>
  );
}

/* Each digit is a reel of 0-9 that rolls to its value, so a new scan result reads as a change. */
function Digits({ value }: { value: number }) {
  const [shown, setShown] = useState<number | null>(null);
  useEffect(() => {
    const id = requestAnimationFrame(() => setShown(value));
    return () => cancelAnimationFrame(id);
  }, [value]);
  const target = String(value);
  // The reel glyphs come from CSS, so the element's text (copy, screen readers, tests) is just the number.
  return (
    <span className="digits">
      <span className="sr-only">{target}</span>
      {target.split("").map((ch, i) => {
        const n = shown === null ? 0 : Number(ch);
        return (
          <span className="digit" key={target.length - i} aria-hidden="true">
            <span className="reel" style={{ transform: `translateY(${-n * 10}%)` }} />
          </span>
        );
      })}
    </span>
  );
}

function Sev({ severity }: { severity: Severity }) {
  return (
    <span className={`sev sev-${severity}`}>
      <span className="sev-mark" aria-hidden="true" />
      {SEV_LABEL[severity]}
    </span>
  );
}

function SectionHead({ title, action }: { title: string; action?: ReactNode }) {
  return (
    <div className="section-head">
      <h3>{title}</h3>
      {action}
    </div>
  );
}

export function App() {
  const [nav, setNav] = useState<NavId>("findings");
  const [serverLive, setServerLive] = useState(false);
  const [scannerChecked, setScannerChecked] = useState(false);

  const [targetPath, setTargetPath] = useState("examples/vulnerable-app");
  const [offlineMode, setOfflineMode] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [scanSeq, setScanSeq] = useState(0);

  const [report, setReport] = useState<ScanReport>(PREVIEW_REPORT);
  const [sarifObj, setSarifObj] = useState<unknown>(null);
  const [htmlReport, setHtmlReport] = useState<string>("");
  const [rules, setRules] = useState<RuleDefinition[]>(PREVIEW_RULES);

  const [sevFilter, setSevFilter] = useState<SevFilter>("all");
  const [searchText, setSearchText] = useState("");
  const [selectedFp, setSelectedFp] = useState<string | null>(PREVIEW_REPORT.findings[0]?.fingerprint ?? null);

  const [ignoreDraft, setIgnoreDraft] = useState(
    "# Format: RULE_ID:path/or/glob # reason\nR07:app/api/orders/route.ts # Replace with real auth before launch"
  );
  const [ignoreEntries, setIgnoreEntries] = useState<IgnoreEntry[]>([]);
  const [ignoreMsg, setIgnoreMsg] = useState<{ ok: boolean; text: string } | null>(null);

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const runScan = useCallback(
    async (pathOverride?: string, offlineOverride?: boolean) => {
      const started = performance.now();
      setScanning(true);
      setErrorMsg(null);
      try {
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            targetPath: pathOverride ?? targetPath,
            offline: offlineOverride ?? offlineMode
          })
        });
        const json = (await res.json()) as {
          error?: string;
          report?: ScanReport;
          sarif?: unknown;
          html?: string;
          ignoreRaw?: string;
          ignoreEntries?: IgnoreEntry[];
        };
        if (!res.ok) {
          setErrorMsg(json.error ?? "Scan failed.");
          return;
        }
        setServerLive(true);
        if (json.report) {
          setReport(json.report);
          setSelectedFp(json.report.findings[0]?.fingerprint ?? null);
          setScanSeq((n) => n + 1);
        }
        if (json.sarif) setSarifObj(json.sarif);
        if (json.html) setHtmlReport(json.html);
        if (typeof json.ignoreRaw === "string" && json.ignoreRaw.trim()) {
          setIgnoreDraft(json.ignoreRaw);
        }
        if (Array.isArray(json.ignoreEntries)) {
          setIgnoreEntries(json.ignoreEntries);
        }
      } catch {
        setServerLive(false);
      } finally {
        // A local scan can finish in a few milliseconds; hold the progress state long enough to be seen.
        const wait = MIN_SCAN_FEEDBACK_MS - (performance.now() - started);
        if (wait > 0) await new Promise((r) => setTimeout(r, wait));
        setScanning(false);
        setScannerChecked(true);
      }
    },
    [targetPath, offlineMode]
  );

  useEffect(() => {
    fetch("/api/rules")
      .then((r) => (r.ok ? r.json() : null))
      .then((d) => {
        if (d?.rules) setRules(d.rules as RuleDefinition[]);
      })
      .catch(() => {});
    runScan("examples/vulnerable-app", true);
  }, []);

  const filteredFindings = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (sevFilter === "review" && !f.needsReview) return false;
      if (sevFilter !== "all" && sevFilter !== "review" && f.severity !== sevFilter) return false;
      if (q) {
        return (
          f.ruleId.toLowerCase().includes(q) ||
          f.title.toLowerCase().includes(q) ||
          f.file.toLowerCase().includes(q) ||
          f.explanation.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [report.findings, sevFilter, searchText]);

  const selectedFinding: Finding | null = useMemo(
    () => filteredFindings.find((f) => f.fingerprint === selectedFp) ?? filteredFindings[0] ?? null,
    [filteredFindings, selectedFp]
  );

  function copyText(key: string, text: string) {
    navigator.clipboard?.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1500);
  }

  function downloadFile(filename: string, content: string, mime: string) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function validateIgnoreDraft() {
    setIgnoreMsg(null);
    if (!serverLive) {
      setIgnoreMsg({ ok: false, text: "Start the local Vigil server (npm run server) to validate .vigilignore." });
      return;
    }
    try {
      const res = await fetch("/api/ignore/validate", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ content: ignoreDraft })
      });
      const json = (await res.json()) as { valid?: boolean; entries?: IgnoreEntry[]; error?: string };
      if (!res.ok) {
        setIgnoreMsg({ ok: false, text: json.error ?? "Invalid .vigilignore format." });
        return;
      }
      setIgnoreEntries(json.entries ?? []);
      setIgnoreMsg({ ok: true, text: `Valid .vigilignore syntax (${json.entries?.length ?? 0} active rules).` });
    } catch {
      setIgnoreMsg({ ok: false, text: "Validation request failed." });
    }
  }

  const copyButton = (key: string, text: string, label: string) => {
    const done = copiedKey === key;
    return (
      <GlassButton type="button" variant="quiet" className={`copy ${done ? "is-done" : ""}`} onClick={() => copyText(key, text)}>
        <span className="swap" aria-hidden="true">
          <Copy size={13} className="swap-a" />
          <Check size={13} className="swap-b" />
        </span>
        {done ? "Copied" : label}
      </GlassButton>
    );
  };

  const navItem = (id: NavId, label: string, count?: number) => (
    <button
      type="button"
      className={`nav-item ${nav === id ? "active" : ""}`}
      aria-current={nav === id ? "page" : undefined}
      onClick={() => setNav(id)}
    >
      {label}
      {count !== undefined && <span className="nav-count">{count}</span>}
    </button>
  );

  const tabs: Array<[SevFilter, string, number]> = [
    ["all", "All", report.findings.length],
    ["critical", "Critical", report.countsBySeverity.critical],
    ["high", "High", report.countsBySeverity.high],
    ["medium", "Medium", report.countsBySeverity.medium],
    ["review", "Needs review", report.needsReviewCount]
  ];

  const fix = selectedFinding ? splitFix(selectedFinding.fix) : null;
  const critical = report.countsBySeverity.critical;

  return (
    <div className="shell">
      <aside className="sidebar" aria-label="Primary navigation">
        <GlassSurface variant={3} radius={14} pad={16} />
        <div className="wordmark">Vigil</div>

        <nav className="nav">
          <GlassLens selector=".nav-item.active" watch={nav} radius={9} />
          {navItem("findings", "Findings", report.findings.length)}
          {navItem("rules", "Rules", rules.length)}
          {navItem("ignore", "Ignore file")}
          {navItem("sarif", "SARIF and CI")}
        </nav>

        <p className="sidebar-foot">Code stays on this machine. OSV only sees package names and versions.</p>
      </aside>

      <div className="main-col">
        <header className="topbar">
          <form
            className="scan-form"
            onSubmit={(e) => {
              e.preventDefault();
              runScan();
            }}
          >
            <input
              className="input input-path"
              value={targetPath}
              onChange={(e) => setTargetPath(e.target.value)}
              placeholder="Path to a local repository"
              aria-label="Target repository path"
            />
            <label className="check">
              <input type="checkbox" checked={offlineMode} onChange={(e) => setOfflineMode(e.target.checked)} />
              Offline
            </label>
            <GlassButton type="submit" variant="primary" className={scanning ? "is-busy" : ""} disabled={scanning}>
              {scanning ? "Scanning" : "Run scan"}
            </GlassButton>
          </form>

          <div className="topbar-actions">
            {htmlReport && (
              <GlassButton
                type="button"
                variant="quiet"
                onClick={() => downloadFile("vigil-report.html", htmlReport, "text/html")}
              >
                <Download size={13} aria-hidden="true" /> HTML
              </GlassButton>
            )}
            <GlassButton
              type="button"
              variant="quiet"
              onClick={() => downloadFile("vigil-report.json", JSON.stringify(report, null, 2), "application/json")}
            >
              <Download size={13} aria-hidden="true" /> JSON
            </GlassButton>
          </div>

          <div className={`progress ${scanning ? "on" : ""}`} aria-hidden="true" />
        </header>

        {scannerChecked && !serverLive && (
          <div className="banner" role="status">
            Sample data. Run <code>npm run server</code> to scan a real repository.
          </div>
        )}

        {errorMsg && (
          <div className="banner banner-error" role="alert">
            <span>{errorMsg}</span>
            <GlassButton type="button" variant="quiet" onClick={() => setErrorMsg(null)}>
              Dismiss
            </GlassButton>
          </div>
        )}

        <main className="body-wrap">
          {nav === "findings" && (
            <>
              <div className="page-head">
                <h1>
                  <Digits value={report.findings.length} /> findings
                  {critical > 0 && (
                    <span className="head-critical">
                      {" · "}
                      <Digits value={critical} /> critical
                    </span>
                  )}
                </h1>
                <p className="page-meta">
                  <span className="mono" title={report.scannedPath}>
                    {shortPath(report.scannedPath)}
                  </span>
                  <span className="sep">·</span>
                  {report.filesScanned} files
                  <span className="sep">·</span>
                  {report.durationMs} ms
                  {report.ignoredCount > 0 && (
                    <>
                      <span className="sep">·</span>
                      {report.ignoredCount} ignored
                    </>
                  )}
                  {report.warnings.map((w) => (
                    <span key={w.code} className="warn" title={w.message}>
                      <span className="sep">·</span>
                      {WARNING_SHORT[w.code] ?? w.message}
                    </span>
                  ))}
                </p>
              </div>

              <div className="filter-row">
                <div className="tabs" role="group" aria-label="Filter by severity">
                  <div className="tabs-inner">
                    <GlassSurface variant={2} radius={-1} pad={0} />
                    <GlassLens selector=".tab.active" watch={`${sevFilter}|${report.findings.length}`} />
                    {tabs.map(([key, label, n]) => (
                      <button
                        key={key}
                        type="button"
                        className={`tab ${sevFilter === key ? "active" : ""}`}
                        aria-pressed={sevFilter === key}
                        onClick={() => setSevFilter(key)}
                      >
                        {label} <span className="tab-n">{n}</span>
                      </button>
                    ))}
                  </div>
                </div>
                <label className="search">
                  <Search size={13} aria-hidden="true" />
                  <input
                    value={searchText}
                    onChange={(e) => setSearchText(e.target.value)}
                    placeholder="Search"
                    aria-label="Search findings"
                  />
                </label>
              </div>

              <div className="workspace">
                <section className="list-pane" aria-label="Findings">
                  <div className="list-head" aria-hidden="true">
                    <span>Severity</span>
                    <span>Rule</span>
                    <span>Finding</span>
                    <span>Location</span>
                  </div>

                  {filteredFindings.length === 0 ? (
                    <div className="empty">
                      <p>Nothing matches.</p>
                      <GlassButton
                        type="button"
                        variant="clear"
                        onClick={() => {
                          setSearchText("");
                          setSevFilter("all");
                        }}
                      >
                        Clear filters
                      </GlassButton>
                    </div>
                  ) : (
                    <ul className="rows" key={scanSeq}>
                      {filteredFindings.map((f, i) => {
                        const selected = selectedFinding?.fingerprint === f.fingerprint;
                        return (
                          <li key={`${f.fingerprint}-${f.line}`} style={{ ["--i" as string]: Math.min(i, 14) }}>
                            <button
                              type="button"
                              className={`row ${selected ? "selected" : ""}`}
                              aria-current={selected ? "true" : undefined}
                              onClick={() => setSelectedFp(f.fingerprint)}
                            >
                              <span className="row-sev">
                                <Sev severity={f.severity} />
                              </span>
                              <span className="row-rule mono">{f.ruleId}</span>
                              <span className="row-title">
                                {f.title}
                                {f.needsReview && <span className="review">Needs review</span>}
                              </span>
                              <span className="row-loc mono">
                                <Loc file={f.file} line={f.line} />
                              </span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </section>

                <aside className="detail-pane" aria-label="Finding details">
                  {selectedFinding && fix ? (
                    <article className="detail" key={selectedFinding.fingerprint}>
                      <div className="detail-meta">
                        <Sev severity={selectedFinding.severity} />
                        <span className="mono">{selectedFinding.ruleId}</span>
                        {selectedFinding.needsReview && <span className="review">Needs review</span>}
                      </div>
                      <h2>{selectedFinding.title}</h2>
                      <p className="detail-loc mono">
                        <Loc file={selectedFinding.file} line={selectedFinding.line} />
                      </p>
                      <p className="detail-lede">
                        <Prose text={selectedFinding.explanation} />
                      </p>

                      <SectionHead title="Why it matters" />
                      <p>
                        <Prose text={selectedFinding.whyItMatters} />
                      </p>

                      <SectionHead title="Evidence" />
                      <pre className="code">{selectedFinding.maskedEvidence}</pre>

                      <SectionHead title="Fix" action={copyButton("fix", selectedFinding.fix, "Copy")} />
                      {fix.intro && (
                        <p>
                          <Prose text={fix.intro} />
                        </p>
                      )}
                      {fix.code && <pre className="code">{fix.code}</pre>}
                    </article>
                  ) : (
                    <p className="detail-empty">Select a finding.</p>
                  )}
                </aside>
              </div>
            </>
          )}

          {nav === "rules" && (
            <>
              <div className="page-head">
                <h1>Rules</h1>
                <p className="page-meta">{rules.length} checks, with the files each reads and what it can't see.</p>
              </div>
              <div className="frame table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th style={{ width: 52 }}>ID</th>
                      <th style={{ width: 104 }}>Severity</th>
                      <th>Check</th>
                      <th style={{ width: 220 }}>Reads</th>
                      <th style={{ width: 200 }}>Versions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rules.map((r) => (
                      <tr key={r.id}>
                        <td className="mono strong">{r.id}</td>
                        <td>
                          <Sev severity={r.defaultSeverity} />
                          {r.needsReview && <div className="review review-block">Needs review</div>}
                        </td>
                        <td>
                          <div className="strong">{r.title}</div>
                          <div className="muted small">Limit: {r.knownLimits}</div>
                        </td>
                        <td className="mono muted small">{r.sourceScanned}</td>
                        <td className="muted small">{r.pinnedVersions}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {nav === "ignore" && (
            <>
              <div className="page-head">
                <h1>Ignore file</h1>
                <p className="page-meta">
                  <code>RULE_ID:path/or/glob # reason</code>, one per line. A reason is required.
                </p>
              </div>
              <textarea
                className="editor"
                value={ignoreDraft}
                onChange={(e) => setIgnoreDraft(e.target.value)}
                aria-label=".vigilignore file contents"
                spellCheck={false}
              />
              <div className="form-actions">
                <GlassButton type="button" variant="primary" onClick={validateIgnoreDraft}>
                  Validate
                </GlassButton>
                {ignoreMsg && (
                  <span className={ignoreMsg.ok ? "msg-ok" : "msg-error"} role="status">
                    {ignoreMsg.text}
                  </span>
                )}
              </div>

              {ignoreEntries.length > 0 && (
                <div className="frame table-wrap">
                  <table className="table">
                    <thead>
                      <tr>
                        <th>Rule</th>
                        <th>Path pattern</th>
                        <th>Reason</th>
                      </tr>
                    </thead>
                    <tbody>
                      {ignoreEntries.map((e) => (
                        <tr key={`${e.line}-${e.ruleId}`}>
                          <td className="mono strong">{e.ruleId}</td>
                          <td className="mono">{e.pathPattern}</td>
                          <td>{e.reason}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}

          {nav === "sarif" && (
            <>
              <div className="page-head">
                <h1>SARIF and CI</h1>
                <p className="page-meta">Upload to GitHub code scanning. The build fails on high or critical.</p>
              </div>

              <section className="block">
                <SectionHead title=".github/workflows/vigil.yml" action={copyButton("wf", WORKFLOW_SNIPPET, "Copy")} />
                <pre className="code">{WORKFLOW_SNIPPET}</pre>
              </section>

              <section className="block">
                <SectionHead
                  title="vigil-results.sarif"
                  action={
                    <GlassButton
                      type="button"
                      variant="quiet"
                      disabled={!sarifObj}
                      onClick={() =>
                        downloadFile("vigil-results.sarif", JSON.stringify(sarifObj, null, 2), "application/sarif+json")
                      }
                    >
                      <Download size={13} aria-hidden="true" /> Download
                    </GlassButton>
                  }
                />
                <pre className="code code-tall">
                  {sarifObj ? JSON.stringify(sarifObj, null, 2) : "Run a scan with the local server to generate SARIF."}
                </pre>
              </section>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
