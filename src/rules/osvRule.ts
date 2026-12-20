import type { Finding, ScannedFile, ScanWarning, Severity } from "../types.js";
import { createFinding } from "./helpers.js";

export interface PackageDependency {
  name: string;
  version: string;
  sourceFile: string;
  line: number;
}

interface OsvBatchResponse {
  results?: Array<{
    vulns?: Array<{ id: string; modified?: string }>;
    next_page_token?: string;
  }>;
}

interface OsvVulnDetail {
  id: string;
  summary?: string;
  aliases?: string[];
  database_specific?: { severity?: string };
  severity?: Array<{ type: string; score: string }>;
  affected?: Array<{
    ranges?: Array<{ events?: Array<{ fixed?: string }> }>;
  }>;
}

function cleanVersion(raw: string): string | null {
  const cleaned = raw.trim().replace(/^[~^>=<\s]+/, "");
  if (!/^\d+\.\d+\.\d+/.test(cleaned)) return null;
  return cleaned;
}

export function extractDependencies(files: ScannedFile[]): PackageDependency[] {
  const deps = new Map<string, PackageDependency>();

  // 1. Prefer package-lock.json exact resolved versions
  const pkgLock = files.find((f) => f.relPath === "package-lock.json" || f.relPath.endsWith("/package-lock.json"));
  if (pkgLock) {
    try {
      const parsed = JSON.parse(pkgLock.content) as {
        packages?: Record<string, { version?: string }>;
        dependencies?: Record<string, { version?: string }>;
      };
      if (parsed.packages) {
        for (const [pkgPath, info] of Object.entries(parsed.packages)) {
          if (!pkgPath.includes("node_modules/") || !info.version) continue;
          const name = pkgPath.split("node_modules/").pop()!;
          const ver = cleanVersion(info.version);
          if (name && ver) {
            deps.set(`${name}@${ver}`, { name, version: ver, sourceFile: pkgLock.relPath, line: 1 });
          }
        }
      } else if (parsed.dependencies) {
        for (const [name, info] of Object.entries(parsed.dependencies)) {
          const ver = info.version ? cleanVersion(info.version) : null;
          if (ver) {
            deps.set(`${name}@${ver}`, { name, version: ver, sourceFile: pkgLock.relPath, line: 1 });
          }
        }
      }
    } catch {
      // Fall through to package.json
    }
  }

  // 2. Fallback to package.json dependencies when no lockfile entries were extracted
  if (deps.size === 0) {
    const pkgJson = files.find((f) => f.relPath === "package.json" || f.relPath.endsWith("/package.json"));
    if (pkgJson) {
      try {
        const parsed = JSON.parse(pkgJson.content) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
        };
        const merged = { ...(parsed.dependencies ?? {}), ...(parsed.devDependencies ?? {}) };
        for (const [name, rawVer] of Object.entries(merged)) {
          const ver = cleanVersion(rawVer);
          if (!ver) continue;
          const lineIdx = pkgJson.lines.findIndex((l) => l.includes(`"${name}"`));
          deps.set(`${name}@${ver}`, {
            name,
            version: ver,
            sourceFile: pkgJson.relPath,
            line: lineIdx >= 0 ? lineIdx + 1 : 1
          });
        }
      } catch {
        // Ignore invalid package.json
      }
    }
  }

  return Array.from(deps.values());
}

function mapOsvSeverity(detail: OsvVulnDetail): Severity {
  const dbSev = (detail.database_specific?.severity ?? "").toUpperCase();
  if (dbSev === "CRITICAL") return "critical";
  if (dbSev === "HIGH") return "high";
  if (dbSev === "MODERATE" || dbSev === "MEDIUM") return "medium";
  if (dbSev === "LOW") return "low";
  return "high";
}

function extractFixedVersion(detail: OsvVulnDetail): string | null {
  for (const aff of detail.affected ?? []) {
    for (const rng of aff.ranges ?? []) {
      for (const ev of rng.events ?? []) {
        if (ev.fixed) return ev.fixed;
      }
    }
  }
  return null;
}

/**
 * R11 & FR6: Queries OSV.dev sending ONLY npm package name and version.
 * Skipped cleanly when offline=true; surfaces an explicit warning if OSV is unreachable.
 */
export async function runOsvRule(
  files: ScannedFile[],
  options: { offline?: boolean; fetcher?: typeof fetch }
): Promise<{ findings: Finding[]; warnings: ScanWarning[] }> {
  if (options.offline) {
    return {
      findings: [],
      warnings: [{ code: "R11_OFFLINE_SKIPPED", message: "R11 dependency CVE check skipped (--offline flag active)." }]
    };
  }

  const deps = extractDependencies(files);
  if (deps.length === 0) {
    return { findings: [], warnings: [] };
  }

  const fetchImpl = options.fetcher ?? fetch;
  const findings: Finding[] = [];
  const warnings: ScanWarning[] = [];

  try {
    // Only package name, ecosystem, and version are sent (FR6)
    const queries = deps.map((d) => ({
      package: { ecosystem: "npm", name: d.name },
      version: d.version
    }));

    const batchRes = await fetchImpl("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ queries })
    });

    if (!batchRes.ok) {
      warnings.push({
        code: "R11_OSV_HTTP_ERROR",
        message: `OSV.dev returned HTTP ${batchRes.status}; dependency CVE results could not be verified.`
      });
      return { findings, warnings };
    }

    const batchJson = (await batchRes.json()) as OsvBatchResponse;
    const results = batchJson.results ?? [];

    const vulnIds = new Set<string>();
    const matches: Array<{ dep: PackageDependency; vulnId: string }> = [];

    for (let i = 0; i < deps.length; i++) {
      const dep = deps[i]!;
      const item = results[i];
      for (const v of item?.vulns ?? []) {
        vulnIds.add(v.id);
        matches.push({ dep, vulnId: v.id });
      }
    }

    // Hydrate unique vulnerability details
    const details = new Map<string, OsvVulnDetail>();
    for (const id of vulnIds) {
      try {
        const res = await fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
        if (res.ok) {
          details.set(id, (await res.json()) as OsvVulnDetail);
        }
      } catch {
        // Use minimal metadata if single detail fetch fails
      }
    }

    for (const { dep, vulnId } of matches) {
      const detail = details.get(vulnId) ?? { id: vulnId };
      const cveAlias = detail.aliases?.find((a) => a.startsWith("CVE-"));
      const label = cveAlias ? `${cveAlias} (${vulnId})` : vulnId;
      const fixed = extractFixedVersion(detail);

      findings.push(
        createFinding({
          ruleId: "R11",
          file: dep.sourceFile,
          line: dep.line,
          rawLine: `"${dep.name}": "${dep.version}"`,
          severityOverride: mapOsvSeverity(detail),
          explanationOverride: `${dep.name}@${dep.version} matches ${label}: ${detail.summary ?? "Known vulnerability reported in OSV.dev."}`,
          fixOverride: fixed
            ? `Upgrade ${dep.name} to >= ${fixed}: npm install ${dep.name}@^${fixed}`
            : `Check https://osv.dev/vulnerability/${vulnId} and upgrade ${dep.name} to a patched release.`
        })
      );
    }
  } catch (err) {
    warnings.push({
      code: "R11_OSV_UNREACHABLE",
      message: `OSV.dev could not be reached (${err instanceof Error ? err.message : "network error"}). Run without network restrictions or pass --offline.`
    });
  }

  return { findings, warnings };
}
