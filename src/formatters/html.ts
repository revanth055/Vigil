import type { ScanReport } from "../types.js";

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/**
 * Generates a single self-contained static HTML report with zero external scripts.
 */
export function formatHtmlReport(report: ScanReport): string {
  const rows = report.findings
    .map(
      (f) => `
      <article class="finding" data-severity="${escapeHtml(f.severity)}" data-review="${f.needsReview ? "true" : "false"}">
        <div class="finding-head">
          <div>
            <span class="badge sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
            ${f.needsReview ? '<span class="badge rev">needs-review</span>' : ""}
            <strong class="rule-id">${escapeHtml(f.ruleId)}</strong>
            <span class="title">${escapeHtml(f.title)}</span>
          </div>
          <code class="loc">${escapeHtml(f.file)}:${f.line}</code>
        </div>
        <p class="desc"><strong>What is wrong:</strong> ${escapeHtml(f.explanation)}</p>
        <p class="desc"><strong>Why it matters:</strong> ${escapeHtml(f.whyItMatters)}</p>
        <div class="label">Masked evidence</div>
        <pre class="code">${escapeHtml(f.maskedEvidence)}</pre>
        <div class="label">Suggested fix</div>
        <pre class="code">${escapeHtml(f.fix)}</pre>
      </article>`
    )
    .join("\n");

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Vigil Security Audit Report</title>
<style>
  :root {
    --bg: #fafafa;
    --surface: #ffffff;
    --ink: #141413;
    --muted: #52524e;
    --line: #e5e5e0;
    --crit: #9b1c1c;
    --crit-bg: #fdf2f2;
    --high: #92400e;
    --high-bg: #fffbeb;
    --med: #1e40af;
    --med-bg: #eff6ff;
    --low: #3f3f46;
    --low-bg: #f4f4f5;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: var(--bg); color: var(--ink); font-size: 14px; line-height: 1.5; }
  .wrap { max-width: 1040px; margin: 0 auto; padding: 28px 20px 64px; }
  h1 { margin: 0 0 6px; font-size: 22px; }
  .meta { color: var(--muted); font-size: 13px; margin-bottom: 18px; }
  .bar { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 18px; }
  .btn { padding: 7px 12px; border-radius: 12px; border: 1px solid #c7c7be; background: var(--surface); font-size: 13px; font-weight: 600; cursor: pointer; }
  .btn.active { background: var(--ink); color: #ffffff; border-color: var(--ink); }
  .finding { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 16px; margin-bottom: 12px; }
  .finding-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 10px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 11px; font-weight: 600; text-transform: uppercase; margin-right: 6px; }
  .sev-critical { background: var(--crit-bg); color: var(--crit); }
  .sev-high { background: var(--high-bg); color: var(--high); }
  .sev-medium { background: var(--med-bg); color: var(--med); }
  .sev-low { background: var(--low-bg); color: var(--low); }
  .rev { background: var(--high-bg); color: var(--high); border: 1px solid #fcd34d; }
  .rule-id { font-family: ui-monospace, monospace; margin-right: 6px; }
  .loc { font-family: ui-monospace, monospace; font-size: 12px; color: var(--muted); }
  .desc { margin: 6px 0; font-size: 13.5px; }
  .label { font-size: 11.5px; font-weight: 600; color: var(--muted); margin: 10px 0 4px; text-transform: uppercase; letter-spacing: 0.04em; }
  .code { margin: 0; padding: 10px 12px; background: #171715; color: #e8e6dc; border-radius: 8px; font-family: ui-monospace, monospace; font-size: 12px; overflow-x: auto; white-space: pre-wrap; }
</style>
</head>
<body>
  <div class="wrap">
    <h1>Vigil Security Audit Report</h1>
    <div class="meta">
      Scanned ${report.filesScanned} files in ${report.durationMs} ms at ${escapeHtml(report.scannedAt)} |
      ${report.countsBySeverity.critical} critical, ${report.countsBySeverity.high} high, ${report.countsBySeverity.medium} medium, ${report.countsBySeverity.low} low (${report.needsReviewCount} needs-review, ${report.ignoredCount} ignored)
    </div>
    <div class="bar">
      <button class="btn active" onclick="filterSev('all', this)">All (${report.findings.length})</button>
      <button class="btn" onclick="filterSev('critical', this)">Critical (${report.countsBySeverity.critical})</button>
      <button class="btn" onclick="filterSev('high', this)">High (${report.countsBySeverity.high})</button>
      <button class="btn" onclick="filterSev('medium', this)">Medium (${report.countsBySeverity.medium})</button>
      <button class="btn" onclick="filterSev('review', this)">Needs Review (${report.needsReviewCount})</button>
    </div>
    <div id="list">
      ${rows || "<p>No findings detected.</p>"}
    </div>
  </div>
  <script>
    function filterSev(mode, btn) {
      document.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.finding').forEach(el => {
        if (mode === 'all') el.style.display = '';
        else if (mode === 'review') el.style.display = el.dataset.review === 'true' ? '' : 'none';
        else el.style.display = el.dataset.severity === mode ? '' : 'none';
      });
    }
  </script>
</body>
</html>`;
}
