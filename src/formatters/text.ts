import type { ScanReport } from "../types.js";

export function formatTextReport(report: ScanReport): string {
  const out: string[] = [];
  out.push(`Vigil v${report.version} Security Audit`);
  out.push(`Target: ${report.scannedPath}`);
  out.push(`Files scanned: ${report.filesScanned} in ${report.durationMs} ms`);
  out.push(
    `Summary: ${report.countsBySeverity.critical} critical, ${report.countsBySeverity.high} high, ${report.countsBySeverity.medium} medium, ${report.countsBySeverity.low} low (${report.needsReviewCount} needs-review, ${report.ignoredCount} ignored)`
  );

  for (const w of report.warnings) {
    out.push(`Warning [${w.code}]: ${w.message}`);
  }

  if (report.findings.length === 0) {
    out.push("\nNo findings detected.");
    return out.join("\n");
  }

  out.push("");
  for (const f of report.findings) {
    const reviewTag = f.needsReview ? " [NEEDS REVIEW]" : "";
    out.push(`[${f.severity.toUpperCase()}]${reviewTag} ${f.ruleId}: ${f.title}`);
    out.push(`  Location: ${f.file}:${f.line}`);
    out.push(`  Evidence: ${f.maskedEvidence}`);
    out.push(`  What is wrong: ${f.explanation}`);
    out.push(`  Why it matters: ${f.whyItMatters}`);
    out.push(`  Fix: ${f.fix.replace(/\n/g, "\n       ")}`);
    out.push("");
  }

  return out.join("\n");
}
