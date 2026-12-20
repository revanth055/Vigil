import path from "node:path";
import { performance } from "node:perf_hooks";
import { SEVERITY_RANK, type Finding, type ScanOptions, type ScanReport, type Severity } from "./types.js";
import { walkRepository } from "./walker.js";
import { isFindingIgnored, loadVigilIgnoreFile } from "./ignore.js";
import { runSqlRules } from "./rules/sqlRules.js";
import { runSecretRules } from "./rules/secretRules.js";
import { runCodeRules } from "./rules/codeRules.js";
import { runConfigRules } from "./rules/configRules.js";
import { runOsvRule } from "./rules/osvRule.js";

export const VIGIL_VERSION = "0.1.0";

export function exceedsThreshold(findings: Finding[], threshold: Severity | "none"): boolean {
  if (threshold === "none") return false;
  const minRank = SEVERITY_RANK[threshold];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= minRank);
}

export async function scanRepository(options: ScanOptions): Promise<ScanReport> {
  const start = performance.now();
  const absTarget = path.resolve(options.targetPath);
  const files = walkRepository(absTarget);

  const ignorePath = options.ignoreFilePath ?? path.join(absTarget, ".vigilignore");
  const ignoreEntries = loadVigilIgnoreFile(ignorePath);

  const rawFindings: Finding[] = [
    ...runSqlRules(files),
    ...runSecretRules(files),
    ...runCodeRules(files),
    ...runConfigRules(files)
  ];

  const osv = await runOsvRule(files, {
    offline: options.offline,
    fetcher: options.osvFetcher
  });
  rawFindings.push(...osv.findings);

  const activeFindings: Finding[] = [];
  let ignoredCount = 0;

  for (const f of rawFindings) {
    if (isFindingIgnored(f.ruleId, f.file, ignoreEntries)) {
      ignoredCount++;
    } else {
      activeFindings.push(f);
    }
  }

  activeFindings.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    const fileDiff = a.file.localeCompare(b.file);
    if (fileDiff !== 0) return fileDiff;
    return a.line - b.line;
  });

  const countsBySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0
  };
  let needsReviewCount = 0;
  for (const f of activeFindings) {
    countsBySeverity[f.severity]++;
    if (f.needsReview) needsReviewCount++;
  }

  const durationMs = Number((performance.now() - start).toFixed(2));

  return {
    tool: "vigil",
    version: VIGIL_VERSION,
    scannedPath: absTarget,
    scannedAt: new Date().toISOString(),
    durationMs,
    filesScanned: files.length,
    findings: activeFindings,
    ignoredCount,
    warnings: osv.warnings,
    countsBySeverity,
    needsReviewCount
  };
}
