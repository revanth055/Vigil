export type Severity = "critical" | "high" | "medium" | "low";

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1
};

export interface RuleDefinition {
  id: string;
  title: string;
  defaultSeverity: Severity;
  needsReview: boolean;
  sourceScanned: string;
  summary: string;
  whyItMatters: string;
  fixGuidance: string;
  pinnedVersions: string;
  knownLimits: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  needsReview: boolean;
  file: string; // POSIX relative path from scan root
  line: number;
  column?: number;
  explanation: string;
  whyItMatters: string;
  fix: string;
  maskedEvidence: string;
  fingerprint: string;
}

export interface IgnoreEntry {
  ruleId: string; // e.g. "R07" or "*"
  pathPattern: string;
  reason: string;
  line: number;
}

export interface ScannedFile {
  relPath: string; // POSIX relative path
  absPath: string;
  content: string;
  lines: string[];
}

export interface ScanOptions {
  targetPath: string;
  offline?: boolean;
  failOn?: Severity | "none";
  ignoreFilePath?: string;
  osvFetcher?: typeof fetch;
}

export interface ScanWarning {
  code: string;
  message: string;
}

export interface ScanReport {
  tool: "vigil";
  version: string;
  scannedPath: string;
  scannedAt: string;
  durationMs: number;
  filesScanned: number;
  findings: Finding[];
  ignoredCount: number;
  warnings: ScanWarning[];
  countsBySeverity: Record<Severity, number>;
  needsReviewCount: number;
}
