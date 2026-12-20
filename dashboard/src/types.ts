export type Severity = "critical" | "high" | "medium" | "low";

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  needsReview: boolean;
  file: string;
  line: number;
  explanation: string;
  whyItMatters: string;
  fix: string;
  maskedEvidence: string;
  fingerprint: string;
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
  warnings: Array<{ code: string; message: string }>;
  countsBySeverity: Record<Severity, number>;
  needsReviewCount: number;
}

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

export interface IgnoreEntry {
  ruleId: string;
  pathPattern: string;
  reason: string;
  line: number;
}
