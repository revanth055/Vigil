import type { Finding, Severity } from "../types.js";
import { RULE_REGISTRY } from "./registry.js";
import { computeFindingFingerprint, sanitizeEvidenceLine } from "../masking.js";

export function createFinding(params: {
  ruleId: string;
  file: string;
  line: number;
  column?: number;
  rawLine: string;
  explicitSecrets?: string[];
  severityOverride?: Severity;
  explanationOverride?: string;
  fixOverride?: string;
}): Finding {
  const rule = RULE_REGISTRY[params.ruleId];
  if (!rule) {
    throw new Error(`Unknown Vigil rule ID: ${params.ruleId}`);
  }

  const maskedEvidence = sanitizeEvidenceLine(params.rawLine, params.explicitSecrets ?? []);
  const fingerprint = computeFindingFingerprint(rule.id, params.file, maskedEvidence);

  return {
    ruleId: rule.id,
    title: rule.title,
    severity: params.severityOverride ?? rule.defaultSeverity,
    needsReview: rule.needsReview,
    file: params.file,
    line: params.line,
    column: params.column,
    explanation: params.explanationOverride ?? rule.summary,
    whyItMatters: rule.whyItMatters,
    fix: params.fixOverride ?? rule.fixGuidance,
    maskedEvidence,
    fingerprint
  };
}
