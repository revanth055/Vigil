import { createHash } from "node:crypto";

/**
 * FR7: Masks secret values showing only the first 4 and last 2 characters.
 * Short values (< 10 chars) are fully masked so most of the secret is never exposed.
 */
export function maskSecret(secret: string): string {
  const trimmed = secret.trim();
  if (trimmed.length < 10) {
    return "****";
  }
  return `${trimmed.slice(0, 4)}...${trimmed.slice(-2)}`;
}

const SENSITIVE_PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g,
  /(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{16,}/g,
  /ghp_[0-9a-zA-Z]{24,}/g,
  /github_pat_[0-9a-zA-Z_]{30,}/g,
  /sb_secret_[0-9a-zA-Z_-]{16,}/g,
  /sk-proj-[0-9a-zA-Z_-]{20,}/g,
  /sk-ant-[0-9a-zA-Z_-]{20,}/g,
  /re_[0-9a-zA-Z_]{20,}/g,
  /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g
];

/**
 * Sanitizes a full evidence line so no raw credential can leak into any output format.
 */
export function sanitizeEvidenceLine(line: string, explicitSecrets: string[] = []): string {
  let out = line.trim();
  for (const secret of explicitSecrets) {
    if (secret && secret.length >= 6) {
      out = out.split(secret).join(maskSecret(secret));
    }
  }
  for (const pat of SENSITIVE_PATTERNS) {
    out = out.replace(pat, (match) => maskSecret(match));
  }
  if (out.length > 160) {
    return `${out.slice(0, 157)}...`;
  }
  return out;
}

/**
 * Generates a stable, secret-safe fingerprint for SARIF partialFingerprints.
 * Uses only the masked evidence line so raw secrets are never hashed or stored.
 */
export function computeFindingFingerprint(ruleId: string, relPath: string, maskedEvidence: string): string {
  return createHash("sha256")
    .update(`${ruleId}|${relPath}|${maskedEvidence}`, "utf8")
    .digest("hex")
    .slice(0, 32);
}
