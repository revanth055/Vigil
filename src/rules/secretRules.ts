import type { Finding, ScannedFile } from "../types.js";
import { createFinding } from "./helpers.js";
import { maskSecret } from "../masking.js";

const CLIENT_FILE_RX = /(?:^|\/)(?:src|app|pages|components|client)\/.*\.(?:ts|tsx|js|jsx|mjs)$/;
const SERVER_ONLY_PATH_RX = /(?:^|\/)(?:api|server)\/|route\.(?:ts|js)$/;

const JWT_RX = /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g;

const PROVIDER_SECRET_PATTERNS: Array<{ provider: string; regex: RegExp }> = [
  { provider: "AWS Access Key ID", regex: /\b(AKIA[0-9A-Z]{16})\b/g },
  { provider: "Stripe Live Secret Key", regex: /\b((?:sk|rk)_live_[0-9a-zA-Z]{16,})\b/g },
  { provider: "GitHub Personal Access Token", regex: /\b(ghp_[0-9a-zA-Z]{24,})\b/g },
  { provider: "GitHub Fine-Grained Token", regex: /\b(github_pat_[0-9a-zA-Z_]{30,})\b/g },
  { provider: "Supabase Secret Key", regex: /\b(sb_secret_[0-9a-zA-Z_-]{16,})\b/g },
  { provider: "OpenAI Project API Key", regex: /\b(sk-proj-[0-9a-zA-Z_-]{20,})\b/g },
  { provider: "Anthropic API Key", regex: /\b(sk-ant-[0-9a-zA-Z_-]{20,})\b/g },
  { provider: "Resend API Key", regex: /\b(re_[0-9a-zA-Z_]{20,})\b/g }
];

const PUBLIC_ENV_SECRET_RX = /^\s*((?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|DATABASE_URL|DB_PASSWORD|API_KEY|AUTH_TOKEN|ACCESS_KEY|SIGNING_KEY)[A-Z0-9_]*)\s*=\s*(.+)$/;
const PUBLIC_SAFE_EXCEPTIONS_RX = /(?:PUBLISHABLE|ANON|PUBLIC_KEY|STRIPE_PUBLISHABLE|POSTHOG_KEY)/i;

const ENTROPY_ASSIGN_RX = /\b([a-zA-Z_][a-zA-Z0-9_]{2,40})\s*(?:=|:)\s*["']([^"'\s]{20,120})["']/g;
const SECRET_VAR_HINT_RX = /(?:secret|token|apikey|api_key|password|passwd|private_key|auth_key|signing_key|master_key)/i;
const SAFE_VAR_SUFFIX_RX = /(?:_id|_url|_uri|_public|_publishable|_hash|_sha|placeholder|example)$/i;
const PLACEHOLDER_VALUE_RX = /(?:example|changeme|replace|your_|dummy|placeholder|xxxxxxxx|00000000|12345678)/i;

function isClientCodeFile(file: ScannedFile): boolean {
  if (/^\s*["']use client["']/.test(file.content)) return true;
  if (/^\s*["']use server["']/.test(file.content)) return false;
  if (SERVER_ONLY_PATH_RX.test(file.relPath)) return false;
  return CLIENT_FILE_RX.test(file.relPath);
}

function decodeJwtRole(jwt: string): string | null {
  try {
    const parts = jwt.split(".");
    if (parts.length !== 3) return null;
    const payloadJson = Buffer.from(parts[1]!, "base64url").toString("utf8");
    const parsed = JSON.parse(payloadJson) as { role?: unknown };
    return typeof parsed.role === "string" ? parsed.role : null;
  } catch {
    return null;
  }
}

export function shannonEntropy(input: string): number {
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / input.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function runSecretRules(files: ScannedFile[]): Finding[] {
  const findings: Finding[] = [];

  for (const file of files) {
    const isEnvFile = /(?:^|\/)\.env(?:\..+)?$/.test(file.relPath);
    const isLockfile = /(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lock)$/.test(file.relPath);
    const isClient = isClientCodeFile(file);

    for (let i = 0; i < file.lines.length; i++) {
      const lineText = file.lines[i]!;
      const lineNum = i + 1;
      const foundSecretsOnLine = new Set<string>();

      // R04: Secret-looking env var prefixed NEXT_PUBLIC_ or VITE_
      if (isEnvFile) {
        const m = PUBLIC_ENV_SECRET_RX.exec(lineText);
        if (m) {
          const varName = m[1]!;
          const rawVal = m[2]!.trim().replace(/^["']|["']$/g, "");
          if (!PUBLIC_SAFE_EXCEPTIONS_RX.test(varName) && rawVal.length > 0 && !rawVal.startsWith("pk_")) {
            foundSecretsOnLine.add(rawVal);
            findings.push(
              createFinding({
                ruleId: "R04",
                file: file.relPath,
                line: lineNum,
                rawLine: lineText,
                explicitSecrets: [rawVal],
                explanationOverride: `Environment variable ${varName} is prefixed for browser exposure (${maskSecret(rawVal)}).`
              })
            );
          }
        }
      }

      // R03: Service-role or secret key string in client-side code
      if (isClient) {
        if (/SUPABASE_SERVICE_ROLE_KEY|SUPABASE_SECRET_KEY/.test(lineText)) {
          findings.push(
            createFinding({
              ruleId: "R03",
              file: file.relPath,
              line: lineNum,
              rawLine: lineText,
              explanationOverride: "Client-side code references a Supabase service-role or secret key environment variable."
            })
          );
        }

        if (/\bsb_secret_[0-9a-zA-Z_-]{16,}\b/.test(lineText)) {
          const secretMatch = lineText.match(/\bsb_secret_[0-9a-zA-Z_-]{16,}\b/)!;
          foundSecretsOnLine.add(secretMatch[0]);
          findings.push(
            createFinding({
              ruleId: "R03",
              file: file.relPath,
              line: lineNum,
              rawLine: lineText,
              explicitSecrets: [secretMatch[0]],
              explanationOverride: `Supabase secret key (${maskSecret(secretMatch[0])}) is embedded directly in client-side code.`
            })
          );
        }

        JWT_RX.lastIndex = 0;
        let jm: RegExpExecArray | null;
        while ((jm = JWT_RX.exec(lineText)) !== null) {
          const jwt = jm[1]!;
          const role = decodeJwtRole(jwt);
          if (role === "service_role") {
            foundSecretsOnLine.add(jwt);
            findings.push(
              createFinding({
                ruleId: "R03",
                file: file.relPath,
                line: lineNum,
                rawLine: lineText,
                explicitSecrets: [jwt],
                explanationOverride: `Decoded JWT in client-side code carries role="service_role" (${maskSecret(jwt)}), which bypasses RLS.`
              })
            );
          }
        }
      }

      // R05: Hardcoded credentials matching known provider formats
      if (!isLockfile) {
        for (const { provider, regex } of PROVIDER_SECRET_PATTERNS) {
          regex.lastIndex = 0;
          let pm: RegExpExecArray | null;
          while ((pm = regex.exec(lineText)) !== null) {
            const secret = pm[1]!;
            // Avoid duplicating R03 for sb_secret_ on same client line
            if (isClient && secret.startsWith("sb_secret_")) continue;
            foundSecretsOnLine.add(secret);
            findings.push(
              createFinding({
                ruleId: "R05",
                file: file.relPath,
                line: lineNum,
                rawLine: lineText,
                explicitSecrets: [secret],
                explanationOverride: `Hardcoded ${provider} detected (${maskSecret(secret)}).`
              })
            );
          }
        }
      }

      // R06: High-entropy string assigned to key-like variable name (needs-review)
      if (!isLockfile && !isEnvFile) {
        ENTROPY_ASSIGN_RX.lastIndex = 0;
        let em: RegExpExecArray | null;
        while ((em = ENTROPY_ASSIGN_RX.exec(lineText)) !== null) {
          const varName = em[1]!;
          const value = em[2]!;
          if (foundSecretsOnLine.has(value)) continue;
          if (!SECRET_VAR_HINT_RX.test(varName) || SAFE_VAR_SUFFIX_RX.test(varName)) continue;
          if (PLACEHOLDER_VALUE_RX.test(value)) continue;
          if (value.startsWith("http://") || value.startsWith("https://") || value.startsWith("sha256-") || value.startsWith("sha384-")) {
            continue;
          }
          if (value.includes("/")) continue;

          const entropy = shannonEntropy(value);
          const isHex = /^[0-9a-fA-F]{32,}$/.test(value);
          if (entropy >= 4.0 || (isHex && entropy >= 3.0)) {
            findings.push(
              createFinding({
                ruleId: "R06",
                file: file.relPath,
                line: lineNum,
                rawLine: lineText,
                explicitSecrets: [value],
                explanationOverride: `High-entropy string (${entropy.toFixed(2)} bits/char, masked ${maskSecret(value)}) assigned to "${varName}".`
              })
            );
          }
        }
      }
    }
  }

  return findings;
}
