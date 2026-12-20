import type { Finding, ScannedFile } from "../types.js";
import { createFinding } from "./helpers.js";

const JS_TS_RX = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/;
const NEXT_ROUTE_RX = /(?:^|\/)(?:app\/api\/.*\/route|pages\/api\/.*)\.(?:ts|js)$/;
const PUBLIC_ALLOWLIST_RX = /(?:^|\/)api\/(?:health|ping|status|auth|login|signup|callback|public)(?:\/|$)/i;

const AUTH_SIGNAL_RX = /\b(?:auth|getSession|getServerSession|getUser|currentUser|requireAuth|verifyToken|verifyJwt|validateSession|getAuth|authenticate|checkAuth|verifyWebhookSignature|constructEvent)\s*\(|req\.headers\.get\(\s*["']authorization["']\s*\)|headers\.authorization/i;

export function runCodeRules(files: ScannedFile[]): Finding[] {
  const findings: Finding[] = [];

  for (const file of files) {
    if (!JS_TS_RX.test(file.relPath)) continue;
    const content = file.content;

    // ---- R07: Unauthenticated API route handler or Next.js Server Action ("use server") ----
    const isNextApiRoute = NEXT_ROUTE_RX.test(file.relPath);
    const isServerAction = /^\s*["']use server["']/.test(content);
    const isExpressRoute = /\b(?:app|router)\.(?:post|put|patch|delete|get)\s*\(/i.test(content);

    if ((isNextApiRoute || isServerAction || isExpressRoute) && !PUBLIC_ALLOWLIST_RX.test(file.relPath)) {
      if (!AUTH_SIGNAL_RX.test(content)) {
        const handlerLineIdx = file.lines.findIndex((l) =>
          /export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|[a-zA-Z0-9_]+)|\b(?:app|router)\.(?:post|put|patch|delete|get)\s*\(/.test(l)
        );
        if (handlerLineIdx >= 0) {
          const kind = isServerAction ? "Server Action" : "API route handler";
          findings.push(
            createFinding({
              ruleId: "R07",
              file: file.relPath,
              line: handlerLineIdx + 1,
              rawLine: file.lines[handlerLineIdx]!,
              explanationOverride: `${kind} has no detected session, user, or token verification call inside the handler.`
            })
          );
        }
      }
    }

    // ---- R08: Permissive CORS (* or reflected origin) combined with credentials: true ----
    const hasCredentialsTrue =
      /credentials\s*:\s*true/i.test(content) ||
      /Access-Control-Allow-Credentials["']?\s*[:,]\s*["']?true["']?/i.test(content);

    if (hasCredentialsTrue) {
      for (let i = 0; i < file.lines.length; i++) {
        const line = file.lines[i]!;
        if (
          /origin\s*:\s*(?:["']\*["']|true|req\.headers\.origin|request\.headers\.get\(\s*["']origin["']\s*\))/i.test(line) ||
          /Access-Control-Allow-Origin["']?\s*[:,]\s*(?:["']\*["']|req\.headers\.origin)/i.test(line)
        ) {
          findings.push(
            createFinding({
              ruleId: "R08",
              file: file.relPath,
              line: i + 1,
              rawLine: line,
              explanationOverride: "Wildcard (*) or unrestricted origin reflection is combined with credentialed CORS requests."
            })
          );
          break;
        }
      }
    }

    // ---- R09: eval, new Function, or dangerouslySetInnerHTML with non-constant input ----
    for (let i = 0; i < file.lines.length; i++) {
      const line = file.lines[i]!;
      const trimmed = line.trim();
      if (trimmed.startsWith("//") || trimmed.startsWith("*")) continue;

      if (/\beval\s*\(\s*(?!["'][^"'${}]*["']\s*\))/.test(line)) {
        findings.push(
          createFinding({
            ruleId: "R09",
            file: file.relPath,
            line: i + 1,
            rawLine: line,
            explanationOverride: "Dynamic eval() call detected with non-constant input."
          })
        );
      } else if (/\bnew\s+Function\s*\(/.test(line)) {
        findings.push(
          createFinding({
            ruleId: "R09",
            file: file.relPath,
            line: i + 1,
            rawLine: line,
            explanationOverride: "Dynamic new Function() constructor detected."
          })
        );
      } else if (
        /dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!["'][^"'${}]*["']\s*\}\})/.test(line) &&
        !/DOMPurify\.sanitize\s*\(/.test(line)
      ) {
        findings.push(
          createFinding({
            ruleId: "R09",
            file: file.relPath,
            line: i + 1,
            rawLine: line,
            explanationOverride: "dangerouslySetInnerHTML receives a dynamic expression without DOMPurify sanitization."
          })
        );
      }

      // ---- R10: SQL built by string concatenation or unsafe raw template interpolation ----
      const sqlConcat = /(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'`]*["']\s*\+\s*(?:req|request|params|query|body|input|user)/i.test(line);
      const sqlTemplate = /(?:\.query|\$queryRawUnsafe|\$executeRawUnsafe|sql\.raw|knex\.raw)\s*\(\s*`[^`]*\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^`]*\$\{/i.test(line);
      const sqlPlusQuery = /(?:\.query|\$queryRawUnsafe|\$executeRawUnsafe|sql\.raw|knex\.raw)\s*\([^)]*\+/i.test(line);

      if (sqlConcat || sqlTemplate || sqlPlusQuery) {
        findings.push(
          createFinding({
            ruleId: "R10",
            file: file.relPath,
            line: i + 1,
            rawLine: line,
            explanationOverride: "Raw SQL query appears to interpolate or concatenate dynamic input instead of using bound parameters."
          })
        );
      }
    }
  }

  return findings;
}
