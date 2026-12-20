import type { Finding, ScannedFile } from "../types.js";
import { createFinding } from "./helpers.js";

const NEXT_OR_VERCEL_CONFIG_RX = /(?:^|\/)(?:next\.config\.(?:ts|js|mjs|cjs)|vercel\.json)$/;
const CONFIG_OR_ENV_RX = /(?:^|\/)(?:\.env(?:\..+)?|next\.config\.[a-z]+|vercel\.json|vite\.config\.[a-z]+|config\.[a-z]+)$/;

const DEBUG_PATTERNS: Array<{ regex: RegExp; detail: string }> = [
  { regex: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?/, detail: "NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS certificate verification." },
  { regex: /NEXT_PUBLIC_DEBUG\s*=\s*["']?(?:true|1)["']?/i, detail: "NEXT_PUBLIC_DEBUG is enabled in environment config." },
  { regex: /ignoreBuildErrors\s*:\s*true/, detail: "TypeScript ignoreBuildErrors: true is enabled in Next.js config." },
  { regex: /dangerouslyAllowSVG\s*:\s*true/, detail: "Next.js images.dangerouslyAllowSVG: true is enabled without strict SVG CSP controls." },
  { regex: /\bdebug\s*:\s*true\b/, detail: "debug: true flag is enabled in configuration." }
];

export function runConfigRules(files: ScannedFile[]): Finding[] {
  const findings: Finding[] = [];

  for (const file of files) {
    // R12: Missing baseline security headers in next.config.* or vercel.json
    if (NEXT_OR_VERCEL_CONFIG_RX.test(file.relPath)) {
      const content = file.content;
      const missing: string[] = [];
      if (!/X-Content-Type-Options/i.test(content)) missing.push("X-Content-Type-Options");
      if (!/(?:X-Frame-Options|frame-ancestors)/i.test(content)) missing.push("X-Frame-Options / frame-ancestors");
      if (!/Referrer-Policy/i.test(content)) missing.push("Referrer-Policy");

      if (missing.length > 0) {
        findings.push(
          createFinding({
            ruleId: "R12",
            file: file.relPath,
            line: 1,
            rawLine: file.lines[0] ?? file.relPath,
            explanationOverride: `Framework config is missing baseline security headers: ${missing.join(", ")}.`
          })
        );
      }
    }

    // R13: Debug or dev flags enabled in config files
    if (CONFIG_OR_ENV_RX.test(file.relPath)) {
      for (let i = 0; i < file.lines.length; i++) {
        const line = file.lines[i]!;
        if (line.trim().startsWith("#") || line.trim().startsWith("//")) continue;
        for (const pat of DEBUG_PATTERNS) {
          if (pat.regex.test(line)) {
            findings.push(
              createFinding({
                ruleId: "R13",
                file: file.relPath,
                line: i + 1,
                rawLine: line,
                explanationOverride: pat.detail
              })
            );
          }
        }
      }
    }
  }

  return findings;
}
