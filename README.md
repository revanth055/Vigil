# Vigil

A local-first security auditor for AI-built web apps that flags exposed database tables, leaked secrets, missing auth checks, and vulnerable dependencies.

## Privacy guarantee

Source code never leaves your machine. Vigil scans files locally inside the target directory, respects `.gitignore`, and makes only one optional network request: sending npm package names and versions to OSV.dev for `R11`. Pass `--offline` to run with zero network calls.

## Quick start

```bash
npm install
npm test
npm run scan:sample
```

### CLI usage

```bash
# Terminal summary (default)
npx tsx src/cli.ts scan ./your-app

# Generate a single-file static HTML report
npx tsx src/cli.ts scan ./your-app --format html --out vigil-report.html

# Generate SARIF 2.1.0 for GitHub Code Scanning
npx tsx src/cli.ts scan ./your-app --format sarif --out vigil.sarif --fail-on high

# Offline mode (skips OSV.dev R11)
npx tsx src/cli.ts scan ./your-app --offline
```

### Local Full-Stack Audit Dashboard

```bash
# Terminal 1: Start local Vigil API server on http://127.0.0.1:8792
npm run server

# Terminal 2: Start React + Vite dashboard on http://127.0.0.1:5176
cd dashboard && npm install && npm run dev
```

## Rules and known limits

| ID | Check | Severity | Needs Review | Known Limit |
|---|---|---|---|---|
| R01 | Table in `public` schema without RLS enabled | critical | no | Cannot see RLS toggles made only in the hosted Supabase dashboard unless exported as SQL. |
| R02 | RLS enabled with no policy defined | high | no | Policies created only in the hosted dashboard do not appear in local migrations. |
| R03 | Service-role JWT or `sb_secret_` key in client code | critical | no | Decodes JWT `role` claim locally to avoid false positives on public `anon` keys. |
| R04 | Secret-looking env var prefixed `NEXT_PUBLIC_` or `VITE_` | critical | no | Excludes known safe publishable prefixes (`PUBLISHABLE`, `ANON`, `pk_`). |
| R05 | Hardcoded provider keys (AWS, Stripe, GitHub, Supabase, OpenAI, Anthropic, Resend) | critical | no | Checks known key prefixes; custom internal tokens fall back to R06. |
| R06 | High-entropy string assigned to a secret-like variable name | medium | yes | Heuristic; non-secret random values assigned to key-like names may need `.vigilignore`. |
| R07 | API route handler or Next.js `"use server"` action with no auth check | high | yes | Heuristic; custom auth wrappers with non-standard names may trigger false positives. |
| R08 | CORS `*` or reflected origin combined with `credentials: true` | high | no | Checks single-file config context. |
| R09 | `eval`, `new Function`, or unsanitized `dangerouslySetInnerHTML` | high | no | Flags dynamic expressions; does not trace sanitizers in separate modules. |
| R10 | SQL string concatenation or unsafe raw interpolation with input | high | no | Syntactic check; multi-hop taint across helper modules is out of scope. |
| R11 | Known CVE dependency via OSV.dev (name and version only) | per CVE | no | Skipped when `--offline` is set; surfaces an explicit warning if OSV is unreachable. |
| R12 | Missing baseline security headers (`next.config.*`, `vercel.json`) | medium | no | Headers added by Cloudflare or an external reverse proxy are not visible in repo config. |
| R13 | Debug or TLS bypass flag enabled in config | medium | no | Runtime env flags set in hosting dashboards are outside repo scope. |
| R14 | Permissive RLS policy (`USING (true)`) or public view without `security_invoker = true` | high | no | Intentional public catalog policies should be documented in `.vigilignore`. |

See `docs/RULES.md` and `docs/ACCURACY_AND_LIMITS.md` for full fix guidance, pinned framework versions, and GitHub Action setup.
