# PRD: Vigil

**Repo:** `Vigil`
**One line:** A security auditor for vibe-coded apps that flags exposed data, leaked secrets, and missing auth.
**Status:** Draft v1.0, 2026-12-18
**Target:** MVP in about 4 weeks, two people.

## 1. Problem

People building apps with AI tools and no security background ship real user data with common mistakes: database tables without row-level security, service keys in browser code, API routes with no auth check, and dependencies with known CVEs. Existing scanners are built for security teams and produce noisy output that non-engineers can't act on.

## 2. Users

- **Solo founder** who built an app with an AI coding tool and wants to know it's safe before launch.
- **Agency or freelancer** reviewing a client's repo before handover.

## 3. Goals and non-goals

**Goals**
- Find the high-impact mistakes common in AI-built apps, with a clear fix for each.
- Work from a repo with no account required for the CLI.
- Produce output that GitHub code scanning can display.

**Non-goals**
- Full SAST or taint analysis across all languages.
- Runtime testing or penetration testing.
- Automatically rewriting user code.

## 4. MVP scope

1. **CLI** `vigil scan <path>` that writes text, JSON, HTML, and SARIF output.
2. **GitHub Action** that uploads SARIF.
3. **Rule set** of 12 to 15 high-signal rules (see section 5).
4. **Fix guidance** for each finding: what's wrong, why it matters, and a copy-paste fix.
5. **Severity model:** critical, high, medium, low, plus a `needs-review` flag for heuristic findings.
6. **Ignore file** (`.vigilignore`) with a required reason per entry.

## 5. Rules

Each rule needs positive and negative test fixtures.

| ID | Check | Source scanned | Severity |
|---|---|---|---|
| R01 | Table in `public` schema without row-level security enabled | SQL migrations, schema dumps | critical |
| R02 | RLS enabled but no policy defined | SQL migrations | high |
| R03 | Service-role or secret key string in client-side code | `src`, `app`, `pages`, components | critical |
| R04 | Secret-looking env var prefixed `NEXT_PUBLIC_` or `VITE_` | `.env*` files | critical |
| R05 | Hardcoded credentials matching known key formats (AWS, Stripe, GitHub) | all text files | critical |
| R06 | High-entropy string assigned to a key-like name | all text files | medium, needs-review |
| R07 | API route handler with no session or auth check (heuristic) | route files | high, needs-review |
| R08 | CORS `*` combined with credentials | server config, middleware | high |
| R09 | `eval`, `new Function`, or `dangerouslySetInnerHTML` with non-constant input | JS and TS files | high |
| R10 | SQL built by string concatenation with request input | server files | high |
| R11 | Known-CVE dependency via OSV (name and version only sent) | `package.json`, lockfiles | depends on CVE |
| R12 | Missing security headers in framework config | Next.js, Vercel config | medium |
| R13 | Debug or dev flag enabled in production config | config files | medium |

## 6. Functional requirements

- FR1: `vigil scan` reads only files inside the target path and respects `.gitignore`.
- FR2: Every finding includes file, line, rule ID, severity, explanation, and fix.
- FR3: Rules marked `needs-review` are labeled in every output format.
- FR4: SARIF output validates against the SARIF 2.1.0 schema.
- FR5: Exit code is non-zero when findings meet a configurable severity threshold.
- FR6: OSV lookups send only package name and version. The `--offline` flag skips R11.
- FR7: Secret values are masked in all output, showing only the first 4 and last 2 characters.

## 7. Non-functional requirements

- **Privacy:** source code never leaves the machine. The only network call is the optional OSV query.
- **Performance:** a 1,000-file repo scans in under 30 seconds on a typical laptop.
- **Accuracy:** false-positive rate is measured on a corpus of at least 10 sample apps and reported per release.

## 8. Stack

TypeScript, Node 24, Vitest. No runtime dependencies beyond what's needed for SARIF and glob matching. HTML report is a single static file.

## 9. Acceptance criteria

- Each rule passes its positive and negative fixtures.
- A deliberately vulnerable sample app (checked in) produces every expected finding, and nothing else.
- SARIF upload works in a real GitHub Action run.
- Masking test confirms no full secret appears in any output format.
- README lists every rule with its limits.

## 10. Milestones

- **Week 1:** CLI skeleton, file walker, output formats, masking.
- **Week 2:** secret and config rules (R03 to R06, R12, R13).
- **Week 3:** SQL and RLS rules (R01, R02, R10), route and CORS heuristics.
- **Week 4:** OSV integration, GitHub Action, HTML report, docs, sample app.

## 11. Risks and open questions

- Heuristic rules (R07) will produce false positives. Keep them labeled `needs-review`.
- Supabase schema parsing from migrations can miss changes made in the dashboard. Document this, and consider a schema-dump input.
- Keep the fix guidance accurate for each framework version; pin the versions covered.

## 12. Success signals

A public sample app with known issues, a documented rule set with measured accuracy, and a working GitHub Action. No invented statistics.
