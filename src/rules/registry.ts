import type { RuleDefinition } from "../types.js";

export const RULE_REGISTRY: Record<string, RuleDefinition> = {
  R01: {
    id: "R01",
    title: "Table in public schema without Row Level Security enabled",
    defaultSeverity: "critical",
    needsReview: false,
    sourceScanned: "SQL migrations and schema dumps (*.sql)",
    summary: "A table created in the public schema never enables Row Level Security across the migration sequence.",
    whyItMatters: "In Supabase and PostgREST deployments, tables in the public schema without RLS are readable and writable by anyone holding the public anon or publishable key.",
    fixGuidance: "ALTER TABLE public.<table_name> ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"users_read_own\" ON public.<table_name> FOR SELECT USING (auth.uid() = user_id);",
    pinnedVersions: "PostgreSQL 15+, Supabase JS v2 (2025-2026)",
    knownLimits: "Cannot see RLS toggles applied manually in the Supabase web dashboard unless exported into a SQL schema dump."
  },
  R02: {
    id: "R02",
    title: "Row Level Security enabled with no policy defined",
    defaultSeverity: "high",
    needsReview: false,
    sourceScanned: "SQL migrations and schema dumps (*.sql)",
    summary: "RLS is enabled on a table, but no CREATE POLICY statement exists for it in the scanned SQL files.",
    whyItMatters: "Enabling RLS without policies denies all non-owner access, often causing developers to disable RLS or switch to a service key in panic.",
    fixGuidance: "CREATE POLICY \"owner_access\" ON public.<table_name> FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);",
    pinnedVersions: "PostgreSQL 15+, Supabase",
    knownLimits: "Policies created exclusively in the hosted dashboard will not appear in local migration files."
  },
  R03: {
    id: "R03",
    title: "Service-role or secret key exposed in client-side code",
    defaultSeverity: "critical",
    needsReview: false,
    sourceScanned: "src/, app/, pages/, components/ client files",
    summary: "A Supabase service_role JWT, sb_secret_ key, or service-role env reference appears inside browser-bundled code.",
    whyItMatters: "Service-role and sb_secret_ keys bypass Row Level Security completely. Anyone inspecting browser JS bundles gains full admin access to your database.",
    fixGuidance: "Use the publishable key (NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY or sb_publishable_*) in browser code and move admin queries to server-only Route Handlers.",
    pinnedVersions: "Supabase JS v2 (legacy JWT + 2026 sb_secret_ keys), Next.js 15/16, Vite 6",
    knownLimits: "Does not flag safe anon JWTs (decodes JWT role claim locally to distinguish service_role from anon)."
  },
  R04: {
    id: "R04",
    title: "Secret-looking environment variable exposed with NEXT_PUBLIC_ or VITE_ prefix",
    defaultSeverity: "critical",
    needsReview: false,
    sourceScanned: ".env* files",
    summary: "An environment variable containing SECRET, SERVICE_ROLE, PRIVATE, DATABASE_URL, or API_KEY is prefixed with NEXT_PUBLIC_ or VITE_.",
    whyItMatters: "Next.js and Vite inline every NEXT_PUBLIC_* and VITE_* variable directly into public browser JavaScript bundles at build time.",
    fixGuidance: "Remove the NEXT_PUBLIC_ or VITE_ prefix, rotate the leaked credential, and access the variable only inside server code.",
    pinnedVersions: "Next.js 15/16, Vite 6",
    knownLimits: "Matches variable names heuristically; intentionally public client keys (like Stripe pk_live_ or Supabase publishable keys) are excluded."
  },
  R05: {
    id: "R05",
    title: "Hardcoded credential matching a known provider key format",
    defaultSeverity: "critical",
    needsReview: false,
    sourceScanned: "All text files",
    summary: "A literal credential matching AWS, Stripe, GitHub, Supabase secret, OpenAI, Anthropic, or Resend key formats is committed in source code.",
    whyItMatters: "Committed secrets are scraped from repositories within minutes and allow unauthorized billing, data theft, or account takeover.",
    fixGuidance: "Revoke and rotate the key in the provider dashboard immediately, remove it from git history, and load it from process.env at runtime.",
    pinnedVersions: "AWS IAM, Stripe API, GitHub PAT, Supabase sb_secret_, OpenAI, Anthropic, Resend",
    knownLimits: "Only checks known prefix formats; custom internal tokens fall back to R06."
  },
  R06: {
    id: "R06",
    title: "High-entropy string assigned to a secret-like variable name",
    defaultSeverity: "medium",
    needsReview: true,
    sourceScanned: "All text files",
    summary: "A high-entropy literal string is assigned to a variable or key whose name suggests a secret, token, or password.",
    whyItMatters: "Custom API tokens and webhook signing secrets do not always use standard provider prefixes and can leak if hardcoded.",
    fixGuidance: "Verify whether this string is a real secret. If so, move it to a server-only environment variable and rotate it.",
    pinnedVersions: "Language-agnostic text assignments",
    knownLimits: "Heuristic check labeled needs-review; test fixtures or non-secret random hashes assigned to key-like variables can trigger false positives."
  },
  R07: {
    id: "R07",
    title: "API route handler or Server Action without an auth or session check",
    defaultSeverity: "high",
    needsReview: true,
    sourceScanned: "app/api/**/route.*, pages/api/**, Server Actions ('use server'), Express/Hono routes",
    summary: "A server endpoint or Server Action performs work without calling a recognized session, user, or token verification check.",
    whyItMatters: "Unauthenticated endpoints and Server Actions can be invoked directly via curl by anyone on the internet, even if the button is hidden in the UI.",
    fixGuidance: "Check the session inside the handler itself (do not rely solely on middleware):\nconst session = await auth();\nif (!session?.user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });",
    pinnedVersions: "Next.js 15.5+ / 16.x, Better Auth, NextAuth, Clerk, Supabase Auth",
    knownLimits: "Heuristic check labeled needs-review; custom auth wrappers with non-standard names may trigger false positives (add them to .vigilignore with a reason)."
  },
  R08: {
    id: "R08",
    title: "Permissive CORS wildcard or reflected origin combined with credentials",
    defaultSeverity: "high",
    needsReview: false,
    sourceScanned: "Server config, route handlers, middleware",
    summary: "CORS configuration allows wildcard (*) or unrestricted origin reflection while setting credentials: true.",
    whyItMatters: "Combining credentialed requests with arbitrary origins lets any malicious website read authenticated responses from your API on behalf of logged-in users.",
    fixGuidance: "Replace '*' or origin reflection with an explicit allowlist of trusted origins:\ncors({ origin: ['https://app.yourdomain.com'], credentials: true })",
    pinnedVersions: "Express cors, Hono, Next.js Route Handlers & middleware",
    knownLimits: "Inspects single-file configuration context; dynamically computed origin lists loaded from a database are not traced."
  },
  R09: {
    id: "R09",
    title: "Unsafe dynamic code execution or raw HTML injection",
    defaultSeverity: "high",
    needsReview: false,
    sourceScanned: "JavaScript and TypeScript files",
    summary: "Detected eval(), new Function(), or dangerouslySetInnerHTML receiving a non-constant expression.",
    whyItMatters: "Passing user-controlled or untrusted data into eval or dangerouslySetInnerHTML leads directly to XSS or server-side code execution.",
    fixGuidance: "Remove eval/new Function entirely. For HTML rendering, render structured React elements or sanitize with DOMPurify.sanitize(input).",
    pinnedVersions: "React 18/19, Node 24",
    knownLimits: "Flags non-literal arguments; does not trace whether an upstream sanitizer ran in another module."
  },
  R10: {
    id: "R10",
    title: "SQL query constructed by string concatenation or unsafe raw interpolation",
    defaultSeverity: "high",
    needsReview: false,
    sourceScanned: "Server JS/TS files",
    summary: "A SQL query is assembled via string concatenation (+) or template literal interpolation inside a raw query call with request input.",
    whyItMatters: "Interpolating request parameters directly into SQL allows attackers to read, alter, or delete arbitrary database rows via SQL injection.",
    fixGuidance: "Use parameterized placeholders or typed ORM builders:\nawait pool.query('SELECT * FROM users WHERE id = $1', [req.params.id]);",
    pinnedVersions: "node-postgres (pg), Prisma ($queryRawUnsafe), Drizzle (sql.raw), Knex",
    knownLimits: "Syntactic pattern check; multi-hop taint across helper functions is out of scope for the MVP."
  },
  R11: {
    id: "R11",
    title: "Dependency with a known CVE (OSV.dev)",
    defaultSeverity: "high",
    needsReview: false,
    sourceScanned: "package-lock.json, pnpm-lock.yaml, yarn.lock, bun.lock, package.json",
    summary: "A resolved npm package version matches a published vulnerability advisory in OSV.dev.",
    whyItMatters: "Known vulnerabilities in frameworks (such as Next.js auth bypasses or React Server Component RCEs) are actively exploited in automated scans.",
    fixGuidance: "Upgrade the affected package to the fixed version listed in the advisory and regenerate your lockfile.",
    pinnedVersions: "npm ecosystem via OSV.dev v1 API",
    knownLimits: "Skipped when --offline is passed. Sends only package name and version (never source code)."
  },
  R12: {
    id: "R12",
    title: "Missing baseline security headers in framework configuration",
    defaultSeverity: "medium",
    needsReview: false,
    sourceScanned: "next.config.*, vercel.json",
    summary: "Framework deployment config does not define core HTTP security headers (X-Content-Type-Options, X-Frame-Options/CSP frame-ancestors, Referrer-Policy).",
    whyItMatters: "Without baseline security headers, browsers allow clickjacking embeds and MIME-type sniffing attacks against your users.",
    fixGuidance: "Add a headers() array in next.config.ts or vercel.json setting X-Content-Type-Options: nosniff, X-Frame-Options: DENY, and Referrer-Policy: strict-origin-when-cross-origin.",
    pinnedVersions: "Next.js 15/16, Vercel vercel.json",
    knownLimits: "Headers injected externally by Cloudflare, reverse proxies, or a CDN are not visible in repository config files."
  },
  R13: {
    id: "R13",
    title: "Debug, TLS bypass, or unsafe dev flag enabled in configuration",
    defaultSeverity: "medium",
    needsReview: false,
    sourceScanned: "Config files (.env*, next.config.*, vercel.json, config.*)",
    summary: "A development or bypass flag (such as NODE_TLS_REJECT_UNAUTHORIZED=0, NEXT_PUBLIC_DEBUG=true, ignoreBuildErrors: true, or dangerouslyAllowSVG: true) is enabled.",
    whyItMatters: "Disabling TLS validation exposes traffic to MITM attacks, and debug flags can leak stack traces or internal state in production.",
    fixGuidance: "Remove NODE_TLS_REJECT_UNAUTHORIZED=0 and debug flags from production configs; fix TypeScript errors rather than setting ignoreBuildErrors: true.",
    pinnedVersions: "Node 24, Next.js 15/16, Vite 6",
    knownLimits: "Checks explicit config flags; runtime debug flags passed via cloud host dashboards are outside repo scope."
  },
  R14: {
    id: "R14",
    title: "Overly permissive RLS policy (USING true) or non-invoker SQL view",
    defaultSeverity: "high",
    needsReview: false,
    sourceScanned: "SQL migrations and schema dumps (*.sql)",
    summary: "An RLS policy allows unrestricted access via USING (true) / WITH CHECK (true), or a public view omits security_invoker = true.",
    whyItMatters: "AI tools often generate USING (true) to silence permission errors, which leaves RLS enabled on paper while allowing any user to read or modify all rows.",
    fixGuidance: "Restrict policies to the authenticated owner (e.g. USING (auth.uid() = user_id)) and add WITH (security_invoker = true) to public views.",
    pinnedVersions: "PostgreSQL 15+, Supabase Splinter lint 0024 / 0010",
    knownLimits: "Intentional public catalog tables (e.g. blog_posts SELECT USING (true)) should be documented in .vigilignore with a reason."
  }
};

export const ALL_RULES: RuleDefinition[] = Object.values(RULE_REGISTRY);
