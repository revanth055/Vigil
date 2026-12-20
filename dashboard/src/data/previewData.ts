import type { RuleDefinition, ScanReport } from "../types";

export const PREVIEW_REPORT: ScanReport = {
  tool: "vigil",
  version: "0.1.0",
  scannedPath: "examples/vulnerable-app",
  scannedAt: "2026-12-20T00:00:00.000Z",
  durationMs: 4.2,
  filesScanned: 9,
  ignoredCount: 0,
  warnings: [
    {
      code: "R11_OFFLINE_SKIPPED",
      message: "R11 dependency CVE check skipped (--offline flag active)."
    }
  ],
  countsBySeverity: { critical: 4, high: 6, medium: 3, low: 0 },
  needsReviewCount: 2,
  findings: [
    {
      ruleId: "R01",
      title: "Table in public schema without Row Level Security enabled",
      severity: "critical",
      needsReview: false,
      file: "supabase/migrations/001_init.sql",
      line: 2,
      explanation: "Table public.users does not have Row Level Security enabled after replaying all SQL migrations.",
      whyItMatters: "In Supabase and PostgREST deployments, tables in the public schema without RLS are readable and writable by anyone holding the public anon or publishable key.",
      fix: "ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"users_own_rows\" ON public.users FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);",
      maskedEvidence: "CREATE TABLE public.users (",
      fingerprint: "a1b2c3d4e5f60718293a4b5c6d7e8f90"
    },
    {
      ruleId: "R03",
      title: "Service-role or secret key exposed in client-side code",
      severity: "critical",
      needsReview: false,
      file: "src/components/AdminWidget.tsx",
      line: 4,
      explanation: "Decoded JWT in client-side code carries role=\"service_role\" (eyJh...01), which bypasses RLS.",
      whyItMatters: "Service-role and sb_secret_ keys bypass Row Level Security completely. Anyone inspecting browser JS bundles gains full admin access to your database.",
      fix: "Use the publishable key (NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY or sb_publishable_*) in browser code and move admin queries to server-only Route Handlers.",
      maskedEvidence: "export const brokenAdminJwt = \"eyJh...01\";",
      fingerprint: "b2c3d4e5f60718293a4b5c6d7e8f90a1"
    },
    {
      ruleId: "R04",
      title: "Secret-looking environment variable exposed with NEXT_PUBLIC_ or VITE_ prefix",
      severity: "critical",
      needsReview: false,
      file: ".env.production",
      line: 2,
      explanation: "Environment variable NEXT_PUBLIC_STRIPE_SECRET_KEY is prefixed for browser exposure (sk_l...56).",
      whyItMatters: "Next.js and Vite inline every NEXT_PUBLIC_* and VITE_* variable directly into public browser JavaScript bundles at build time.",
      fix: "Remove the NEXT_PUBLIC_ or VITE_ prefix, rotate the leaked credential, and access the variable only inside server code.",
      maskedEvidence: "NEXT_PUBLIC_STRIPE_SECRET_KEY=sk_l...56",
      fingerprint: "c3d4e5f60718293a4b5c6d7e8f90a1b2"
    },
    {
      ruleId: "R05",
      title: "Hardcoded credential matching a known provider key format",
      severity: "critical",
      needsReview: false,
      file: "src/lib/billing.ts",
      line: 2,
      explanation: "Hardcoded AWS Access Key ID detected (AKIA...LE).",
      whyItMatters: "Committed secrets are scraped from repositories within minutes and allow unauthorized billing, data theft, or account takeover.",
      fix: "Revoke and rotate the key in the provider dashboard immediately, remove it from git history, and load it from process.env at runtime.",
      maskedEvidence: "export const legacyAwsKey = \"AKIA...LE\";",
      fingerprint: "d4e5f60718293a4b5c6d7e8f90a1b2c3"
    },
    {
      ruleId: "R07",
      title: "API route handler or Server Action without an auth or session check",
      severity: "high",
      needsReview: true,
      file: "app/api/orders/route.ts",
      line: 4,
      explanation: "API route handler has no detected session, user, or token verification call inside the handler.",
      whyItMatters: "Unauthenticated endpoints and Server Actions can be invoked directly via curl by anyone on the internet, even if the button is hidden in the UI.",
      fix: "Check the session inside the handler itself (do not rely solely on middleware):\nconst session = await auth();\nif (!session?.user) return NextResponse.json({ error: 'Unauthorized' }, { status: 401 });",
      maskedEvidence: "export async function POST(req: Request, db: { query: (sql: string) => Promise<unknown> }) {",
      fingerprint: "e5f60718293a4b5c6d7e8f90a1b2c3d4"
    },
    {
      ruleId: "R14",
      title: "Overly permissive RLS policy (USING true) or non-invoker SQL view",
      severity: "high",
      needsReview: false,
      file: "supabase/migrations/001_init.sql",
      line: 21,
      explanation: "Policy \"open_orders\" on public.orders uses USING (true) or WITH CHECK (true), granting unrestricted access.",
      whyItMatters: "AI tools often generate USING (true) to silence permission errors, which leaves RLS enabled on paper while allowing any user to read or modify all rows.",
      fix: "CREATE POLICY \"open_orders\" ON public.orders FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);",
      maskedEvidence: "CREATE POLICY \"open_orders\" ON public.orders FOR ALL USING (true);",
      fingerprint: "f60718293a4b5c6d7e8f90a1b2c3d4e5"
    }
  ]
};

export const PREVIEW_RULES: RuleDefinition[] = [
  {
    id: "R01",
    title: "Table in public schema without Row Level Security enabled",
    defaultSeverity: "critical",
    needsReview: false,
    sourceScanned: "SQL migrations (*.sql)",
    summary: "Table in public schema has no ENABLE ROW LEVEL SECURITY statement.",
    whyItMatters: "Tables without RLS in Supabase are accessible with the public key.",
    fixGuidance: "ALTER TABLE public.<table_name> ENABLE ROW LEVEL SECURITY;",
    pinnedVersions: "PostgreSQL 15+, Supabase JS v2",
    knownLimits: "Cannot see RLS toggles applied only in the hosted Supabase dashboard."
  }
];
