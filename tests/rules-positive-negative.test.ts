import { describe, it, expect } from "vitest";
import { runSqlRules } from "../src/rules/sqlRules.js";
import { runSecretRules } from "../src/rules/secretRules.js";
import { runCodeRules } from "../src/rules/codeRules.js";
import { runConfigRules } from "../src/rules/configRules.js";
import type { ScannedFile } from "../src/types.js";

function file(relPath: string, content: string): ScannedFile {
  return { relPath, absPath: `/repo/${relPath}`, content, lines: content.split(/\r?\n/) };
}

describe("Positive and negative fixtures for R01-R10, R12-R14", () => {
  it("R01 & R02 & R14: SQL migration replay catches missing RLS, missing policies, and USING (true)", () => {
    const positive = runSqlRules([
      file("migrations/001.sql", "CREATE TABLE public.accounts (id int);"),
      file("migrations/002.sql", "CREATE TABLE public.items (id int); ALTER TABLE public.items ENABLE ROW LEVEL SECURITY;"),
      file("migrations/003.sql", "CREATE TABLE public.open_t (id int); ALTER TABLE public.open_t ENABLE ROW LEVEL SECURITY; CREATE POLICY p1 ON public.open_t FOR ALL USING (true);")
    ]);
    expect(positive.map((f) => f.ruleId).sort()).toEqual(["R01", "R02", "R14"]);

    // Negative fixture: table created in 001, secured in 002
    const negative = runSqlRules([
      file("migrations/001.sql", "CREATE TABLE public.safe_t (id int, user_id uuid);"),
      file("migrations/002.sql", "ALTER TABLE public.safe_t ENABLE ROW LEVEL SECURITY; CREATE POLICY p_safe ON public.safe_t FOR ALL USING (auth.uid() = user_id);")
    ]);
    expect(negative).toHaveLength(0);
  });

  it("R03: flags service_role JWT and sb_secret_ in client code, ignores safe anon JWT", () => {
    const pos = runSecretRules([
      file("src/client.ts", `const k = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJpc3MiOiAic3VwYWJhc2UiLCAicm9sZSI6ICJzZXJ2aWNlX3JvbGUiLCAiaWF0IjogMTcwMDAwMDAwMH0.SyntheticTestSignatureOnlyNotRealKey000001"; const s = "sb_secret_TestKeyValue1234567890";`)
    ]);
    expect(pos.filter((f) => f.ruleId === "R03")).toHaveLength(2);

    const neg = runSecretRules([
      file("src/client.ts", `const anon = "eyJhbGciOiAiSFMyNTYiLCAidHlwIjogIkpXVCJ9.eyJpc3MiOiAic3VwYWJhc2UiLCAicm9sZSI6ICJhbm9uIiwgImlhdCI6IDE3MDAwMDAwMDB9.SyntheticTestSignatureOnlyNotRealKey000001"; const pub = "sb_publishable_1234567890abcdef";`)
    ]);
    expect(neg.filter((f) => f.ruleId === "R03")).toHaveLength(0);
  });

  it("R04, R05, R06: flags leaked env secrets, provider keys, and high-entropy assignments, ignores placeholders", () => {
    const pos = runSecretRules([
      file(".env.local", "NEXT_PUBLIC_DB_PASSWORD=SuperSecretPassValue99123"),
      file("src/a.ts", `const g = "ghp_1234567890abcdefghijklmnop"; const customToken = "8kR4mN9pQ2vX7zB5cT1yL6hJ3dG0wS";`)
    ]);
    expect(pos.some((f) => f.ruleId === "R04")).toBe(true);
    expect(pos.some((f) => f.ruleId === "R05")).toBe(true);
    expect(pos.some((f) => f.ruleId === "R06" && f.needsReview)).toBe(true);

    const neg = runSecretRules([
      file(".env.local", "NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY=pk_live_1234567890"),
      file("src/a.ts", `const customToken = "replace_with_your_example_token";`)
    ]);
    expect(neg).toHaveLength(0);
  });

  it("R07: flags unauthenticated API routes and Next.js Server Actions, ignores authed handlers and /api/health", () => {
    const pos = runCodeRules([
      file("app/api/users/route.ts", "export async function POST(req: Request) { return Response.json({ ok: true }); }"),
      file("app/actions.ts", `'use server';\nexport async function deleteAccount(id: string) { return id; }`)
    ]);
    expect(pos.filter((f) => f.ruleId === "R07" && f.needsReview)).toHaveLength(2);

    const neg = runCodeRules([
      file("app/api/users/route.ts", "export async function POST(req: Request) { const s = await auth(); if (!s) return new Response(null, { status: 401 }); }"),
      file("app/api/health/route.ts", "export async function GET() { return Response.json({ ok: true }); }")
    ]);
    expect(neg.filter((f) => f.ruleId === "R07")).toHaveLength(0);
  });

  it("R08, R09, R10: flags CORS *+credentials, eval/dangerouslySetInnerHTML, and raw SQL concat", () => {
    const pos = runCodeRules([
      file("server/app.ts", `app.use(cors({ origin: "*", credentials: true }));\nconst x = eval(req.body.expr);\nawait db.query("SELECT * FROM t WHERE id = " + req.params.id);`)
    ]);
    expect(pos.map((f) => f.ruleId).sort()).toEqual(["R08", "R09", "R10"]);

    const neg = runCodeRules([
      file("server/app.ts", `app.use(cors({ origin: ["https://app.example.com"], credentials: true }));\nawait db.query("SELECT * FROM t WHERE id = $1", [req.params.id]);`)
    ]);
    expect(neg).toHaveLength(0);
  });

  it("R12 & R13: flags missing headers and debug flags, passes secured config", () => {
    const pos = runConfigRules([
      file("next.config.ts", "export default { typescript: { ignoreBuildErrors: true } };")
    ]);
    expect(pos.map((f) => f.ruleId).sort()).toEqual(["R12", "R13"]);

    const neg = runConfigRules([
      file("next.config.ts", `export default { headers: async () => [{ headers: [{ key: "X-Content-Type-Options", value: "nosniff" }, { key: "X-Frame-Options", value: "DENY" }, { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" }] }] };`)
    ]);
    expect(neg).toHaveLength(0);
  });
});
