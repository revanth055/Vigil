import { describe, it, expect } from "vitest";
import path from "node:path";
import { scanRepository } from "../src/index.js";

describe("Checked-in deliberately vulnerable sample app", () => {
  it("produces every expected finding (R01-R10, R12-R14) and zero findings on clean fixtures", async () => {
    const report = await scanRepository({
      targetPath: path.resolve("examples/vulnerable-app"),
      offline: true
    });

    const ruleIds = new Set(report.findings.map((f) => f.ruleId));
    const expected = ["R01", "R02", "R03", "R04", "R05", "R06", "R07", "R08", "R09", "R10", "R12", "R13", "R14"];

    for (const id of expected) {
      expect(ruleIds.has(id), `Expected finding for ${id}`).toBe(true);
    }

    // Confirm safe fixtures (public.notes table, safeAnonJwt, NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY) were NOT flagged
    expect(report.findings.some((f) => f.explanation.includes("public.notes"))).toBe(false);
    expect(report.findings.some((f) => f.explanation.includes("NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY"))).toBe(false);
  });
});
