import { describe, it, expect } from "vitest";
import path from "node:path";
import { scanRepository, parseVigilIgnore, VigilIgnoreFormatError } from "../src/index.js";

describe("FR6 & .vigilignore: OSV privacy-preserving lookup and mandatory ignore reasons", () => {
  it("sends ONLY package name, ecosystem, and version to OSV.dev and maps returned CVEs (R11)", async () => {
    const capturedBodies: string[] = [];

    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      if (url.endsWith("/v1/querybatch")) {
        capturedBodies.push(String(init?.body ?? ""));
        return new Response(
          JSON.stringify({
            results: [
              { vulns: [{ id: "GHSA-f82v-jwr5-mffw" }] },
              { vulns: [] }
            ]
          }),
          { status: 200 }
        );
      }
      if (url.includes("/v1/vulns/GHSA-f82v-jwr5-mffw")) {
        return new Response(
          JSON.stringify({
            id: "GHSA-f82v-jwr5-mffw",
            aliases: ["CVE-2025-29927"],
            summary: "Next.js middleware authorization bypass",
            database_specific: { severity: "CRITICAL" },
            affected: [{ ranges: [{ events: [{ fixed: "14.2.25" }] }] }]
          }),
          { status: 200 }
        );
      }
      return new Response("not found", { status: 404 });
    };

    const report = await scanRepository({
      targetPath: path.resolve("examples/vulnerable-app"),
      offline: false,
      osvFetcher: mockFetch
    });

    expect(capturedBodies).toHaveLength(1);
    const payload = JSON.parse(capturedBodies[0]!);
    // Verify zero source code or file paths leave the machine
    expect(Object.keys(payload)).toEqual(["queries"]);
    expect(payload.queries[0]).toEqual({
      package: { ecosystem: "npm", name: "next" },
      version: "14.2.10"
    });

    const r11 = report.findings.find((f) => f.ruleId === "R11");
    expect(r11).toBeDefined();
    expect(r11?.severity).toBe("critical");
    expect(r11?.explanation).toContain("CVE-2025-29927");
    expect(r11?.fix).toContain("14.2.25");
  });

  it("enforces mandatory reason comment on every .vigilignore entry", () => {
    expect(() => parseVigilIgnore("R07:app/api/public/route.ts")).toThrow(VigilIgnoreFormatError);

    const parsed = parseVigilIgnore("R07:app/api/public/route.ts # Public landing page form handler");
    expect(parsed).toHaveLength(1);
    expect(parsed[0]?.ruleId).toBe("R07");
    expect(parsed[0]?.reason).toBe("Public landing page form handler");
  });
});
