import { describe, it, expect } from "vitest";
import path from "node:path";
import {
  scanRepository,
  formatTextReport,
  formatJsonReport,
  formatHtmlReport,
  formatSarifReport,
  maskSecret
} from "../src/index.js";

describe("FR3, FR4, FR7: Secret masking across all 4 outputs and SARIF 2.1.0 validation", () => {
  it("masks secrets to first 4 + ... + last 2 and never leaks raw credentials in any output format", async () => {
    expect(maskSecret("AKIAIOSFODNN7EXAMPLE")).toBe("AKIA...LE");
    expect(maskSecret("short")).toBe("****");

    const report = await scanRepository({
      targetPath: path.resolve("examples/vulnerable-app"),
      offline: true
    });

    const textOut = formatTextReport(report);
    const jsonOut = formatJsonReport(report);
    const htmlOut = formatHtmlReport(report);
    const sarifOut = formatSarifReport(report);

    const leakedSecrets = [
      "AKIAIOSFODNN7EXAMPLE",
      "9fK2mP7xQ4vR8wZ1bN6cT3yL5hJ0dG4s",
      "SyntheticTestSignatureOnlyNotRealKey000001"
    ];

    for (const raw of leakedSecrets) {
      expect(textOut).not.toContain(raw);
      expect(jsonOut).not.toContain(raw);
      expect(htmlOut).not.toContain(raw);
      expect(sarifOut).not.toContain(raw);
    }

    // FR3: needs-review labeled in every format
    expect(textOut).toContain("[NEEDS REVIEW]");
    expect(htmlOut).toContain("needs-review");
    expect(sarifOut).toContain("[Needs Review]");
  });

  it("produces valid SARIF 2.1.0 JSON compatible with GitHub Code Scanning", async () => {
    const report = await scanRepository({
      targetPath: path.resolve("examples/vulnerable-app"),
      offline: true
    });

    const sarif = JSON.parse(formatSarifReport(report));
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0.json");
    expect(Array.isArray(sarif.runs)).toBe(true);
    expect(sarif.runs[0].tool.driver.name).toBe("Vigil");
    expect(sarif.runs[0].tool.driver.rules.length).toBe(14);
    expect(sarif.runs[0].results.length).toBe(report.findings.length);

    for (const res of sarif.runs[0].results) {
      expect(res.kind).not.toBe("review");
      expect(["error", "warning", "note"]).toContain(res.level);
      expect(res.partialFingerprints.primaryLocationLineHash).toBeTruthy();
      expect(res.locations[0].physicalLocation.artifactLocation.uri).not.toContain("\\");
    }
  });
});
