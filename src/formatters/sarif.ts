import type { ScanReport, Severity } from "../types.js";
import { ALL_RULES } from "../rules/registry.js";

function mapSeverityToSarifLevel(severity: Severity, needsReview: boolean): "error" | "warning" | "note" {
  // Per GitHub Code Scanning spec: never use kind: "review" (which forces level: "none").
  // Map critical/high to error (or warning when needs-review), medium to warning, low to note.
  if (needsReview) return "warning";
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function mapSeverityToSecurityScore(severity: Severity): string {
  switch (severity) {
    case "critical":
      return "9.5";
    case "high":
      return "7.8";
    case "medium":
      return "5.2";
    case "low":
      return "2.5";
  }
}

/**
 * FR4: Generates SARIF 2.1.0 compliant JSON for GitHub Code Scanning (upload-sarif@v4).
 */
export function formatSarifReport(report: ScanReport): string {
  const rules = ALL_RULES.map((r) => ({
    id: r.id,
    name: r.id,
    shortDescription: { text: r.title },
    fullDescription: { text: `${r.summary} ${r.whyItMatters}` },
    help: {
      text: `Fix guidance (${r.pinnedVersions}): ${r.fixGuidance}`,
      markdown: `### Fix Guidance\n\n${r.whyItMatters}\n\n\`\`\`\n${r.fixGuidance}\n\`\`\`\n\n**Known limits:** ${r.knownLimits}`
    },
    defaultConfiguration: {
      level: mapSeverityToSarifLevel(r.defaultSeverity, r.needsReview)
    },
    properties: {
      "security-severity": mapSeverityToSecurityScore(r.defaultSeverity),
      precision: r.needsReview ? "medium" : "high",
      tags: r.needsReview ? ["security", "needs-review"] : ["security"]
    }
  }));

  const results = report.findings.map((f) => {
    const prefix = f.needsReview ? "[Needs Review] " : "";
    return {
      ruleId: f.ruleId,
      level: mapSeverityToSarifLevel(f.severity, f.needsReview),
      message: {
        text: `${prefix}${f.explanation} Fix: ${f.fix.replace(/\n/g, " ")}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: f.file
            },
            region: {
              startLine: Math.max(1, f.line),
              startColumn: f.column ?? 1
            }
          }
        }
      ],
      partialFingerprints: {
        primaryLocationLineHash: f.fingerprint
      },
      properties: {
        severity: f.severity,
        needsReview: f.needsReview,
        maskedEvidence: f.maskedEvidence
      }
    };
  });

  const sarifLog = {
    $schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "Vigil",
            version: report.version,
            informationUri: "https://github.com/vigil-security/vigil",
            rules
          }
        },
        results
      }
    ]
  };

  return JSON.stringify(sarifLog, null, 2);
}
