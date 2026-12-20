#!/usr/bin/env node
import { parseArgs } from "node:util";
import { writeFileSync } from "node:fs";
import type { Severity } from "./types.js";
import { exceedsThreshold, scanRepository } from "./scanner.js";
import { formatTextReport } from "./formatters/text.js";
import { formatJsonReport } from "./formatters/json.js";
import { formatSarifReport } from "./formatters/sarif.js";
import { formatHtmlReport } from "./formatters/html.js";

async function main() {
  const { positionals, values } = parseArgs({
    allowPositionals: true,
    options: {
      format: { type: "string", short: "f", default: "text" },
      out: { type: "string", short: "o" },
      "fail-on": { type: "string", default: "high" },
      offline: { type: "boolean", default: false },
      "ignore-file": { type: "string" },
      help: { type: "boolean", short: "h", default: false }
    }
  });

  if (values.help || positionals[0] !== "scan") {
    console.log("Usage: vigil scan <path> [--format text|json|html|sarif] [--out <file>] [--fail-on critical|high|medium|low|none] [--offline] [--ignore-file <path>]");
    process.exit(values.help ? 0 : 1);
  }

  const targetPath = positionals[1] ?? ".";
  const format = (values.format ?? "text").toLowerCase();
  const failOn = (values["fail-on"] ?? "high").toLowerCase() as Severity | "none";

  const report = await scanRepository({
    targetPath,
    offline: Boolean(values.offline),
    failOn,
    ignoreFilePath: values["ignore-file"]
  });

  let output: string;
  switch (format) {
    case "json":
      output = formatJsonReport(report);
      break;
    case "sarif":
      output = formatSarifReport(report);
      break;
    case "html":
      output = formatHtmlReport(report);
      break;
    default:
      output = formatTextReport(report);
      break;
  }

  if (values.out) {
    writeFileSync(values.out, output, "utf8");
    console.log(`Wrote ${format.toUpperCase()} report to ${values.out} (${report.findings.length} findings).`);
  } else {
    console.log(output);
  }

  if (exceedsThreshold(report.findings, failOn)) {
    process.exit(2);
  }
}

main().catch((err) => {
  console.error(`Vigil error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
