import http, { type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import { existsSync, readFileSync } from "node:fs";
import { scanRepository } from "../scanner.js";
import { ALL_RULES } from "../rules/registry.js";
import { formatHtmlReport } from "../formatters/html.js";
import { formatSarifReport } from "../formatters/sarif.js";
import { parseVigilIgnore } from "../ignore.js";

function readJson(req: IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw) as Record<string, unknown>);
      } catch (err) {
        reject(err);
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, {
    "content-type": "application/json",
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET,POST,OPTIONS",
    "access-control-allow-headers": "content-type"
  });
  res.end(JSON.stringify(body));
}

export function createVigilServer(defaultScanPath = path.resolve("examples/vulnerable-app")): http.Server {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "GET,POST,OPTIONS",
        "access-control-allow-headers": "content-type"
      });
      res.end();
      return;
    }

    try {
      if (req.method === "GET" && url.pathname === "/health") {
        sendJson(res, 200, { status: "ok", localOnly: true, defaultScanPath });
        return;
      }

      if (req.method === "GET" && url.pathname === "/api/rules") {
        sendJson(res, 200, { rules: ALL_RULES });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/scan") {
        const body = await readJson(req);
        const targetPath = typeof body.targetPath === "string" && body.targetPath.trim()
          ? body.targetPath.trim()
          : defaultScanPath;
        const offline = body.offline !== false;

        if (!existsSync(path.resolve(targetPath))) {
          sendJson(res, 404, { error: `Target directory not found: ${targetPath}` });
          return;
        }

        const report = await scanRepository({ targetPath, offline });
        const sarif = JSON.parse(formatSarifReport(report));
        const html = formatHtmlReport(report);

        const ignorePath = path.join(path.resolve(targetPath), ".vigilignore");
        const ignoreRaw = existsSync(ignorePath) ? readFileSync(ignorePath, "utf8") : "";
        const ignoreEntries = ignoreRaw ? parseVigilIgnore(ignoreRaw) : [];

        sendJson(res, 200, { report, sarif, html, ignoreRaw, ignoreEntries });
        return;
      }

      if (req.method === "POST" && url.pathname === "/api/ignore/validate") {
        const body = await readJson(req);
        const raw = typeof body.content === "string" ? body.content : "";
        const entries = parseVigilIgnore(raw);
        sendJson(res, 200, { valid: true, entries });
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 400, { error: err instanceof Error ? err.message : "Bad request" });
    }
  });
}
