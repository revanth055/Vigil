import type { Finding, ScannedFile } from "../types.js";
import { createFinding } from "./helpers.js";

interface TableState {
  schema: string;
  name: string;
  createdInFile: string;
  createdAtLine: number;
  createdRawLine: string;
  rlsEnabled: boolean;
  rlsLine: number;
  rlsFile: string;
  rlsRawLine: string;
  policies: Array<{ name: string; file: string; line: number; raw: string }>;
  dropped: boolean;
}

function normalizeIdent(raw: string): string {
  return raw.replace(/"/g, "").trim().toLowerCase();
}

function splitSchemaTable(rawIdent: string): { schema: string; name: string } {
  const parts = rawIdent.split(".").map(normalizeIdent).filter(Boolean);
  if (parts.length >= 2) {
    return { schema: parts[0]!, name: parts[1]! };
  }
  return { schema: "public", name: parts[0] ?? "" };
}

function lineNumberAt(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

export function runSqlRules(files: ScannedFile[]): Finding[] {
  const sqlFiles = files
    .filter((f) => f.relPath.endsWith(".sql"))
    .sort((a, b) => a.relPath.localeCompare(b.relPath));

  if (sqlFiles.length === 0) return [];

  const tables = new Map<string, TableState>();
  const findings: Finding[] = [];

  for (const file of sqlFiles) {
    const content = file.content;

    // CREATE TABLE [IF NOT EXISTS] [schema.]table
    const createTableRx = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)/gi;
    let m: RegExpExecArray | null;
    while ((m = createTableRx.exec(content)) !== null) {
      const { schema, name } = splitSchemaTable(m[1] ?? "");
      if (!name) continue;
      const key = `${schema}.${name}`;
      const line = lineNumberAt(content, m.index);
      tables.set(key, {
        schema,
        name,
        createdInFile: file.relPath,
        createdAtLine: line,
        createdRawLine: file.lines[line - 1] ?? m[0],
        rlsEnabled: false,
        rlsLine: line,
        rlsFile: file.relPath,
        rlsRawLine: file.lines[line - 1] ?? m[0],
        policies: [],
        dropped: false
      });
    }

    // DROP TABLE
    const dropTableRx = /DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)/gi;
    while ((m = dropTableRx.exec(content)) !== null) {
      const { schema, name } = splitSchemaTable(m[1] ?? "");
      const existing = tables.get(`${schema}.${name}`);
      if (existing) existing.dropped = true;
    }

    // ALTER TABLE ... ENABLE/DISABLE ROW LEVEL SECURITY
    const alterRlsRx = /ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)\s+(ENABLE|DISABLE)\s+ROW\s+LEVEL\s+SECURITY/gi;
    while ((m = alterRlsRx.exec(content)) !== null) {
      const { schema, name } = splitSchemaTable(m[1] ?? "");
      const action = (m[2] ?? "").toUpperCase();
      const key = `${schema}.${name}`;
      const line = lineNumberAt(content, m.index);
      const rawLine = file.lines[line - 1] ?? m[0];
      const existing = tables.get(key);
      if (existing) {
        existing.rlsEnabled = action === "ENABLE";
        existing.rlsLine = line;
        existing.rlsFile = file.relPath;
        existing.rlsRawLine = rawLine;
      } else {
        tables.set(key, {
          schema,
          name,
          createdInFile: file.relPath,
          createdAtLine: line,
          createdRawLine: rawLine,
          rlsEnabled: action === "ENABLE",
          rlsLine: line,
          rlsFile: file.relPath,
          rlsRawLine: rawLine,
          policies: [],
          dropped: false
        });
      }
    }

    // CREATE POLICY ... ON [schema.]table ... ;
    const createPolicyRx = /CREATE\s+POLICY\s+("?[a-zA-Z0-9_\s-]+"?)\s+ON\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)([\s\S]*?);/gi;
    while ((m = createPolicyRx.exec(content)) !== null) {
      const policyName = (m[1] ?? "").trim();
      const { schema, name } = splitSchemaTable(m[2] ?? "");
      const body = m[3] ?? "";
      const key = `${schema}.${name}`;
      const line = lineNumberAt(content, m.index);
      const rawLine = file.lines[line - 1] ?? m[0];
      const existing = tables.get(key);
      if (existing) {
        existing.policies.push({ name: policyName, file: file.relPath, line, raw: rawLine });
      }

      // R14: Flag USING (true) or WITH CHECK (true) permissive policies
      if (/\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)/i.test(body)) {
        findings.push(
          createFinding({
            ruleId: "R14",
            file: file.relPath,
            line,
            rawLine: m[0].replace(/\s+/g, " "),
            explanationOverride: `Policy ${policyName} on ${schema}.${name} uses USING (true) or WITH CHECK (true), granting unrestricted access.`,
            fixOverride: `Replace true with an ownership predicate:\nCREATE POLICY ${policyName} ON ${schema}.${name} FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);`
          })
        );
      }
    }

    // R14: Public views without security_invoker = true
    const createViewRx = /CREATE\s+(?:OR\s+REPLACE\s+)?VIEW\s+((?:"?[a-zA-Z0-9_]+"?\.)?"?[a-zA-Z0-9_]+"?)([^;]*?);/gi;
    while ((m = createViewRx.exec(content)) !== null) {
      const { schema, name } = splitSchemaTable(m[1] ?? "");
      const body = m[2] ?? "";
      if (schema === "public" && !/security_invoker\s*=\s*true/i.test(body)) {
        const line = lineNumberAt(content, m.index);
        findings.push(
          createFinding({
            ruleId: "R14",
            file: file.relPath,
            line,
            rawLine: file.lines[line - 1] ?? m[0],
            explanationOverride: `View ${schema}.${name} does not specify WITH (security_invoker = true) and executes with creator privileges, bypassing caller RLS.`,
            fixOverride: `CREATE OR REPLACE VIEW ${schema}.${name} WITH (security_invoker = true) AS ...;`
          })
        );
      }
    }
  }

  // Evaluate R01 and R02 after full migration replay
  for (const tbl of tables.values()) {
    if (tbl.dropped || tbl.schema !== "public") continue;

    if (!tbl.rlsEnabled) {
      findings.push(
        createFinding({
          ruleId: "R01",
          file: tbl.createdInFile,
          line: tbl.createdAtLine,
          rawLine: tbl.createdRawLine,
          explanationOverride: `Table public.${tbl.name} does not have Row Level Security enabled after replaying all SQL migrations.`,
          fixOverride: `ALTER TABLE public.${tbl.name} ENABLE ROW LEVEL SECURITY;\nCREATE POLICY "users_own_rows" ON public.${tbl.name} FOR ALL TO authenticated USING (auth.uid() = user_id) WITH CHECK (auth.uid() = user_id);`
        })
      );
    } else if (tbl.policies.length === 0) {
      findings.push(
        createFinding({
          ruleId: "R02",
          file: tbl.rlsFile,
          line: tbl.rlsLine,
          rawLine: tbl.rlsRawLine,
          explanationOverride: `Row Level Security is enabled on public.${tbl.name}, but no CREATE POLICY statement was found in SQL migrations.`,
          fixOverride: `CREATE POLICY "users_own_rows" ON public.${tbl.name} FOR SELECT TO authenticated USING (auth.uid() = user_id);`
        })
      );
    }
  }

  return findings;
}
