import { existsSync, readFileSync } from "node:fs";
import type { IgnoreEntry } from "./types.js";

function globToRegExp(glob: string): RegExp {
  const normalized = glob.replace(/\\/g, "/").replace(/^\/+/, "");
  let rx = "^";
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i]!;
    if (ch === "*" && normalized[i + 1] === "*") {
      rx += ".*";
      i++;
      if (normalized[i + 1] === "/") i++;
    } else if (ch === "*") {
      rx += "[^/]*";
    } else if (ch === "?") {
      rx += "[^/]";
    } else if (".+^${}()|[]\\".includes(ch)) {
      rx += `\\${ch}`;
    } else {
      rx += ch;
    }
  }
  rx += "$";
  return new RegExp(rx);
}

export function matchGlob(relPath: string, pattern: string): boolean {
  const cleanPath = relPath.replace(/\\/g, "/").replace(/^\/+/, "");
  const cleanPat = pattern.replace(/\\/g, "/").trim();
  if (!cleanPat) return false;

  if (!cleanPat.includes("/")) {
    const base = cleanPath.split("/").pop() ?? cleanPath;
    if (globToRegExp(cleanPat).test(base)) return true;
  }
  if (cleanPat.endsWith("/")) {
    const dirPrefix = cleanPat.replace(/^\/+/, "");
    return cleanPath.startsWith(dirPrefix) || cleanPath.includes(`/${dirPrefix}`);
  }
  return globToRegExp(cleanPat).test(cleanPath) || globToRegExp(`**/${cleanPat}`).test(cleanPath);
}

/**
 * Minimal .gitignore parser supporting comments, directory rules, globs, and negation (!).
 */
export class GitIgnoreMatcher {
  private rules: Array<{ pattern: string; negated: boolean }> = [];

  constructor(gitignoreText = "") {
    for (const rawLine of gitignoreText.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      if (line.startsWith("!")) {
        this.rules.push({ pattern: line.slice(1).trim(), negated: true });
      } else {
        this.rules.push({ pattern: line, negated: false });
      }
    }
  }

  isIgnored(relPath: string): boolean {
    let ignored = false;
    for (const rule of this.rules) {
      if (matchGlob(relPath, rule.pattern)) {
        ignored = !rule.negated;
      }
    }
    return ignored;
  }
}

export class VigilIgnoreFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "VigilIgnoreFormatError";
  }
}

/**
 * Parses .vigilignore where every entry MUST include an explicit reason:
 *   RULE_ID:path/or/glob # reason why this finding is accepted
 */
export function parseVigilIgnore(content: string): IgnoreEntry[] {
  const entries: IgnoreEntry[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!.trim();
    if (!raw || raw.startsWith("#")) continue;

    const hashIdx = raw.indexOf("#");
    if (hashIdx === -1) {
      throw new VigilIgnoreFormatError(
        `Invalid .vigilignore entry on line ${i + 1}: missing required "# reason" explanation.`
      );
    }

    const left = raw.slice(0, hashIdx).trim();
    const reason = raw.slice(hashIdx + 1).trim();
    if (reason.length < 4) {
      throw new VigilIgnoreFormatError(
        `Invalid .vigilignore entry on line ${i + 1}: provide a clear reason after "#".`
      );
    }

    const colonIdx = left.indexOf(":");
    if (colonIdx === -1) {
      throw new VigilIgnoreFormatError(
        `Invalid .vigilignore entry on line ${i + 1}: expected format "RULE_ID:path/glob # reason".`
      );
    }

    const ruleId = left.slice(0, colonIdx).trim().toUpperCase();
    const pathPattern = left.slice(colonIdx + 1).trim();
    if (!ruleId || !pathPattern) {
      throw new VigilIgnoreFormatError(
        `Invalid .vigilignore entry on line ${i + 1}: both rule ID and path pattern are required.`
      );
    }

    entries.push({ ruleId, pathPattern, reason, line: i + 1 });
  }

  return entries;
}

export function loadVigilIgnoreFile(filePath: string): IgnoreEntry[] {
  if (!existsSync(filePath)) return [];
  return parseVigilIgnore(readFileSync(filePath, "utf8"));
}

export function isFindingIgnored(
  ruleId: string,
  relPath: string,
  entries: IgnoreEntry[]
): IgnoreEntry | undefined {
  return entries.find(
    (entry) =>
      (entry.ruleId === "*" || entry.ruleId === ruleId.toUpperCase()) &&
      matchGlob(relPath, entry.pathPattern)
  );
}
