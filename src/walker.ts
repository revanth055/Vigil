import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import path from "node:path";
import type { ScannedFile } from "./types.js";
import { GitIgnoreMatcher } from "./ignore.js";

const DEFAULT_PRUNE_DIRS = new Set([
  ".git",
  "node_modules",
  ".next",
  "dist",
  "build",
  "coverage",
  ".turbo",
  ".vercel",
  ".cache"
]);

const MAX_FILE_BYTES = 1024 * 1024; // 1 MB limit for fast scanning

function isBinaryBuffer(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * FR1: Walks only files strictly inside targetPath, preventing symlink escapes
 * and respecting .gitignore.
 */
export function walkRepository(targetPath: string): ScannedFile[] {
  const rootReal = realpathSync(path.resolve(targetPath));
  const gitignorePath = path.join(rootReal, ".gitignore");
  const gitignore = existsSync(gitignorePath)
    ? new GitIgnoreMatcher(readFileSync(gitignorePath, "utf8"))
    : new GitIgnoreMatcher();

  const files: ScannedFile[] = [];

  function visit(dirAbs: string): void {
    const entries = readdirSync(dirAbs, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dirAbs, entry.name);
      const relNative = path.relative(rootReal, fullPath);
      const relPosix = relNative.split(path.sep).join("/");

      if (entry.isDirectory()) {
        if (DEFAULT_PRUNE_DIRS.has(entry.name)) continue;
        if (gitignore.isIgnored(`${relPosix}/`)) continue;
        visit(fullPath);
        continue;
      }

      if (!entry.isFile() && !entry.isSymbolicLink()) continue;

      // Prevent reading anything outside targetPath via symlinks (FR1)
      try {
        const stat = lstatSync(fullPath);
        const resolved = stat.isSymbolicLink() ? realpathSync(fullPath) : fullPath;
        if (!resolved.startsWith(rootReal + path.sep) && resolved !== rootReal) {
          continue;
        }
        const targetStat = stat.isSymbolicLink() ? lstatSync(resolved) : stat;
        if (!targetStat.isFile() || targetStat.size > MAX_FILE_BYTES) continue;
      } catch {
        continue;
      }

      // Always allow scanning .env* files even if listed in .gitignore?
      // Respect .gitignore strictly per FR1, except let users pass explicit files.
      if (gitignore.isIgnored(relPosix)) continue;

      try {
        const raw = readFileSync(fullPath);
        if (isBinaryBuffer(raw)) continue;
        const content = raw.toString("utf8");
        files.push({
          relPath: relPosix,
          absPath: fullPath,
          content,
          lines: content.split(/\r?\n/)
        });
      } catch {
        // Skip unreadable files cleanly
      }
    }
  }

  visit(rootReal);
  return files.sort((a, b) => a.relPath.localeCompare(b.relPath));
}
