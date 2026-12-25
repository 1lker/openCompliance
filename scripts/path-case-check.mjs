#!/usr/bin/env node
// Refuses two paths in the repository that differ only in upper and lower case. macOS and Windows
// treat them as one, so a checkout loses a file or an import loads the wrong one, while Linux and
// GitHub's checks pass.
//
// Script files are compared without their extension too: `import "./emergencyChanges"` finds
// EmergencyChanges.tsx before or after emergencyChanges.ts, depending on the disk.
//
//   node scripts/path-case-check.mjs
//
// `pnpm --dir apps/web lint` runs it, so the checks workflow runs it too.
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
/** Extensions an import leaves out. */
const MODULE_EXTENSION = /\.(?:d\.ts|[cm]?[jt]sx?)$/;
/** The file list of the repository, far above its current size in bytes. */
const MAX_LIST_BYTES = 64 * 1024 * 1024;

const files = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], {
  cwd: root,
  encoding: "utf8",
  maxBuffer: MAX_LIST_BYTES,
}).split("\0").filter(Boolean);

/** Lower-case path to each spelling of it, with one file that uses the spelling. */
const spellings = new Map();
function record(path, file) {
  const key = path.toLowerCase();
  if (!spellings.has(key)) spellings.set(key, new Map());
  const found = spellings.get(key);
  if (!found.has(path)) found.set(path, file);
}
for (const file of files) {
  const parts = file.split("/");
  for (let end = 1; end <= parts.length; end += 1) record(parts.slice(0, end).join("/"), file);
  if (MODULE_EXTENSION.test(file)) record(file.replace(MODULE_EXTENSION, ""), file);
}

const clashes = new Set();
for (const found of spellings.values()) {
  if (found.size > 1) clashes.add([...found.values()].sort().join("  and  "));
}
if (clashes.size > 0) {
  console.error("These paths differ only in upper and lower case, which breaks a checkout on macOS and Windows. Rename one:");
  for (const clash of clashes) console.error(`  ${clash}`);
  process.exit(1);
}
