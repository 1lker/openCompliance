#!/usr/bin/env node
// Refuses two paths in the repository that differ only in upper and lower case. macOS and Windows
// treat them as one, so a checkout loses a file or an import loads the wrong one, while Linux and
// GitHub's checks pass.
//
// Script files are compared without their extension too: `import "./emergencyChanges"` finds
// EmergencyChanges.tsx before or after emergencyChanges.ts, depending on the disk. A folder with an
// index file is found the same way, so it counts as a script file of its name.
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

/** The paths `git ls-files` prints for these options. */
function list(...options) {
  return execFileSync("git", ["ls-files", "-z", ...options], {
    cwd: root,
    encoding: "utf8",
    maxBuffer: MAX_LIST_BYTES,
  }).split("\0").filter(Boolean);
}
// A file deleted but not yet staged is still in Git's index.
const deleted = new Set(list("--deleted"));
const files = list("--cached", "--others", "--exclude-standard").filter((file) => !deleted.has(file));

/** Lower-case path to each spelling of it, with one file that uses the spelling. */
const paths = new Map();
/** The same for what an import can name: a script file without its extension, or a folder with an index file. */
const modules = new Map();
function record(spellings, path, file) {
  const key = path.toLowerCase();
  if (!spellings.has(key)) spellings.set(key, new Map());
  const found = spellings.get(key);
  if (!found.has(path)) found.set(path, file);
}
for (const file of files) {
  const parts = file.split("/");
  for (let end = 1; end <= parts.length; end += 1) record(paths, parts.slice(0, end).join("/"), file);
  if (MODULE_EXTENSION.test(file)) {
    const module = file.replace(MODULE_EXTENSION, "");
    record(modules, module, file);
    if (module.endsWith("/index")) record(modules, dirname(module), file);
  }
}

const clashes = new Set();
for (const found of [...paths.values(), ...modules.values()]) {
  if (found.size > 1) clashes.add([...found.values()].sort().join("  and  "));
}
if (clashes.size > 0) {
  console.error("These paths differ only in upper and lower case, which breaks a checkout on macOS and Windows. Rename one:");
  for (const clash of clashes) console.error(`  ${clash}`);
  process.exit(1);
}
