#!/usr/bin/env node
// Counts the repository's tests and fails when a count is above its ceiling in tests-budget.json
// (TESTING.md). The checks workflow runs it on every pull request; a pull request labelled
// `tests-budget` may raise a ceiling, and only the owner adds that label.
//
//   node scripts/test-budget.mjs           count and compare with the ceilings
//   node scripts/test-budget.mjs --allow   print the comparison but never fail (the label is set)
//
// Browser tests: declarations `test(`, `test.only(`, and `test.skip(` / `test.fixme(` with a title,
// in apps/web/tests/**/*.spec.ts. `test.skip(condition, reason)` inside a test skips it and is not
// a test; `test.describe`, `test.step`, `test.use`, `test.beforeEach` and the like are not tests.
// Rust tests: `#[test]` and `#[tokio::test...]` attributes in .rs files under apps/ and crates/.
//
// It also fails, label or not, when a crate whose Cargo.toml says `test = false` holds a test:
// Cargo builds no test binary for it, so that test would never run.
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const SKIPPED_DIRS = new Set(["node_modules", "target", ".git", "dist"]);

function* files(dir, suffix) {
  if (!existsSync(dir)) return;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.isDirectory()) {
      if (!SKIPPED_DIRS.has(entry.name)) yield* files(join(dir, entry.name), suffix);
    } else if (entry.name.endsWith(suffix)) {
      yield join(dir, entry.name);
    }
  }
}

function count(dirs, suffix, pattern) {
  let total = 0;
  for (const dir of dirs) {
    for (const file of files(join(root, dir), suffix)) {
      total += readFileSync(file, "utf8").match(pattern)?.length ?? 0;
    }
  }
  return total;
}

// A declaration starts its line; a local helper named `test` is called inside an expression.
const PLAYWRIGHT = /^[ \t]*test(?:\.only)?\(|^[ \t]*test\.(?:skip|fixme)\(\s*["'`]/gm;
const RUST = /^[ \t]*#\[(?:tokio::)?test\b/gm;

const counts = {
  playwright: count(["apps/web/tests"], ".spec.ts", PLAYWRIGHT),
  rust: count(["apps", "crates"], ".rs", RUST),
};

/** The `[lib]` table of a Cargo.toml that turns the crate's test binary off. */
const TESTS_OFF = /^\[lib\]\n(?:(?!\[).*\n)*?test\s*=\s*false\b/m;
const untested = [...files(join(root, "apps"), "Cargo.toml")]
  .filter((manifest) => TESTS_OFF.test(readFileSync(manifest, "utf8")))
  .map((manifest) => relative(root, dirname(manifest)))
  .filter((crate) => count([join(crate, "src")], ".rs", RUST) > 0);
for (const crate of untested) {
  console.error(`${crate} holds a test that never runs: delete "test = false" from its Cargo.toml.`);
}

const budget = JSON.parse(readFileSync(join(root, "tests-budget.json"), "utf8"));
const allow = process.argv.includes("--allow");
let over = false;

for (const [name, actual] of Object.entries(counts)) {
  const ceiling = budget[name];
  if (typeof ceiling !== "number") {
    console.error(`tests-budget.json has no ceiling for "${name}".`);
    process.exit(2);
  }
  console.log(`${name}: ${actual} tests, ceiling ${ceiling}`);
  if (actual > ceiling) {
    over = true;
    console.log(
      `${name}: ${actual - ceiling} over the ceiling. Delete or merge tests (TESTING.md); ` +
        "raising the ceiling needs the `tests-budget` label, which only the owner adds.",
    );
  } else if (actual < ceiling * 0.9) {
    console.log(
      `Reminder: ${name} is more than 10% below its ceiling. Lower "${name}" in tests-budget.json to ${actual}.`,
    );
  }
}

if (over && allow) console.log("The `tests-budget` label is set: the budget is not enforced on this pull request.");
process.exit(untested.length > 0 || (over && !allow) ? 1 : 0);
