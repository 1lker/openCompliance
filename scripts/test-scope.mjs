#!/usr/bin/env node
// Says which tests a change needs, from the files it touches (one path per line on stdin, relative
// to the repository root). GitHub's checks and a full run by hand both ask it, so they skip the same
// tests. A file no rule names, or no file at all, needs everything.
//
//   git diff --no-renames --name-only origin/main...HEAD | node scripts/test-scope.mjs
//
// Prints one name=value per line:
//   rust         clippy, every Rust test (database-backed ones included) and the contract check
//   web          the web build and the browser tests named in e2e-args
//   image        the image build and the Compose tests
//   api-clients  the published API clients
//   e2e-args     arguments for `playwright test`
//   full         true when everything runs, whatever the files
// Why each file counts goes to stderr. Lint always runs: its checks read all of the repository.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { selectSpecs } from "../apps/web/scripts/pr-e2e-specs.mjs";

const EVERYTHING = ["rust", "web", "image", "api-clients"];

/** A file gets the sides of every rule it matches. */
const RULES = [
  // What decides which tests run, and how.
  [/^(\.github\/workflows\/checks\.yml|scripts\/test-scope\.mjs|apps\/web\/scripts\/pr-e2e-specs\.mjs)$/, EVERYTHING],

  [/^(apps\/api|apps\/cli)\//, ["rust"]],
  [/^(Cargo\.(toml|lock)|rust-toolchain\.toml|\.config\/nextest\.toml)$/, ["rust"]],
  [/^apps\/web\//, ["web"]],

  // The contract between the two.
  [/^apps\/web\/(openapi\.json$|src\/generated\/)/, ["rust", "web"]],
  [/^(apps\/api\/src\/openapi\/v1\.rs|apps\/web\/openapi\.json|scripts\/build-api-clients\.sh|\.github\/workflows\/(api-clients|release)\.yml)$/, ["rust", "api-clients"]],
  // The example workspace's data, and the policy texts a browser test reads.
  [/^apps\/api\/(approval-example|demo\.sql$|src\/approval_example\/|policy-templates\/)/, ["rust", "web"]],

  // Web files compiled into the server or read by its tests.
  [/^apps\/web\/(package\.json|src\/languages\.json|src\/access-reviews\/role-reach\.json|src\/i18n\/[^/]+\/(notices|test-titles|trust-mail)\.json|tests\/fixtures\/ciso-assistant-backup-full\.tar\.gz)$/, ["rust"]],
  // Deployment files, scripts and guides that Rust tests read or run.
  [/^(Dockerfile|compose[^/]*\.yaml)$/, ["rust", "image"]],
  [/^deploy\/((aws|azure|compose|docker|gcp|github|nginx|slack)\/|helm\/open-compliance\/values\.yaml$)/, ["rust"]],
  [/^scripts\/[^/]+\.(sh|py|sql)$/, ["rust"]],
  // apps/api/tests/cli/ops_pins.rs reads every workflow and action.
  [/^\.github\/(workflows|actions)\//, ["rust"]],
  [/^docs\/(connector-setup\.md|self-hosting\.md|connectors\/)/, ["rust"]],

  [/^(\.dockerignore|scripts\/test-evidence-access\.sh)$/, ["image"]],
  [/^(deploy\/docker|\.github\/actions)\//, ["image"]],

  // Nothing here reaches the app or its tests. Lint, or a workflow of their own, checks these.
  [/^(docs|website|demo-content|\.claude|deploy\/(cloud|helm)|scripts\/security-scan)\//, []],
  [/^([A-Z_]+|scripts\/[^/]+)\.md$/, []],
  [/^scripts\/[^/]+\.(mjs|tex)$/, []],
  [/^(LICENSE|CITATION\.cff|\.gitignore|\.gitleaks\.toml|\.gitleaksignore|\.hadolint\.yaml|\.semgrepignore|\.trivyignore|deny\.toml|osv-scanner\.toml|tests-budget\.json)$/, []],
  [/^\.github\/(ISSUE_TEMPLATE\/|codeql\/|rulesets\/|CODEOWNERS$|FUNDING\.yml$|PULL_REQUEST_TEMPLATE\.md$|dependabot\.yml$)/, []],
];

/** The sides a change needs, and the reason for each file. */
export function scopeOf(files) {
  const sides = new Set();
  const reasons = [];
  let full = files.length === 0;
  for (const file of files) {
    const matches = RULES.filter(([pattern]) => pattern.test(file));
    const found = matches.length === 0 ? EVERYTHING : [...new Set(matches.flatMap(([, needs]) => needs))];
    if (matches.length === 0) full = true;
    for (const side of found) sides.add(side);
    reasons.push(`${file}: ${matches.length === 0 ? "no rule, so everything" : found.join(", ") || "lint only"}`);
  }
  if (full) for (const side of EVERYTHING) sides.add(side);
  return { sides, full, reasons };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const files = readFileSync(0, "utf8").split("\n").map((line) => line.trim()).filter(Boolean);
  const { sides, full, reasons } = scopeOf(files);
  for (const reason of reasons) console.error(reason);
  const specs = full ? "all" : selectSpecs(files);
  for (const side of EVERYTHING) console.log(`${side}=${sides.has(side)}`);
  console.log(`full=${full}`);
  console.log(`e2e-args=${["--project=chromium-1440", ...(specs === "all" ? [] : specs)].join(" ")}`);
}
