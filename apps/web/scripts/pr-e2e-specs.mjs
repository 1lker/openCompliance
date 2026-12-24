#!/usr/bin/env node
// Picks the browser tests a pull request runs, from the files it changes (one path per line on
// stdin, relative to the repository root). Prints "all" when a change can reach every screen,
// otherwise the spec files to run, one per line, relative to apps/web:
// - the core set below, which opens every route and the shell for every role;
// - every spec file the pull request changes;
// - for a changed feature folder src/<name>/ or a top-level src/<Name>.tsx, the spec files whose
//   name starts with that folder's or file's name (src/risk-register/* -> tests/risk-register*.spec.ts).
// Main, the nightly run and a manual run still run every test (see .github/workflows/checks.yml).
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const webRoot = fileURLToPath(new URL("../", import.meta.url));
const testsDir = `${webRoot}tests`;

export const CORE_SPECS = [
  "tests/workspace-routes.spec.ts",
  "tests/sign-in-and-recovery.spec.ts",
  "tests/role-start-screens.spec.ts",
  "tests/home.spec.ts",
];

// A change here can reach every screen, so the pull request runs every test.
const SHARED = [
  /^\.github\/workflows\/checks\.yml$/,
  /^apps\/web\/scripts\/pr-e2e-specs\.mjs$/,
  /^apps\/web\/(package\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|vite\.config\.ts|playwright\.config\.ts|tsconfig\.json|index\.html)$/,
  /^apps\/web\/tests\/(support|fixtures)\//,
  /^apps\/web\/tests\/[^/]+\.ts$/,
  /^apps\/web\/src\/(api\.ts|App\.tsx|main\.tsx|WorkspaceShell\.tsx|appearance\.tsx)$/,
  /^apps\/web\/src\/(ui|data|routes|workspace-session|shell|generated)\//,
];

const kebab = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1-$2").toLowerCase();

export function selectSpecs(changed, specFiles) {
  const selected = new Set(CORE_SPECS.filter((spec) => specFiles.includes(spec.slice("tests/".length))));
  for (const file of changed) {
    if (/^apps\/web\/tests\/[^/]+\.spec\.ts$/.test(file)) {
      if (existsSync(`${webRoot}${file.slice("apps/web/".length)}`)) selected.add(file.slice("apps/web/".length));
      continue;
    }
    // tests/policy-markdown.spec.ts reads these templates.
    if (file.startsWith("apps/api/policy-templates/") && specFiles.includes("policy-markdown.spec.ts")) {
      selected.add("tests/policy-markdown.spec.ts");
      continue;
    }
    if (SHARED.some((pattern) => pattern.test(file))) return "all";
    const feature = /^apps\/web\/src\/([^/]+)\//.exec(file)?.[1]
      ?? /^apps\/web\/src\/([^/.]+)\.tsx?$/.exec(file)?.[1];
    if (!feature) continue;
    const prefix = kebab(feature).replace(/s$/, "");
    for (const spec of specFiles) if (spec.startsWith(prefix)) selected.add(`tests/${spec}`);
  }
  return [...selected].sort();
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const changed = readFileSync(0, "utf8").split("\n").map((line) => line.trim()).filter(Boolean);
  const specFiles = readdirSync(testsDir).filter((name) => name.endsWith(".spec.ts"));
  const result = selectSpecs(changed, specFiles);
  process.stdout.write(result === "all" ? "all\n" : `${result.join("\n")}\n`);
}
