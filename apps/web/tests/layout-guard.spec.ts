import { expect, test } from "@playwright/test";
import { ESLint } from "eslint";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const srcRoot = join(webRoot, "src");

function findCssOutsideUi(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    const rel = relative(srcRoot, full).replaceAll("\\", "/");
    if (entry.isDirectory()) {
      if (rel === "ui" || rel.startsWith("ui/")) continue;
      findCssOutsideUi(full, found);
    } else if (entry.isFile() && /\.(css|pcss|postcss|sss|scss|sass|less|styl|stylus)$/.test(entry.name)) {
      found.push(`src/${rel}`);
    }
  }
  return found.sort();
}

let srcLintResultsPromise: Promise<ESLint.LintResult[]> | undefined;

function lintSrc(): Promise<ESLint.LintResult[]> {
  srcLintResultsPromise ??= new ESLint({ cwd: webRoot }).lintFiles(["src"]);
  return srcLintResultsPromise;
}

test("no screen file outside src/ui violates oc-layout/screen-owns-no-layout", async () => {
  const results = await lintSrc();
  const violations = results.flatMap((result) =>
    result.messages
      .filter(({ ruleId }) => ruleId === "oc-layout/screen-owns-no-layout")
      .map(({ line, column, message }) => `${relative(webRoot, result.filePath)}:${line}:${column} ${message}`),
  );
  expect(violations, `${violations.length} oc-layout violations remain`).toEqual([]);
});

test("no file in src violates oc-layout/no-deep-heading or oc-layout/no-small-buttons", async () => {
  const results = await lintSrc();
  const violations = results.flatMap((result) =>
    result.messages
      .filter(({ ruleId }) => ruleId === "oc-layout/no-deep-heading" || ruleId === "oc-layout/no-small-buttons")
      .map(({ ruleId, line, column, message }) => `${relative(webRoot, result.filePath)}:${line}:${column} [${ruleId}] ${message}`),
  );
  expect(violations, `${violations.length} heading/button hierarchy violations remain`).toEqual([]);
});

test("eslint-suppressions.json has no oc-layout/*, no-restricted-imports, or no-restricted-syntax suppressions", () => {
  const suppressions = JSON.parse(
    readFileSync(join(webRoot, "eslint-suppressions.json"), "utf8"),
  ) as Record<string, Record<string, { count?: number }>>;

  const ocLayoutKeys: string[] = [];
  const restrictedImportKeys: string[] = [];
  let restrictedSyntaxTotal = 0;
  for (const [file, rules] of Object.entries(suppressions)) {
    for (const [rule, entry] of Object.entries(rules)) {
      if (rule.startsWith("oc-layout/")) ocLayoutKeys.push(`${file}:${rule}`);
      if (rule === "no-restricted-imports") restrictedImportKeys.push(`${file}:${rule}`);
      if (rule === "no-restricted-syntax") restrictedSyntaxTotal += entry.count ?? 0;
    }
  }

  expect(ocLayoutKeys).toEqual([]);
  expect(restrictedImportKeys).toEqual([]);
  expect(restrictedSyntaxTotal).toBe(0);
});

test("no stylesheet exists under src outside src/ui", () => {
  expect(findCssOutsideUi(srcRoot)).toEqual([]);
});
