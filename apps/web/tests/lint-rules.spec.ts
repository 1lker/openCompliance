import { expect, test } from "@playwright/test";
import { ESLint } from "eslint";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const webRoot = fileURLToPath(new URL("..", import.meta.url));

// The design-language rules in eslint.config.js match syntax, so a spelling they do not know slips
// through. The fixture holds every spelling they must catch, one per line, linted as a screen under src.
test("the feedback lint rules catch every spelling of a toast, an alert paragraph and a success banner", async () => {
  const source = readFileSync(new URL("./lint-fixtures/feedback-screen.txt", import.meta.url), "utf8");
  const expected = source.split("\n").flatMap((line, index) => (/\/\/ caught$|\{\/\* caught \*\/\}$/.test(line) ? [index + 1] : []));
  expect(expected.length).toBeGreaterThan(0);

  const [result] = await new ESLint({ cwd: webRoot }).lintText(source, { filePath: "src/lint-fixture/Screen.tsx" });
  expect(result?.fatalErrorCount).toBe(0);
  const flagged = [...new Set(result?.messages.filter(({ severity }) => severity === 2).map(({ line }) => line))].sort((a, b) => a - b);
  expect(flagged).toEqual(expected);
});
