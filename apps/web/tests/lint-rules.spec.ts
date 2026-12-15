import { expect, test } from "@playwright/test";
import { ESLint } from "eslint";
import { readFileSync } from "node:fs";
import { relative } from "node:path";
import { fileURLToPath } from "node:url";

const webRoot = fileURLToPath(new URL("..", import.meta.url));

/** The lines of `fixture` that ESLint flags when it lints the text as a file at `filePath` under src, and the lines marked "caught". */
async function lintFixture(
  fixture: string,
  options?: { filePath?: string; ruleFilter?: (ruleId: string | null) => boolean },
) {
  const filePath = options?.filePath ?? "src/lint-fixture/Screen.tsx";
  const ruleFilter = options?.ruleFilter ?? (() => true);
  const source = readFileSync(new URL(`./lint-fixtures/${fixture}`, import.meta.url), "utf8");
  const expected = source.split(/\r?\n/).flatMap((line, index) => (/\/\/ caught$|\{\/\* caught \*\/\}$/.test(line) ? [index + 1] : []));
  expect(expected.length).toBeGreaterThan(0);

  const [result] = await new ESLint({ cwd: webRoot }).lintText(source, { filePath });
  expect(result?.fatalErrorCount).toBe(0);
  const flagged = [
    ...new Set(
      result?.messages
        .filter(({ severity, ruleId }) => severity === 2 && ruleFilter(ruleId))
        .map(({ line }) => line),
    ),
  ].sort((a, b) => a - b);
  return { flagged, expected };
}

// The design-language rules in eslint.config.js match syntax, so a spelling they do not know slips
// through. The fixture holds every spelling they must catch, one per line, linted as a screen under src.
test("the feedback lint rules catch every spelling of a toast, an alert paragraph and a success banner", async () => {
  const { flagged, expected } = await lintFixture("feedback-screen.txt", {
    ruleFilter: (ruleId) => !ruleId?.startsWith("oc-layout/"),
  });
  expect(flagged).toEqual(expected);
});

// Astryx's Drawer is imported only under src/ui/overlay (DESIGN.md 1.6): a form drawer is FormDrawer, which builds
// the one footer, and a read-only side panel is InfoDrawer. The rule is on the import, so an alias, a constant, a
// computed prop and a spread cannot get past it.
test("the drawer lint rule refuses every import of Astryx's Drawer outside src/ui/overlay", async () => {
  const { flagged, expected } = await lintFixture("drawer-screen.txt", {
    ruleFilter: (ruleId) => !ruleId?.startsWith("oc-layout/"),
  });
  expect(flagged).toEqual(expected);
});

// LAYOUT-SPEC §7: oc-layout/screen-owns-no-layout catches every spacing/size prop, raw layout element,
// forbidden layout import, and Text type="body" or size prop outside src/ui.
test("the layout lint rule catches every spelling of layout props, raw elements, layout imports and Text size props", async () => {
  const { flagged, expected } = await lintFixture("layout-screen.txt", {
    ruleFilter: (ruleId) => ruleId === "oc-layout/screen-owns-no-layout",
  });
  expect(flagged).toEqual(expected);
});

// IAN-612: Heading level >= 4 is forbidden everywhere under src, and size="sm" action controls are forbidden outside src/ui.
test("the hierarchy lint rules catch deep headings and small action controls across all spellings", async () => {
  const { flagged, expected } = await lintFixture("hierarchy-screen.txt", {
    ruleFilter: (ruleId) => ruleId === "oc-layout/no-deep-heading" || ruleId === "oc-layout/no-small-buttons",
  });
  expect(flagged).toEqual(expected);
});

test("no-deep-heading applies inside src/ui while no-small-buttons permits small buttons inside src/ui", async () => {
  const eslint = new ESLint({ cwd: webRoot });
  const headingSource = [
    'import { Heading } from "@astryxdesign/core/Heading";',
    "export const ok = <Heading level={3}>Allowed</Heading>;",
    "export const deep = <Heading level={4}>Too deep</Heading>;",
  ].join("\n");
  const [uiHeading] = await eslint.lintText(headingSource, { filePath: "src/ui/Anything.tsx" });
  expect(
    uiHeading?.messages
      .filter(({ ruleId, severity }) => severity === 2 && ruleId === "oc-layout/no-deep-heading")
      .map(({ line }) => line),
  ).toEqual([3]);

  const buttonSource = [
    'import { Button } from "@astryxdesign/core/Button";',
    'import { MoreMenu } from "@astryxdesign/core/MoreMenu";',
    'export const a = <Button label="Copy" size="sm" />;',
    'export const b = <MoreMenu label="Actions" size="sm" items={[]} />;',
  ].join("\n");
  const [uiButton] = await eslint.lintText(buttonSource, { filePath: "src/ui/Anything.tsx" });
  expect(
    uiButton?.messages.filter(({ ruleId, severity }) => severity === 2 && ruleId === "oc-layout/no-small-buttons"),
  ).toEqual([]);

  const [screenButton] = await eslint.lintText(buttonSource, { filePath: "src/controls/Anything.tsx" });
  expect(
    screenButton?.messages
      .filter(({ ruleId, severity }) => severity === 2 && ruleId === "oc-layout/no-small-buttons")
      .map(({ line }) => line),
  ).toEqual([3, 4]);
});

test("a form drawer of a screen's own fails on its import, whatever its purpose is spelled as", async () => {
  const eslint = new ESLint({ cwd: webRoot });
  const spellings = [
    'purpose="form"',
    "purpose={FORM}",
    "purpose={kinds.form}",
    'purpose={flag ? "form" : "info"}',
    "{...props}",
    "",
  ];
  for (const spelling of spellings) {
    const source = [
      'import { Drawer as Sheet } from "@astryxdesign/core/Drawer";',
      `export const Screen = (props: object) => <Sheet isOpen label="Add risk" ${spelling}>Fields</Sheet>;`,
    ].join("\n");
    const [result] = await eslint.lintText(source, { filePath: "src/lint-fixture/Screen.tsx" });
    expect(result?.messages.map(({ ruleId, line }) => [ruleId, line]), spelling).toEqual([["no-restricted-imports", 1]]);
  }
});

test("only src/ui/overlay may import Astryx's Drawer, and FormDrawer and InfoDrawer pass", async () => {
  const eslint = new ESLint({ cwd: webRoot });
  const source = 'import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";\nexport const Panel = Drawer;\nexport const Header = DrawerHeader;\n';
  const errors = async (filePath: string) => {
    const [result] = await eslint.lintText(source, { filePath });
    return result?.messages.filter(({ severity }) => severity === 2).length;
  };
  expect(await errors("src/ui/overlay/Anything.tsx")).toBe(0);
  expect(await errors("src/ui/status/Anything.tsx")).toBeGreaterThan(0);
  expect(await errors("src/ui/Anything.tsx")).toBeGreaterThan(0);
  expect(await errors("src/main.tsx")).toBeGreaterThan(0);
  expect(await errors("src/handoff-package/Anything.tsx")).toBeGreaterThan(0);

  const results = await eslint.lintFiles([
    "src/ui/overlay/FormDrawer.tsx",
    "src/ui/overlay/InfoDrawer.tsx",
    "src/ui/overlay/PeekPanel.tsx",
  ]);
  expect(results.map(({ filePath, errorCount }) => [relative(webRoot, filePath).replaceAll("\\", "/"), errorCount])).toEqual([
    ["src/ui/overlay/FormDrawer.tsx", 0],
    ["src/ui/overlay/InfoDrawer.tsx", 0],
    ["src/ui/overlay/PeekPanel.tsx", 0],
  ]);
});
