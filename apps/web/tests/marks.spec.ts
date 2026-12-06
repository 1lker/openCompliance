import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { connectorMarks, frameworkMarks, markAssets } from "../src/ui/marks/manifest";
import { scanAccessibility } from "./support/accessibility";
import { mockConnectorCoverage, coverage as connectorCoverage } from "./support/connectorCoverage";
import { connector as inventoryConnector, routeInventory } from "./support/connectorInventory";
import { expectConnectorSlotsAligned, expectContained, expectLevelWithFirstLine, expectMarked, markOf, setAppearance, tokenColor, type Appearance } from "./support/marks";
import { mockPacks, mockRequirements, mockSession as mockViewSession } from "./support/marksViews";
import { mockTestCatalog } from "./support/testCatalog";

type Pack = components["schemas"]["PackSummary"];
type Connector = components["schemas"]["ConnectorInventoryItem"];

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const assetsDir = join(webRoot, "src/ui/marks/assets");
const shippedPacksDir = join(webRoot, "../api/framework-packs");
const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as {
  components: { schemas: { ConnectorProvider: { enum: string[] } } };
};
const datePattern = /^\d{4}-\d{2}-\d{2}$/;

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const soc2: Pack = {
  origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 33, mappedRequirementCount: 0,
  active: false, activation: null, recorded: null,
};
const custom: Pack = {
  ...soc2, origin: "custom", framework: "northwind-vendor-security", edition: "2026", name: "Northwind vendor security standard",
  requirementCount: 12, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-11-24T09:30:00Z" },
  recorded: { recordedByMemberId: operator.memberId, recordedAt: "2026-11-24T09:30:00Z" },
};
const github: Connector = {
  provider: "github", collection: "connected", health: "healthy", resources: ["northwind/payments-api"],
  secretReference: { source: "file", reference: "/run/secrets/github_app_key" }, previousSecretReference: null, rotatedAt: null,
  disconnected: null, lastAttemptAt: "2026-12-03T06:00:00Z", lastCompleteRunAt: "2026-12-03T06:00:00Z", lastRunCoverage: "complete",
  nextRunAt: "2026-12-04T06:00:00Z", collectedResource: null, secretProblem: null,
  actions: { validate: true, changeScope: true, rotateSecret: true },
};

function assetFiles() {
  return existsSync(assetsDir) ? readdirSync(assetsDir).filter((name) => !name.startsWith(".")) : [];
}

function expectProvenance(mark: { owner: string; sourceUrl: string; guidelinesUrl: string; rule: string; checkedOn: string }) {
  for (const value of [mark.owner, mark.sourceUrl, mark.guidelinesUrl, mark.rule]) expect(value.trim()).not.toBe("");
  expect(mark.checkedOn).toMatch(datePattern);
}

/** The words of a name that the browser drew across more than one line. */
function wordsSplitAcrossLines(name: Locator) {
  return name.evaluate((element) => {
    const split: string[] = [];
    const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.textContent ?? "";
      const word = /\S+/g;
      for (let match = word.exec(text); match; match = word.exec(text)) {
        const range = document.createRange();
        range.setStart(node, match.index);
        range.setEnd(node, match.index + match[0].length);
        if (new Set([...range.getClientRects()].map((rect) => Math.round(rect.top))).size > 1) split.push(match[0]);
      }
    }
    return split;
  });
}

async function open(page: Page, mode: Appearance, path: string, os: "light" | "dark" = "light") {
  await setAppearance(page, mode, os);
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.goto(path);
}

test("every file in the asset set has a manifest entry, and every manifest entry has its file", () => {
  const files = assetFiles();
  const listed = markAssets.map((asset) => asset.file);
  expect(files.filter((file) => !listed.includes(file))).toEqual([]);
  expect(listed.filter((file) => !files.includes(file))).toEqual([]);
  expect(new Set(listed).size).toBe(listed.length);
  for (const asset of markAssets) {
    expect(asset.kind).toBe("connector");
    expect(Object.hasOwn(connectorMarks, asset.id) && connectorMarks[asset.id as keyof typeof connectorMarks].decision).toBe("file");
    expectProvenance(asset);
  }
  for (const [provider, mark] of Object.entries(connectorMarks)) {
    if (mark.decision === "file") expect(markAssets.some((asset) => asset.id === provider)).toBe(true);
  }
});

test("every shipped framework and every connector has a decision, with the owner, its rule and when it was read", () => {
  const shipped = readdirSync(shippedPacksDir).filter((name) => name.endsWith(".json"))
    .map((name) => (JSON.parse(readFileSync(join(shippedPacksDir, name), "utf8")) as { framework: string }).framework);
  expect(shipped.length).toBeGreaterThan(0);
  expect(shipped.filter((id) => !Object.hasOwn(frameworkMarks, id))).toEqual([]);
  expect(Object.keys(connectorMarks).sort()).toEqual([...openapi.components.schemas.ConnectorProvider.enum].sort());

  // A framework owner's mark is never shown: every framework is our own text tile.
  for (const mark of Object.values(frameworkMarks)) {
    expect(mark.decision).toBe("monogram");
    expect(mark.text.trim()).not.toBe("");
    expectProvenance(mark);
  }
  for (const mark of Object.values(connectorMarks)) {
    expectProvenance(mark);
    if (mark.decision === "file") expect(mark.researchDecision).not.toBe("name-only");
    // Every connector names what it reads, so its tile has a glyph even where an owner's file is shown instead.
    expect(["code", "directory", "cloud", "chat", "mail"]).toContain(mark.tile);
  }
});

for (const mode of ["light", "dark"] as const) {
  test(`a shipped framework shows our own text tile and an unknown one the neutral tile, each before its name (${mode})`, { tag: "@matrix" }, async ({ page }) => {
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, packs: [soc2, custom], nextBefore: null },
    }));
    await open(page, mode, "/?view=frameworks");
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);

    const markIn = (name: string) => page.getByRole("row").filter({ hasText: name }).locator("[data-mark]");
    const shipped = markIn(soc2.name);
    await expect(shipped).toHaveAttribute("data-mark", "monogram");
    await expect(shipped.locator(".oc-mark-tile")).toHaveText("SOC 2");
    await expect(shipped.getByText(soc2.name, { exact: true })).toBeVisible();

    const unknown = markIn(custom.name);
    await expect(unknown).toHaveAttribute("data-mark", "fallback");
    await expect(unknown.locator(".oc-mark-tile")).toBeVisible();
    await expect(unknown.getByRole("link", { name: custom.name })).toBeVisible();

    // Nothing is an image, so nothing can show as a broken one; each tile comes before its name, beside it or above it.
    await expect(page.locator("[data-mark] img")).toHaveCount(0);
    for (const mark of [shipped, unknown]) {
      const tile = await mark.locator(".oc-mark-tile").boundingBox();
      const name = await mark.locator(".oc-mark-name").boundingBox();
      expect(tile && name && (tile.x + tile.width <= name.x || tile.y + tile.height <= name.y)).toBe(true);
    }
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(results.violations.map(({ id }) => id)).toEqual([]);
  });
}

test("a long name beside a mark in a narrow column wraps between its words, never inside one", { tag: "@matrix" }, async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 1024 });
  // Every shipped pack under its own name, and an imported one whose name holds a long word.
  const shipped = readdirSync(shippedPacksDir).filter((name) => name.endsWith(".json"))
    .map((name) => JSON.parse(readFileSync(join(shippedPacksDir, name), "utf8")) as { framework: string; edition: string; name: string })
    .map(({ framework, edition, name }) => ({ ...soc2, framework, edition, name }));
  const longWord = { ...custom, name: "Information and Communication Security Guide (Türkiye)" };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [...shipped, longWord], nextBefore: null },
  }));
  await open(page, "light", "/?view=frameworks");

  const marks = page.getByRole("table").locator("[data-mark]");
  await expect(marks).toHaveCount(shipped.length + 1);
  for (const mark of await marks.all()) {
    const name = mark.locator(".oc-mark-name");
    await expect(name).toBeVisible();
    // The table settles its column widths as rows arrive, so the check reads the settled layout.
    await expect.poll(() => wordsSplitAcrossLines(name)).toEqual([]);
  }
});

/**
 * The connectors the release supports, as an operator reads them in a list, with the form of mark each draws
 * and what its tile says it reads. The Connectors table lists only those with an inventory; connector coverage
 * lists all seven.
 */
const connectorRows = [
  { provider: "github", label: "GitHub", form: "file", reads: "code", inventory: true },
  { provider: "google_workspace", label: "Google Workspace", form: "tile", reads: "directory", inventory: true },
  { provider: "google_cloud", label: "Google Cloud", form: "tile", reads: "cloud", inventory: false },
  { provider: "slack", label: "Slack", form: "tile", reads: "chat", inventory: false },
  { provider: "email_domain", label: "Email domains", form: "tile", reads: "mail", inventory: false },
  { provider: "azure", label: "Azure", form: "tile", reads: "cloud", inventory: true },
  { provider: "aws", label: "AWS", form: "tile", reads: "cloud", inventory: true },
] as const;

type ConnectorRow = (typeof connectorRows)[number];

/**
 * Every row's mark is its form, and the glyphs say what each connector reads: connectors that read the same
 * kind of thing share one, and a connector that reads another kind has another, so the name tells rows apart.
 */
async function expectMarksByKind(rows: { row: ConnectorRow; name: Locator }[]) {
  for (const { row, name } of rows) await expectMarked(name, row.form);
  const tiles = rows.filter(({ row }) => row.form === "tile");
  const glyphs = await Promise.all(tiles.map(({ name }) => markOf(name).locator(".oc-mark-tile svg").innerHTML()));
  for (const [index, { row }] of tiles.entries()) {
    for (const [other, { row: otherRow }] of tiles.entries()) {
      expect(glyphs[index] === glyphs[other], `${row.label} and ${otherRow.label}`).toBe(row.reads === otherRow.reads);
    }
  }
}

test("in the Connectors table every name starts at one place and every mark is one square slot, GitHub's file and the tiles alike", { tag: "@matrix" }, async ({ page }) => {
  const listed = connectorRows.filter((row) => row.inventory);
  await mockViewSession(page);
  await routeInventory(page, operator, () => listed.map((row) => inventoryConnector(row.provider)));
  await setAppearance(page, "light");
  await page.goto("/?view=connectors");
  const table = page.getByRole("table", { name: "Connectors" });
  const rows = listed.map((row) => ({ row, name: table.getByText(row.label, { exact: true }) }));
  await expectConnectorSlotsAligned(rows.map(({ name }) => name));
  await expectMarksByKind(rows);
});

test("in connector coverage every connector's name starts at one place, in one square slot", { tag: "@matrix" }, async ({ page }) => {
  const view = connectorCoverage();
  const extra = connectorRows.slice(2).map(({ provider }) => ({
    provider, state: "not_set_up" as const, lastCompleteRunAt: null, tests: [], manualWithout: [],
  }));
  await mockConnectorCoverage(page, { ...view, connectors: [...view.connectors, ...extra] });
  await open(page, "light", "/connector-coverage");
  const table = page.getByRole("table", { name: "Connectors" });
  const rows = connectorRows.map((row) => ({ row, name: table.getByRole("link", { name: row.label, exact: true }) }));
  await expectConnectorSlotsAligned(rows.map(({ name }) => name));
  await expectMarksByKind(rows);
});

test("in the Tests list a GitHub test and another connector's test start their names at one place, in one square slot", { tag: "@matrix" }, async ({ page }) => {
  await mockViewSession(page);
  await mockTestCatalog(page);
  await setAppearance(page, "light");
  await page.goto("/?view=tests");
  const approval = page.getByRole("link", { name: "Change approval" });
  const twoStep = page.getByRole("link", { name: "Super admin 2-Step Verification" });
  const retired = page.getByText("github.retired-branch-protection", { exact: true });
  await expectConnectorSlotsAligned([approval, twoStep, retired]);
  await expectMarked(approval, "file");
  await expectMarked(twoStep, "tile");
  await expectMarked(retired, "file");
});

/** Titles long enough to run to several lines in the Tests list at every width. */
const longTitles = {
  github: "Every merged pull request was approved by someone other than its author, on its final changes, before it was merged",
  google: "Every selected super admin account is active, enrolled in 2-Step Verification and has it enforced by the tenant",
};

test("in the Tests list a name that wraps continues beside its mark, and the mark is level with the name's first line", { tag: "@matrix" }, async ({ page }) => {
  await mockViewSession(page);
  await mockTestCatalog(page, undefined, longTitles);
  await setAppearance(page, "light");
  await page.goto("/?view=tests");
  const github = page.getByRole("link", { name: longTitles.github });
  const google = page.getByRole("link", { name: longTitles.google });
  await expectMarked(github, "file");
  await expectMarked(google, "tile");
  await expectLevelWithFirstLine(github, { wraps: true });
  await expectLevelWithFirstLine(google, { wraps: true });
  await expectConnectorSlotsAligned([github, google]);
});

test("a test record's heading that wraps keeps its mark level with the heading's first line", { tag: "@matrix" }, async ({ page }) => {
  await mockViewSession(page);
  await mockTestCatalog(page, undefined, longTitles);
  await setAppearance(page, "light");
  await page.goto("/?view=tests&rule=google-workspace.selected-super-admin-2sv");
  const heading = page.getByRole("heading", { level: 2, name: longTitles.google });
  await expectMarked(heading, "tile", "lg");
  await expectLevelWithFirstLine(heading);
});

/** GitHub's two Invertocat files, with the SHA-256 each has in GitHub's own brand zip. */
const githubFiles = {
  light: { name: "github-invertocat-black.svg", sha256: "693d7abe6f899646cc2e96856723b45e95f71885a54910b2749f6decdf7e1ee1" },
  dark: { name: "github-invertocat-white.svg", sha256: "ccd84c89b1056345608fc3489357f8acc7397e49a3cdc2d418b6c8016911d47b" },
} as const;
const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");

/** Every appearance mode against the operating system's scheme, and the file each one draws. */
const appearances: { mode: Appearance; os: "light" | "dark"; shows: "light" | "dark" }[] = [
  { mode: "light", os: "light", shows: "light" },
  { mode: "light", os: "dark", shows: "light" },
  { mode: "dark", os: "light", shows: "dark" },
  { mode: "dark", os: "dark", shows: "dark" },
  { mode: "system", os: "light", shows: "light" },
  { mode: "system", os: "dark", shows: "dark" },
];

for (const { mode, os, shows } of appearances) {
  test(`GitHub's row draws GitHub's own ${shows === "light" ? "black" : "white"} file, as it was made, before its name (${mode} mode, ${os} system)`, { tag: "@matrix" }, async ({ page }) => {
    await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
    await open(page, mode, "/?view=connectors", os);
    if (mode === "system") await expect(page.locator("html")).not.toHaveAttribute("data-theme", /.*/);
    else await expect(page.locator("html")).toHaveAttribute("data-theme", mode);

    const mark = page.getByRole("table", { name: "Connectors" }).locator("[data-mark]");
    await expectMarked(mark.getByText("GitHub", { exact: true }), "file");

    // Both files are in the page; the one for this appearance is drawn and it decoded as an image, the other is hidden.
    const images = mark.locator("img");
    await expect(images).toHaveCount(2);
    const image = mark.locator("img:visible");
    await expect(image).toHaveAttribute("data-appearance", shows);
    await expect(mark.locator("img:not(:visible)")).toHaveAttribute("data-appearance", shows === "light" ? "dark" : "light");
    const shown = await image.evaluate((element: HTMLImageElement) => ({
      src: element.currentSrc, decoded: element.complete && element.naturalWidth > 0,
      box: element.getBoundingClientRect().toJSON(), filter: getComputedStyle(element).filter, opacity: getComputedStyle(element).opacity,
    }));
    expect(shown.decoded).toBe(true);

    // The file in the asset set, and the file the build serves, are the bytes GitHub published.
    const published = githubFiles[shows];
    const file = readFileSync(join(assetsDir, published.name));
    expect(sha256(file)).toBe(published.sha256);
    const served = await page.request.get(shown.src);
    expect(served.ok()).toBe(true);
    expect(sha256(await served.body())).toBe(published.sha256);

    // Drawn at the file's own proportions (its view box, 98 by 96), with no filter and no fade.
    const viewBox = /viewBox="0 0 (\d+) (\d+)"/.exec(file.toString("utf8"));
    expect(viewBox).not.toBeNull();
    const listed = markAssets.find((asset) => asset.file === published.name);
    expect({ width: listed?.width, height: listed?.height }).toEqual({ width: Number(viewBox?.[1]), height: Number(viewBox?.[2]) });
    expect(shown.box.width / shown.box.height).toBeCloseTo(Number(viewBox?.[1]) / Number(viewBox?.[2]), 2);
    expect(shown.filter).toBe("none");
    expect(shown.opacity).toBe("1");
  });
}

test("the name beside GitHub's file stays where it is while the file is still arriving", { tag: "@matrix" }, async ({ page }) => {
  let release = () => {};
  const arrived = new Promise<void>((resolve) => { release = resolve; });
  await page.route(/github-invertocat-.*\.svg/, async (route) => {
    await arrived;
    await route.continue();
  });
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
  await open(page, "light", "/?view=connectors");
  const name = page.getByRole("table", { name: "Connectors" }).getByText("GitHub", { exact: true });
  await expect(name).toBeVisible();
  const waiting = await name.boundingBox();
  release();
  await expect(page.getByRole("table", { name: "Connectors" }).locator("img:visible")).toHaveJSProperty("complete", true);
  const arrivedAt = await name.boundingBox();
  expect(arrivedAt?.x).toBeCloseTo(waiting?.x ?? -1, 0);
});

test("at 768 px in dark mode the framework tile and GitHub's white file draw before their names", { tag: "@matrix" }, async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 1024 });
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [soc2, custom], nextBefore: null },
  }));
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
  await open(page, "dark", "/?view=frameworks");
  const frameworks = page.getByRole("table");
  await expectMarked(frameworks.getByText(soc2.name, { exact: true }), "monogram");
  await expectMarked(frameworks.getByRole("link", { name: custom.name }), "fallback");

  await page.goto("/?view=connectors");
  const connectors = page.getByRole("table", { name: "Connectors" });
  await expectMarked(connectors.getByText("GitHub", { exact: true }), "file");
  await expect(connectors.locator("img:visible")).toHaveAttribute("data-appearance", "dark");
});

for (const mode of ["light", "dark"] as const) {
  test(`a text tile reads in the primary text colour, never the secondary one (${mode})`, { tag: "@matrix" }, async ({ page }) => {
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, packs: [soc2], nextBefore: null },
    }));
    await open(page, mode, "/?view=frameworks");
    const tile = page.getByRole("row").filter({ hasText: soc2.name }).locator(".oc-mark-tile");
    await expect(tile).toHaveText("SOC 2");
    const colour = await tile.locator("*").first().evaluate((element) => getComputedStyle(element).color);
    expect(colour).toBe(await tokenColor(page, "--color-text-primary"));
    expect(colour).not.toBe(await tokenColor(page, "--color-text-secondary"));
  });

  test(`a text tile stays a tile on the muted fill a selected row takes (${mode})`, { tag: "@matrix" }, async ({ page }) => {
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, packs: [soc2], nextBefore: null },
    }));
    await open(page, mode, "/?view=frameworks");
    const tile = page.getByRole("row").filter({ hasText: soc2.name }).locator(".oc-mark-tile");
    const fill = await tile.evaluate((element) => getComputedStyle(element).backgroundColor);
    expect(fill).not.toBe(await tokenColor(page, "--color-background-muted"));
    expect(fill).not.toBe("rgba(0, 0, 0, 0)");
  });
}

// A name beside a mark wraps at its words; one unbroken word wider than the room wraps inside the room it has,
// in a fixed-layout table cell (which clips what overflows it) and on a page (which would scroll sideways).
for (const width of [360, 768]) {
  test(`an unbroken name wider than its table cell wraps inside the cell, not past it, at ${width} px`, { tag: "@matrix" }, async ({ page }) => {
    await page.setViewportSize({ width, height: 1024 });
    const unbroken = { ...custom, name: "Northwind_Security_Baseline_2026" };
    const wide = { ...soc2, name: "Cybersecurity2026Framework" };
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, packs: [wide, unbroken], nextBefore: null },
    }));
    await open(page, "light", "/?view=frameworks");
    const table = page.getByRole("table");
    await expectContained(table.getByText(wide.name, { exact: true }));
    await expectContained(table.getByRole("link", { name: unbroken.name }));
  });
}

test("an unbroken rule ID beside a mark wraps inside its cell at 360 px", { tag: "@matrix" }, async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const ruleId = "google_workspace.selected_super_admin_2sv_enforcement";
  await mockViewSession(page);
  await mockTestCatalog(page, ruleId);
  await setAppearance(page, "light");
  await page.goto("/?view=tests");
  await expectContained(page.getByText(ruleId, { exact: true }));
});

test("an unbroken framework name beside a heading's mark wraps inside the page at 360 px", { tag: "@matrix" }, async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const name = "ISO27001_Annex_A_Controls_2022_Baseline_Edition";
  await mockViewSession(page);
  await mockPacks(page);
  await mockRequirements(page, name);
  await setAppearance(page, "light");
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022");
  const heading = page.getByRole("heading", { level: 2, name });
  await expectMarked(heading, "monogram", "lg");
  await expectContained(heading);
});
