import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { connectorMarks, frameworkMarks, markAssets } from "../src/ui/marks/manifest";
import { scanAccessibility } from "./support/accessibility";

type Pack = components["schemas"]["PackSummary"];
type Connector = components["schemas"]["ConnectorInventoryItem"];

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const assetsDir = join(webRoot, "src/ui/marks/assets");
const shippedPacksDir = join(webRoot, "../api/framework-packs");
const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as {
  components: { schemas: { ConnectorProvider: { enum: string[] } } };
};
const appearanceKey = "open-compliance.appearance";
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

async function open(page: Page, mode: "light" | "dark", path: string) {
  await page.addInitScript(({ key, appearance }) => window.localStorage.setItem(key, JSON.stringify(appearance)),
    { key: appearanceKey, appearance: { mode, accent: "monochrome" } });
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
    if (mark.decision === "name-only" && mark.researchDecision !== "name-only") expect(mark.nameOnlyReason?.trim()).toBeTruthy();
  }
});

for (const mode of ["light", "dark"] as const) {
  test(`a shipped framework shows our own text tile and an unknown one the neutral tile, each before its name (${mode})`, async ({ page }) => {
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

test("a long name beside a mark in a narrow column wraps between its words, never inside one", async ({ page }) => {
  await page.setViewportSize({ width: 768, height: 1024 });
  const longName = { ...soc2, name: "SOC 2 Security (Common Criteria)" };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [longName, custom], nextBefore: null },
  }));
  await open(page, "light", "/?view=frameworks");

  const marks = page.getByRole("table").locator("[data-mark]");
  await expect(marks).toHaveCount(2);
  for (const mark of await marks.all()) {
    const name = mark.locator(".oc-mark-name");
    await expect(name).toBeVisible();
    expect(await wordsSplitAcrossLines(name)).toEqual([]);
  }
});

test("a connector with a name-only decision shows its name alone, with no tile or image", async ({ page }) => {
  const google: Connector = { ...github, provider: "google_workspace", resources: [] };
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [google] } }));
  await open(page, "light", "/?view=connectors");
  const mark = page.getByRole("table", { name: "Connectors" }).locator("[data-mark]");
  await expect(mark).toHaveAttribute("data-mark", "name-only");
  await expect(mark.getByText("Google Workspace", { exact: true })).toBeVisible();
  await expect(mark.locator(".oc-mark-tile, img")).toHaveCount(0);
});

/** GitHub's two Invertocat files, with the SHA-256 each has in GitHub's own brand zip. */
const githubFiles = {
  light: { name: "github-invertocat-black.svg", sha256: "693d7abe6f899646cc2e96856723b45e95f71885a54910b2749f6decdf7e1ee1" },
  dark: { name: "github-invertocat-white.svg", sha256: "ccd84c89b1056345608fc3489357f8acc7397e49a3cdc2d418b6c8016911d47b" },
} as const;
const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");

for (const mode of ["light", "dark"] as const) {
  test(`GitHub's row shows GitHub's own ${mode === "light" ? "black" : "white"} file, drawn as it was made, beside its name (${mode})`, async ({ page }) => {
    await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
    await open(page, mode, "/?view=connectors");
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);

    const mark = page.getByRole("table", { name: "Connectors" }).locator("[data-mark]");
    await expect(mark).toHaveAttribute("data-mark", "file");
    await expect(mark.getByText("GitHub", { exact: true })).toBeVisible();

    // One of the two files is drawn, the one for this appearance, and it decoded as an image.
    const image = mark.locator("img:visible");
    await expect(image).toHaveCount(1);
    await expect(image).toHaveAttribute("data-appearance", mode);
    const shown = await image.evaluate((element: HTMLImageElement) => ({
      src: element.currentSrc, decoded: element.complete && element.naturalWidth > 0,
      box: element.getBoundingClientRect().toJSON(), filter: getComputedStyle(element).filter, opacity: getComputedStyle(element).opacity,
    }));
    expect(shown.decoded).toBe(true);

    // The file in the asset set, and the file the build serves, are the bytes GitHub published.
    const published = githubFiles[mode];
    const file = readFileSync(join(assetsDir, published.name));
    expect(sha256(file)).toBe(published.sha256);
    const served = await page.request.get(shown.src);
    expect(served.ok()).toBe(true);
    expect(sha256(await served.body())).toBe(published.sha256);

    // Drawn at the file's own proportions (its view box, 98 by 96), with no filter and no fade.
    const viewBox = /viewBox="0 0 (\d+) (\d+)"/.exec(file.toString("utf8"));
    expect(viewBox).not.toBeNull();
    expect(shown.box.width / shown.box.height).toBeCloseTo(Number(viewBox?.[1]) / Number(viewBox?.[2]), 2);
    expect(shown.filter).toBe("none");
    expect(shown.opacity).toBe("1");
  });
}
