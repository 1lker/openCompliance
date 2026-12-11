import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { drawableAssets } from "../src/ui/marks/form";
import { connectorMarks, frameworkMarks, markAssets, scannerMarks, vendorMarks, type MarkKind } from "../src/ui/marks/manifest";
import { scanAccessibility } from "./support/accessibility";
import { expectContained, manifestForm, markOf, setAppearance, type Appearance } from "./support/marks";
import { mockPacks, mockRequirements, mockSession as mockViewSession } from "./support/marksViews";
import { person } from "./support/people";
import { mockTestCatalog } from "./support/testCatalog";

type Pack = components["schemas"]["PackSummary"];
type Connector = components["schemas"]["ConnectorInventoryItem"];
type Vendor = components["schemas"]["Vendor"];
type VendorDetail = components["schemas"]["VendorDetail"];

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
  provider: "github", collection: "connected", health: "healthy", healthReason: null, resources: ["northwind/payments-api"],
  secretReference: { source: "file", reference: "/run/secrets/github_app_key" }, previousSecretReference: null, rotatedAt: null,
  disconnected: null, lastAttemptAt: "2026-12-03T06:00:00Z", lastCompleteRunAt: "2026-12-03T06:00:00Z", lastRunCoverage: "complete",
  nextRunAt: "2026-12-04T06:00:00Z", collectedResource: null, secretProblem: null,
  actions: { validate: true, changeScope: true, rotateSecret: true },
};
const nonBrandProviders = new Set(["email_domain", "people_joins"]);
const emptyPeopleJoins: components["schemas"]["PeopleJoinsStatus"] = {
  access: operator,
  health: "not_configured",
  hrRosterSources: null,
  latestScreeningImport: null,
  latestTrainingImport: null,
  apiTrainingSnapshots: [],
  latestRun: null,
  setupNote: "No direct pre-employment screening connector exists until a vendor confirms a read-only credential.",
};

/** The owner's files for one framework, connector or catalog vendor, in the order the manifest lists them. */
const filesOf = (kind: MarkKind, id: string) => markAssets.filter((asset) => asset.kind === kind && asset.id === id);

/** Every shipped pack's framework, edition and name, as the release ships them. */
const shippedInfos = readdirSync(shippedPacksDir).filter((name) => name.endsWith(".json"))
  .map((name) => JSON.parse(readFileSync(join(shippedPacksDir, name), "utf8")) as { framework: string; edition: string; name: string });
const asPack = ({ framework, edition, name }: { framework: string; edition: string; name: string }): Pack => ({ ...soc2, framework, edition, name });
/**
 * A framework the manifest draws as our own text tile (a shipped pack if one uses a tile, otherwise a manifest
 * framework whose pack has not shipped yet), and the widest shipped pack it draws as its owner's file.
 */
const tileInfo = shippedInfos.find(({ framework }) => manifestForm("framework", framework) === "monogram")
  ?? (() => {
    const entry = Object.entries(frameworkMarks).find(([, mark]) => mark.decision === "monogram");
    return entry ? { framework: entry[0], edition: "2026", name: `${entry[1].text} standard` } : undefined;
  })();
const tilePack = tileInfo ? asPack(tileInfo) : null;

/** The size a file says it is: an SVG's view box (or its width and height), a PNG's pixel size. */
function sizeOf(file: string, bytes: Buffer) {
  if (file.endsWith(".png")) return { width: bytes.readUInt32BE(16), height: bytes.readUInt32BE(20) };
  const root = /<svg\b[^>]*>/.exec(bytes.toString("utf8"))?.[0] ?? "";
  const box = /viewBox="\s*[-\d.]+[\s,]+[-\d.]+[\s,]+([\d.]+)[\s,]+([\d.]+)\s*"/.exec(root);
  if (box) return { width: Number(box[1]), height: Number(box[2]) };
  return { width: Number(/\swidth="([\d.]+)/.exec(root)?.[1]), height: Number(/\sheight="([\d.]+)/.exec(root)?.[1]) };
}

function assetFiles() {
  return existsSync(assetsDir) ? readdirSync(assetsDir).filter((name) => !name.startsWith(".")) : [];
}

function expectProvenance(mark: { owner: string; sourceUrl: string; guidelinesUrl: string; rule: string; checkedOn: string }) {
  for (const value of [mark.owner, mark.sourceUrl, mark.guidelinesUrl, mark.rule]) expect(value.trim()).not.toBe("");
  expect(mark.checkedOn).toMatch(datePattern);
}

async function prepareSession(page: Page, mode: Appearance, os: "light" | "dark" = "light") {
  await setAppearance(page, mode, os);
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function open(page: Page, mode: Appearance, path: string, os: "light" | "dark" = "light") {
  await prepareSession(page, mode, os);
  await page.goto(path);
}

test("every file in the asset set has a manifest entry, and every manifest entry has its file", () => {
  const files = assetFiles();
  const listed = markAssets.map((asset) => asset.file);
  expect(files.length).toBeGreaterThan(0);
  expect(files.filter((file) => !listed.includes(file))).toEqual([]);
  expect(listed.filter((file) => !files.includes(file))).toEqual([]);
  const byFile = markAssets.map((asset) => `${asset.kind}:${asset.id}:${asset.file}`);
  expect(new Set(byFile).size).toBe(byFile.length);
  const byTheme = markAssets.map((asset) => `${asset.kind}:${asset.id}:${asset.theme}`);
  expect(new Set(byTheme).size).toBe(byTheme.length);
  for (const asset of markAssets) {
    const decisions: Record<string, { decision: string }> =
      asset.kind === "framework" ? frameworkMarks
        : asset.kind === "connector" ? connectorMarks
          : asset.kind === "scanner" ? scannerMarks
            : vendorMarks;
    expect(Object.hasOwn(decisions, asset.id) && decisions[asset.id]?.decision, asset.file).toBe("file");
    expectProvenance(asset);
  }
  const connectorFileIds = Object.entries(connectorMarks).filter(([, mark]) => mark.decision === "file").map(([provider]) => provider);
  expect(connectorFileIds.length).toBeGreaterThan(0);
  for (const provider of connectorFileIds) {
    expect(drawableAssets(filesOf("connector", provider)), provider).not.toBeNull();
  }
  const frameworkFileIds = Object.entries(frameworkMarks).filter(([, mark]) => mark.decision === "file").map(([framework]) => framework);
  expect(frameworkFileIds.length).toBeGreaterThan(0);
  for (const framework of frameworkFileIds) {
    expect(drawableAssets(filesOf("framework", framework)), framework).not.toBeNull();
  }
  const vendorFileIds = Object.entries(vendorMarks).filter(([, mark]) => mark.decision === "file").map(([vendor]) => vendor);
  expect(vendorFileIds.length).toBeGreaterThan(0);
  for (const vendor of vendorFileIds) {
    expect(drawableAssets(filesOf("vendor", vendor)), vendor).not.toBeNull();
  }
  const scannerFileIds = Object.entries(scannerMarks).filter(([, mark]) => mark.decision === "file").map(([scanner]) => scanner);
  expect(scannerFileIds.length).toBeGreaterThan(0);
  for (const scanner of scannerFileIds) {
    expect(drawableAssets(filesOf("scanner", scanner)), scanner).not.toBeNull();
  }
});

test("each entry carries its file's own size, and no file holds a script, an event handler or a reference outside itself", () => {
  expect(markAssets.length).toBeGreaterThan(0);
  for (const asset of markAssets) {
    const bytes = readFileSync(join(assetsDir, asset.file));
    const size = sizeOf(asset.file, bytes);
    expect(size.width, asset.file).toBeCloseTo(asset.width, 2);
    expect(size.height, asset.file).toBeCloseTo(asset.height, 2);
    if (!asset.file.endsWith(".svg")) continue;
    const text = bytes.toString("utf8");
    expect(text, asset.file).not.toMatch(/<script|<foreignObject|<image|<iframe|<use\b[^>]*href=["'](?!#)|\son[a-z]+\s*=|javascript:|@import|url\(\s*["']?(?!#)/i);
    expect(text, asset.file).not.toMatch(/\s(?:xlink:)?href\s*=\s*["'](?!#)/i);
  }
});

test("every shipped framework and every owned connector uses its owner's file, with the owner, its rule and when it was read", () => {
  const shipped = shippedInfos.map(({ framework }) => framework);
  expect(shipped.length).toBeGreaterThan(0);
  expect(shipped.filter((id) => !Object.hasOwn(frameworkMarks, id))).toEqual([]);
  for (const id of shipped) {
    expect(frameworkMarks[id]?.decision, id).toBe("file");
  }

  const providers = openapi.components.schemas.ConnectorProvider.enum;
  expect(providers.length).toBeGreaterThan(0);
  expect(providers).toContain("email_domain");
  expect(providers).toContain("people_joins");
  expect(Object.keys(connectorMarks).sort()).toEqual([...providers].sort());

  // A framework shows its owner's file or our own text tile, and always has the tile's text.
  for (const mark of Object.values(frameworkMarks)) {
    expect(["file", "monogram"]).toContain(mark.decision);
    expect(mark.text.trim()).not.toBe("");
    expectProvenance(mark);
  }
  for (const [provider, mark] of Object.entries(connectorMarks)) {
    expectProvenance(mark);
    if (nonBrandProviders.has(provider)) {
      expect(mark.decision, provider).toBe("tile");
      expect(mark.researchDecision, provider).toBe("name-only");
    } else {
      expect(mark.decision, provider).toBe("file");
      expect(mark.researchDecision, provider).toBe(provider === "github" ? "use-monochrome-mark" : "use-official-mark");
    }
    // Every connector names what it reads, so its tile has a glyph even where an owner's file is shown instead.
    expect(["code", "directory", "cloud", "chat", "mail"]).toContain(mark.tile);
  }
  expect(Object.keys(vendorMarks)).toEqual(expect.arrayContaining(["posthog", "sentry", "resend"]));
  for (const [vendor, mark] of Object.entries(vendorMarks)) {
    expect(mark.decision, vendor).toBe("file");
    expectProvenance(mark);
  }
  expect(Object.keys(scannerMarks)).toEqual(expect.arrayContaining(["prowler"]));
  for (const [scanner, mark] of Object.entries(scannerMarks)) {
    expect(mark.decision, scanner).toBe("file");
    expectProvenance(mark);
  }
});

for (const mode of ["light", "dark"] as const) {
  test(`a framework the manifest draws as a text tile shows it, and an unknown one the neutral tile, each before its name (${mode})`, async ({ page }) => {
    test.skip(!tilePack, "every framework in the manifest has its owner's file");
    const tile = tilePack!;
    await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
      json: { access: operator, packs: [tile, custom], nextBefore: null },
    }));
    await open(page, mode, "/?view=frameworks");
    await expect(page.locator("html")).toHaveAttribute("data-theme", mode);

    const markIn = (name: string) => page.getByRole("row").filter({ hasText: name }).locator("[data-mark]");
    const shipped = markIn(tile.name);
    await expect(shipped).toHaveAttribute("data-mark", "monogram");
    await expect(shipped.locator(".oc-mark-tile")).toHaveText(frameworkMarks[tile.framework]!.text);
    await expect(shipped.getByText(tile.name, { exact: true })).toBeVisible();

    const unknown = markIn(custom.name);
    await expect(unknown).toHaveAttribute("data-mark", "fallback");
    await expect(unknown.locator(".oc-mark-tile")).toBeVisible();
    await expect(unknown.getByRole("link", { name: custom.name })).toBeVisible();

    // Neither is an image, so neither can show as a broken one; each tile comes before its name, beside it or above it.
    await expect(page.locator("[data-mark] img")).toHaveCount(0);
    for (const mark of [shipped, unknown]) {
      await expect.poll(async () => {
        const symbol = await mark.locator(".oc-mark-tile").boundingBox();
        const name = await mark.locator(".oc-mark-name").boundingBox();
        return Boolean(symbol && name && (symbol.x + symbol.width <= name.x || symbol.y + symbol.height <= name.y));
      }).toBe(true);
    }
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(results.violations.map(({ id }) => id)).toEqual([]);
  });
}

const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");

/** GitHub's files in the asset set, light and dark, as the manifest lists them. */
const githubFiles = filesOf("connector", "github");

/**
 * Every image in `images` decodes, is the appearance the manifest lists its file for, and is, as the build serves it,
 * the file in the asset set byte for byte. `expected` are the manifest entries these images are, each drawn once
 * (several entries may share one owner file); the build serves a file as its name and a hash.
 */
async function expectServedAsShipped(page: Page, images: Locator, expected: typeof markAssets) {
  expect(expected.length).toBeGreaterThan(0);
  await expect(images).toHaveCount(expected.length);
  await expect.poll(
    () => images.evaluateAll((items) => Promise.all(items.map(async (item) => {
      const img = item as HTMLImageElement;
      if (!img.currentSrc || !img.complete || img.naturalWidth <= 0) return false;
      return img.decode().then(() => true, () => false);
    }))),
    { timeout: test.info().timeout },
  ).toEqual(expected.map(() => true));
  const shown = await images.evaluateAll((items) => items.map((item) => ({
    src: (item as HTMLImageElement).currentSrc,
    appearance: (item as HTMLImageElement).dataset.appearance,
    width: item.getAttribute("width"),
    height: item.getAttribute("height"),
  })));
  const byLongestFile = [...expected].sort((a, b) => b.file.length - a.file.length);
  const expectedCounts = new Map<string, number>();
  for (const asset of expected) {
    const key = `${asset.file}:${asset.theme}`;
    expectedCounts.set(key, (expectedCounts.get(key) ?? 0) + 1);
  }
  const seenCounts = new Map<string, number>();
  const uniqueSources = new Map<string, string>();
  for (const image of shown) {
    const served = new URL(image.src).pathname.split("/").pop() ?? "";
    const matching = byLongestFile.filter(({ file }) => served.startsWith(`${file.replace(/\.[^.]+$/, "")}-`) && served.endsWith(file.slice(file.lastIndexOf("."))));
    const asset = matching.find(({ theme }) => theme === image.appearance) ?? matching[0];
    expect(asset, served).toBeDefined();
    if (!asset) continue;
    expect(image.appearance, asset.file).toBe(asset.theme);
    expect(image.width, asset.file).toBe(String(Math.round(asset.width)));
    expect(image.height, asset.file).toBe(String(Math.round(asset.height)));
    const key = `${asset.file}:${asset.theme}`;
    seenCounts.set(key, (seenCounts.get(key) ?? 0) + 1);
    if (!uniqueSources.has(image.src)) uniqueSources.set(image.src, asset.file);
  }
  await Promise.all([...uniqueSources].map(async ([src, file]) => {
    const response = await page.request.get(src);
    expect(response.ok(), file).toBe(true);
    expect(sha256(await response.body()), file).toBe(sha256(readFileSync(join(assetsDir, file))));
  }));
  expect(Object.fromEntries(seenCounts)).toEqual(Object.fromEntries(expectedCounts));
}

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
  test(`GitHub's row draws GitHub's own ${shows} file, as it was made, before its name (${mode} mode, ${os} system)`, { tag: "@webkit" }, async ({ page }) => {
    await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
    await page.route(/\/api\/people-joins$/, (route) => route.fulfill({ json: emptyPeopleJoins }));
    await open(page, mode, "/?view=connectors", os);
    if (mode === "system") await expect(page.locator("html")).not.toHaveAttribute("data-theme", /.*/);
    else await expect(page.locator("html")).toHaveAttribute("data-theme", mode);

    const name = page.getByRole("table", { name: "Connectors" }).getByText("GitHub", { exact: true });
    const mark = markOf(name);
    await expect(mark).toHaveAttribute("data-mark", "file");
    await expect(name).toBeVisible();

    // Both files are in the page; the one for this appearance is drawn and it decoded as an image, the other is hidden.
    await expect(mark.locator("img")).toHaveCount(githubFiles.length);
    const image = mark.locator("img:visible");
    await expect(image).toHaveCount(1);
    await expect(image).toHaveAttribute("alt", "");
    await expect(image).toHaveAttribute("data-appearance", shows);
    await expect(mark.locator("img:not(:visible)")).toHaveAttribute("data-appearance", shows === "light" ? "dark" : "light");

    // The file in the asset set, and the file the build serves, are the same bytes.
    await expectServedAsShipped(page, mark.locator("img"), githubFiles);
  });
}

/** Every owner's file, for both appearances, is served as shipped and decodes: the Connectors table lists every connector. */
test("every connector's owner file is served as shipped and decodes", { tag: "@webkit" }, async ({ page }) => {
  const ownedProviders = openapi.components.schemas.ConnectorProvider.enum.filter((provider) => !nonBrandProviders.has(provider));
  const expected = markAssets.filter((asset) => asset.kind === "connector");
  expect(ownedProviders.length).toBeGreaterThan(0);
  expect([...new Set(expected.map((asset) => asset.id))].sort()).toEqual([...ownedProviders].sort());
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
  await page.route(/\/api\/people-joins$/, (route) => route.fulfill({ json: emptyPeopleJoins }));
  await open(page, "light", "/?view=connectors");
  const table = page.getByRole("table", { name: "Connectors" });
  await expectServedAsShipped(page, table.locator("[data-mark] img"), expected);
});

/** Every framework owner file, for both appearances, is served as shipped and decodes. */
test("every framework's owner file is served as shipped and decodes", { tag: "@webkit" }, async ({ page }) => {
  const packs = Object.entries(frameworkMarks)
    .filter(([, mark]) => mark.decision === "file")
    .map(([framework, mark]) => asPack({ framework, edition: "2026", name: mark.text }));
  const shippedIds = shippedInfos.map(({ framework }) => framework);
  expect(shippedIds.length).toBeGreaterThan(0);
  expect(packs.map(({ framework }) => framework)).toEqual(expect.arrayContaining(shippedIds));
  const expected = markAssets.filter((asset) => asset.kind === "framework");
  expect([...new Set(expected.map((asset) => asset.id))].sort()).toEqual(packs.map(({ framework }) => framework).sort());
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs, nextBefore: null },
  }));
  await open(page, "light", "/?view=frameworks");
  const table = page.getByRole("table");
  await expectServedAsShipped(page, table.locator("[data-mark] img"), expected);
});

/** Every vendor owner file, for both appearances, is served as shipped and decodes. */
test("every vendor's owner file is served as shipped and decodes", { tag: "@webkit" }, async ({ page }) => {
  const vendorIds = Object.keys(vendorMarks);
  expect(vendorIds.length).toBeGreaterThan(0);
  const expected = markAssets.filter((asset) => asset.kind === "vendor");
  expect([...new Set(expected.map((asset) => asset.id))].sort()).toEqual([...vendorIds].sort());
  const priya = person(operator.memberId, "Priya Shah");
  const detailFor = (vendorId: string): VendorDetail => {
    const vendor: Vendor = {
      id: vendorId,
      name: `Vendor ${vendorId}`,
      service: "Hosted service",
      ownerMemberId: operator.memberId,
      owner: priya,
      status: "in_use",
      dataShared: "internal",
      processingRole: "processor",
      country: "United States",
      contractReference: null,
      contractSignedOn: null,
      dpaReference: null,
      dpaSignedOn: null,
      dpaExemptionReason: null,
      tier: "medium",
      tierAnswers: {},
      tierAssessedOn: "2026-12-01",
      lastReviewedOn: null,
      nextReviewOn: "2027-12-01",
      reviewState: "upcoming",
      certificateState: "no_certificate",
      certificateName: null,
      certificateExpiresOn: null,
      approvedOn: "2026-12-01",
      approvedByMemberId: operator.memberId,
      approvedBy: priya,
      approvalConditions: null,
      endedOn: null,
      dataDisposition: null,
      dispositionConfirmation: null,
      legalEntity: null,
      website: null,
      trustPageUrl: null,
      securityPageUrl: null,
      dpaUrl: null,
      subprocessorsUrl: null,
      catalogVendorId: vendorId,
      change: "created",
      revision: 1,
      createdAt: "2026-12-01T09:00:00Z",
      createdByMemberId: operator.memberId,
      revisedAt: "2026-12-01T09:00:00Z",
      revisedByMemberId: operator.memberId,
      revisedBy: priya,
    };
    return {
      access: operator,
      tiering: {
        formatVersion: 1,
        note: "Defaults.",
        dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
        questions: [],
        tiers: [{ id: "medium", reviewInterval: "yearly", reviewMustExamineOneOf: ["report"], source: "GDPR Art. 28" }],
      },
      vendor,
      reviews: [],
      revisions: [vendor],
      revisionsNextBefore: null,
    };
  };
  const byRecordId = new Map(vendorIds.map((vendorId, index) => [String(index + 1), vendorId]));
  await page.route(/\/api\/vendors\/([^/?]+)$/, (route) => {
    const recordId = route.request().url().split("/").pop() ?? "";
    const vendorId = byRecordId.get(recordId) ?? recordId;
    return route.fulfill({ json: detailFor(vendorId) });
  });
  await prepareSession(page, "light");
  for (const [recordId, vendorId] of byRecordId) {
    await page.goto(`/vendors?vendor=${recordId}`);
    const heading = page.getByRole("heading", { level: 1, name: `Vendor ${vendorId}` });
    await expect(heading).toBeVisible();
    const mark = markOf(heading);
    await expect(mark).toHaveAttribute("data-mark", "file");
    await expect(mark.locator("img:visible")).toHaveCount(1);
    await expect(mark.locator("img:visible")).toHaveAttribute("alt", "");
    await expectServedAsShipped(page, mark.locator("img"), filesOf("vendor", vendorId));
  }
});

/** Every scanner owner file, for both appearances, is served as shipped and decodes. */
test("every scanner's owner file is served as shipped and decodes", { tag: "@webkit" }, async ({ page }) => {
  const scannerIds = Object.keys(scannerMarks);
  expect(scannerIds).toEqual(expect.arrayContaining(["prowler"]));
  const expected = markAssets.filter((asset) => asset.kind === "scanner");
  expect([...new Set(expected.map((asset) => asset.id))].sort()).toEqual([...scannerIds].sort());
  await page.route(/\/api\/prowler-imports\/settings(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      settings: {
        expectedAccountId: "111122223333",
        accountSource: "prowler_settings",
        configuredAwsConnectorAccountId: null,
        declaredAccountId: "111122223333",
        accountLocked: false,
        expectedChecks: [],
        expectedRegions: [],
        expectedServices: [],
        updatedByMemberId: operator.memberId,
        updatedAt: "2026-12-08T09:00:00Z",
      },
      supportedVersionRange: "5.51.0..=5.54.0",
      supportedReleases: [],
    },
  }));
  await page.route(/\/api\/prowler-imports(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, imports: [], nextAfter: null },
  }));
  await open(page, "light", "/prowler-scans");
  const heading = page.getByRole("heading", { level: 1, name: "Prowler scans" });
  await expect(heading).toBeVisible();
  const mark = markOf(heading);
  await expect(mark).toHaveAttribute("data-mark", "file");
  await expect(mark.locator("img:visible")).toHaveCount(1);
  await expect(mark.locator("img:visible")).toHaveAttribute("alt", "");
  await expectServedAsShipped(page, mark.locator("img"), filesOf("scanner", "prowler"));
});

test("the name beside GitHub's file stays where it is while the file is still arriving", async ({ page }) => {
  let release = () => {};
  const arrived = new Promise<void>((resolve) => { release = resolve; });
  const stems = githubFiles.map((asset) => asset.file.replace(/\.[^.]+$/, ""));
  const name = page.getByRole("table", { name: "Connectors" }).getByText("GitHub", { exact: true });
  const mark = markOf(name);
  let waiting: Awaited<ReturnType<Locator["boundingBox"]>> = null;
  await page.route(new RegExp(`(?:${stems.join("|")})-[^/]*$`), async (route) => {
    await arrived;
    await route.continue();
  });
  try {
    await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
    await page.route(/\/api\/people-joins$/, (route) => route.fulfill({ json: emptyPeopleJoins }));
    await open(page, "light", "/?view=connectors");
    await expect(name).toBeVisible();
    await page.evaluate(() => document.fonts.ready);
    await expect.poll(
      () => mark.evaluate((githubMark) => {
        const table = githubMark.closest("table, [role='table']");
        if (!table) return false;
        return [...table.querySelectorAll<HTMLImageElement>("[data-mark] img")]
          .filter((img) => !githubMark.contains(img) && getComputedStyle(img).display !== "none")
          .every((img) => img.complete && img.naturalWidth > 0);
      }),
      { timeout: test.info().timeout },
    ).toBe(true);
    waiting = await name.boundingBox();
  } finally {
    release();
  }
  const visibleImage = mark.locator("img:visible");
  await expect.poll(
    () => visibleImage.evaluate(async (item) => {
      const img = item as HTMLImageElement;
      if (!img.complete || img.naturalWidth <= 0) return false;
      return img.decode().then(() => true, () => false);
    }),
    { timeout: test.info().timeout },
  ).toBe(true);
  const arrivedAt = await name.boundingBox();
  expect(arrivedAt?.x).toBeCloseTo(waiting?.x ?? -1, 0);
  expect(arrivedAt?.y).toBeCloseTo(waiting?.y ?? -1, 0);
});

// A name beside a mark wraps at its words; one unbroken word wider than the room wraps inside the room it has,
// in a fixed-layout table cell (which clips what overflows it) and on a page (which would scroll sideways).
for (const width of [360, 768]) {
  test(`an unbroken name wider than its table cell wraps inside the cell, not past it, at ${width} px`, async ({ page }) => {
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

test("an unbroken rule ID beside a mark wraps inside its cell at 360 px", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const ruleId = "google_workspace.selected_super_admin_2sv_enforcement";
  await mockViewSession(page);
  await mockTestCatalog(page, ruleId);
  await setAppearance(page, "light");
  await page.goto("/?view=tests");
  await expectContained(page.getByText(ruleId, { exact: true }));
});

test("an unbroken framework name beside a heading's mark wraps inside the page at 360 px", { tag: "@webkit" }, async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  const name = "ISO27001_Annex_A_Controls_2022_Baseline_Edition";
  await mockViewSession(page);
  await mockPacks(page);
  await mockRequirements(page, name);
  await setAppearance(page, "light");
  await page.goto("/?view=frameworks&pack=shipped%2Fiso-iec-27001%2F2022&section=requirements");
  const heading = page.getByRole("heading", { level: 1, name });
  await expect(heading).toBeVisible();
  await expect(markOf(heading)).toHaveAttribute("data-mark", manifestForm("framework", "iso-iec-27001"));
  await expectContained(heading);
});
