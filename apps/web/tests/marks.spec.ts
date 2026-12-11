import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { drawableAssets } from "../src/ui/marks/form";
import { connectorMarks, frameworkMarks, markAssets, scannerMarks, vendorMarks, type MarkKind } from "../src/ui/marks/manifest";
import { catalogMark } from "../src/vendors/catalog";
import { setAppearance, type Appearance } from "./support/marks";

type Connector = components["schemas"]["ConnectorInventoryItem"];

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const assetsDir = join(webRoot, "src/ui/marks/assets");
const shippedPacksDir = join(webRoot, "../api/framework-packs");
const openapi = JSON.parse(readFileSync(join(webRoot, "openapi.json"), "utf8")) as {
  components: { schemas: { ConnectorProvider: { enum: string[] } } };
};
const datePattern = /^\d{4}-\d{2}-\d{2}$/;

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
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

async function open(page: Page, mode: Appearance, path: string, os: "light" | "dark" = "light") {
  await setAppearance(page, mode, os);
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.goto(path);
}

const sha256 = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");

/**
 * Every image in `images` decodes, is the appearance the manifest lists its file for, and is, as the build serves it,
 * the file in the asset set byte for byte (never an inlined `data:` URI). `expected` are the manifest entries these
 * images are, each drawn once (several entries may share one owner file); the build serves a file as its name and a hash.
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
    alt: item.getAttribute("alt"),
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
    expect(image.src.startsWith("data:"), image.src.slice(0, 48)).toBe(false);
    const served = new URL(image.src).pathname.split("/").pop() ?? "";
    const matching = byLongestFile.filter(({ file }) => served.startsWith(`${file.replace(/\.[^.]+$/, "")}-`) && served.endsWith(file.slice(file.lastIndexOf("."))));
    const asset = matching.find(({ theme }) => theme === image.appearance) ?? matching[0];
    expect(asset, served).toBeDefined();
    if (!asset) continue;
    expect(image.alt, asset.file).toBe("");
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
  const shippedCatalog = (JSON.parse(readFileSync(join(webRoot, "../api/vendor-catalog/vendor-catalog.json"), "utf8")) as {
    vendors: Array<{ id: string }>;
  }).vendors;
  expect(shippedCatalog.length).toBeGreaterThan(0);
  const unmarkedCatalog = shippedCatalog.filter((vendor) => catalogMark(vendor) === null).map((vendor) => vendor.id);
  expect(unmarkedCatalog).toEqual([]);
  expect(Object.keys(scannerMarks)).toEqual(expect.arrayContaining(["prowler"]));
  for (const [scanner, mark] of Object.entries(scannerMarks)) {
    expect(mark.decision, scanner).toBe("file");
    expectProvenance(mark);
  }
});

/** Every connector's owner file, for both appearances, is served as shipped (never inlined) and decodes. */
test("every connector's owner file is served as shipped and decodes", async ({ page }) => {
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
