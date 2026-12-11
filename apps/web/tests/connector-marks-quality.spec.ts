import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { markAssets } from "../src/ui/marks/manifest";
import { setAppearance } from "./support/marks";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const assetsDir = join(webRoot, "src/ui/marks/assets");

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const github: components["schemas"]["ConnectorInventoryItem"] = {
  provider: "github", collection: "connected", health: "healthy", healthReason: null, resources: ["northwind/payments-api"],
  secretReference: { source: "file", reference: "/run/secrets/github_app_key" }, previousSecretReference: null, rotatedAt: null,
  disconnected: null, lastAttemptAt: "2026-12-03T06:00:00Z", lastCompleteRunAt: "2026-12-03T06:00:00Z", lastRunCoverage: "complete",
  nextRunAt: "2026-12-04T06:00:00Z", collectedResource: null, secretProblem: null,
  actions: { validate: true, changeScope: true, rotateSecret: true },
};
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

/**
 * Pre-existing raster connector marks outside IAN-668. This allowlist may only shrink as those
 * connectors move to official vector SVGs; no new raster connector mark may be added.
 */
const legacyRasterConnectorFiles = new Set([
  "bamboohr.png",
  "jumpcloud-dark.png",
  "jumpcloud-light.png",
  "snyk.png",
]);

function svgDimensions(source: string): { width: number; height: number } {
  const root = /<svg\b[^>]*>/i.exec(source)?.[0] ?? "";
  const box = /viewBox="\s*[-\d.]+[\s,]+[-\d.]+[\s,]+([\d.]+)[\s,]+([\d.]+)\s*"/.exec(root);
  if (box) return { width: Number(box[1]), height: Number(box[2]) };
  return {
    width: Number(/\swidth="([\d.]+)/.exec(root)?.[1]),
    height: Number(/\sheight="([\d.]+)/.exec(root)?.[1]),
  };
}

function parseSvgLength(raw: string | undefined, reference: number): number {
  if (!raw) return 0;
  const trimmed = raw.trim();
  if (trimmed.endsWith("%")) return (Number(trimmed.slice(0, -1)) / 100) * reference;
  return Number.parseFloat(trimmed);
}

function stripNonRenderedSections(source: string): string {
  return source
    .replace(/<defs\b[^>]*>[\s\S]*?<\/defs>/gi, "")
    .replace(/<clipPath\b[^>]*>[\s\S]*?<\/clipPath>/gi, "")
    .replace(/<mask\b[^>]*>[\s\S]*?<\/mask>/gi, "");
}

function hasOpaqueBackdropRect(source: string): boolean {
  const { width: canvasW, height: canvasH } = svgDimensions(source);
  if (!(canvasW > 0 && canvasH > 0)) return false;
  const root = /<svg\b[^>]*>/i.exec(source)?.[0] ?? "";
  // Reject CSS background / background-color on the root <svg> (excluding Adobe Illustrator's enable-background).
  if (/(?:^|[\s;"])background(?:-color)?\s*:\s*(?!none|transparent)/i.test(root)) return true;

  const rendered = stripNonRenderedSections(source);
  for (const match of rendered.matchAll(/<rect\b([^>]*)>/gi)) {
    const attrs = match[1] ?? "";
    const fill = /\bfill\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim().toLowerCase();
    const fillOpacity = /\bfill-opacity\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim();
    const opacity = /\bopacity\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim();
    if (fill === "none" || fill === "transparent") continue;
    if (fillOpacity !== undefined && Number(fillOpacity) === 0) continue;
    if (opacity !== undefined && Number(opacity) === 0) continue;

    const rectW = parseSvgLength(/\bwidth\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1], canvasW);
    const rectH = parseSvgLength(/\bheight\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1], canvasH);
    if (rectW >= canvasW * 0.8 && rectH >= canvasH * 0.8) return true;
  }
  return false;
}

async function openConnectorsDark(page: Page) {
  await setAppearance(page, "dark", "dark");
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
  await page.route(/\/api\/people-joins$/, (route) => route.fulfill({ json: emptyPeopleJoins }));
  await page.goto("/connectors");
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
}

test("dark-theme SVG marks do not draw an opaque full-canvas backdrop", () => {
  const darkSvgs = markAssets.filter((asset) => asset.theme === "dark" && asset.file.endsWith(".svg"));
  expect(darkSvgs.length).toBeGreaterThan(0);
  const opaqueBackdropFiles = darkSvgs
    .filter((asset) => hasOpaqueBackdropRect(readFileSync(join(assetsDir, asset.file), "utf8")))
    .map((asset) => asset.file);
  expect(opaqueBackdropFiles).toEqual([]);
});

test("connector marks ship as vector SVGs, with no new raster connector files", () => {
  const connectorAssets = markAssets.filter((asset) => asset.kind === "connector");
  expect(connectorAssets.length).toBeGreaterThan(0);

  const presentFiles = new Set(connectorAssets.map((asset) => asset.file));
  for (const legacyFile of legacyRasterConnectorFiles) {
    expect(presentFiles.has(legacyFile), `remove retired legacy raster entry: ${legacyFile}`).toBe(true);
  }

  const unexpectedRasterFiles = connectorAssets
    .filter((asset) => !asset.file.endsWith(".svg") && !legacyRasterConnectorFiles.has(asset.file))
    .map((asset) => asset.file);
  expect(unexpectedRasterFiles).toEqual([]);
});

test("dark-theme connector marks render with transparent corners in the Connectors table", { tag: "@webkit" }, async ({ page }) => {
  await openConnectorsDark(page);
  const table = page.getByRole("table", { name: "Connectors" });
  const darkImages = table.locator("[data-mark] img[data-appearance='dark']");
  const expectedDark = markAssets.filter((asset) => asset.kind === "connector" && asset.theme === "dark");
  await expect(darkImages).toHaveCount(expectedDark.length);

  await expect.poll(
    () => darkImages.evaluateAll((items) => Promise.all(items.map(async (item) => {
      const img = item as HTMLImageElement;
      if (!img.currentSrc || !img.complete || img.naturalWidth <= 0) return false;
      return img.decode().then(() => true, () => false);
    }))),
    { timeout: test.info().timeout },
  ).toEqual(expectedDark.map(() => true));

  const opaqueCornerMarks = await darkImages.evaluateAll((items) => {
    const canvas = document.createElement("canvas");
    const size = 64;
    canvas.width = size;
    canvas.height = size;
    const ctx = canvas.getContext("2d");
    if (!ctx) return ["missing-2d-context"];

    const failures: string[] = [];
    for (const item of items) {
      const img = item as HTMLImageElement;
      const ratio = img.naturalWidth / img.naturalHeight;
      const drawW = ratio >= 1 ? size : Math.max(2, Math.round(size * ratio));
      const drawH = ratio >= 1 ? Math.max(2, Math.round(size / ratio)) : size;
      ctx.clearRect(0, 0, size, size);
      ctx.drawImage(img, 0, 0, drawW, drawH);

      const corners: [number, number][] = [
        [0, 0],
        [drawW - 1, 0],
        [0, drawH - 1],
        [drawW - 1, drawH - 1],
      ];
      const alphas = corners.map(([x, y]) => ctx.getImageData(x, y, 1, 1).data[3] ?? 0);
      if (alphas.every((alpha) => alpha >= 250)) {
        const served = new URL(img.currentSrc).pathname.split("/").pop() ?? img.currentSrc;
        failures.push(`${served} (corner alphas: ${alphas.join(",")})`);
      }
    }
    return failures;
  });

  expect(opaqueCornerMarks).toEqual([]);
});
