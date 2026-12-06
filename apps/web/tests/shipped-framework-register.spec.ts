import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { frameworkMarks } from "../src/ui/marks/manifest";
import { scanAccessibility } from "./support/accessibility";
import { expectContained, expectMarked } from "./support/marks";

type Pack = components["schemas"]["PackSummary"];
type ShippedFile = {
  framework: string;
  edition: string;
  name: string;
  sourceNote: string;
  licenceNote: string;
  requirements: { identifier: string; parent?: string; section?: boolean }[];
};

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const packsDir = join(fileURLToPath(new URL("..", import.meta.url)), "../api/framework-packs");

/** The shipped packs as the register lists them: the files themselves, so a new pack shows up here with no edit. */
function shippedPacks(): Pack[] {
  return readdirSync(packsDir).filter((file) => file.endsWith(".json")).map((file) => {
    const pack = JSON.parse(readFileSync(join(packsDir, file), "utf8")) as ShippedFile;
    const parents = new Set(pack.requirements.flatMap((item) => (item.parent ? [item.parent] : [])));
    const requirementCount = pack.requirements.filter((item) => item.section === false || !parents.has(item.identifier)).length;
    return {
      origin: "shipped", framework: pack.framework, edition: pack.edition, name: pack.name,
      sourceNote: pack.sourceNote, licenceNote: pack.licenceNote, requirementCount, mappedRequirementCount: 0,
      active: false, activation: null, recorded: null,
    } satisfies Pack;
  });
}

async function openRegister(page: Page, packs: Pack[]) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs, nextBefore: null } }));
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("status").filter({ hasText: `${packs.length} frameworks` })).toBeVisible();
}

/** The name a pack shows in its row, matched whole so "GDPR" is not found inside "UK GDPR". */
const nameOf = (page: Page, pack: Pack) => page.locator(".oc-mark-name").filter({ hasText: new RegExp(`^${pack.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`) });

test("every shipped framework is listed with its own text tile before its name and stays inside its row", { tag: "@matrix" }, async ({ page }) => {
  const packs = shippedPacks();
  expect(packs.length).toBeGreaterThanOrEqual(9);
  await openRegister(page, packs);

  for (const pack of packs) {
    const name = nameOf(page, pack);
    await expect(name).toHaveCount(1);
    await expectMarked(name, "monogram");
    const mark = frameworkMarks[pack.framework];
    expect(mark, `${pack.framework} has a mark decision`).toBeDefined();
    await expect(name.locator("xpath=ancestor::*[@data-mark][1]").locator(".oc-mark-tile")).toHaveText(mark!.text);
    await expectContained(name);
  }
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
});

test("searching the register finds the United Kingdom frameworks by name and leaves the rest out", { tag: "@matrix" }, async ({ page }) => {
  const packs = shippedPacks();
  await openRegister(page, packs);

  await page.getByRole("textbox", { name: "Search frameworks" }).fill("UK");
  const wanted = packs.filter((pack) => pack.framework.startsWith("uk-"));
  expect(wanted.length).toBe(2);
  await expect(page.getByRole("status").filter({ hasText: `${wanted.length} of ${packs.length} frameworks` })).toBeVisible();
  for (const pack of packs) await expect(nameOf(page, pack)).toHaveCount(wanted.includes(pack) ? 1 : 0);
});
