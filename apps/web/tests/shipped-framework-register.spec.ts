import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { packAttributions } from "../src/framework-packs/packAttributions";
import type { components } from "../src/generated/schema";
import { mockConnectorCoverage } from "./support/connectorCoverage";
import { previewFramework } from "./support/frameworkCatalogue";
import { mockReadiness } from "./support/readiness";
import { clippedButtons, doubleTextSize, horizontalOverflow } from "./support/textZoom";
import { notifications } from "./support/toast";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];
type ShippedFile = {
  framework: string;
  edition: string;
  sourceEdition?: string;
  name: string;
  sourceNote: string;
  licenceNote: string;
  requirements: { identifier: string; title: string; parent?: string; section?: boolean }[];
};

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-06T09:00:00Z";
const packsDir = join(fileURLToPath(new URL("..", import.meta.url)), "../api/framework-packs");
/** The one shipped framework whose source does not number its requirements, so the API says its codes are assigned. */
const assigned = "uk-cyber-essentials";
/** The six packs this change ships; six others shipped earlier. */
const newPacks = ["eu-nis2", "eu-dora", "eu-ai-act", "eu-cra", "uk-gdpr", "uk-cyber-essentials"];

let cachedShippedFiles: ShippedFile[] | undefined;

/** The shipped pack files themselves, so a new pack shows up here with no edit. */
function shippedFiles(): ShippedFile[] {
  if (!cachedShippedFiles) {
    cachedShippedFiles = readdirSync(packsDir).filter((file) => file.endsWith(".json"))
      .map((file) => JSON.parse(readFileSync(join(packsDir, file), "utf8")) as ShippedFile);
  }
  return cachedShippedFiles;
}

/** The requirements under an item at any depth. */
function descendants(file: ShippedFile, identifier: string): ShippedFile["requirements"] {
  return file.requirements
    .filter((item) => item.parent === identifier)
    .flatMap((item) => [item, ...descendants(file, item.identifier)]);
}

/** An entry is a section when the pack marks it so, or leaves it unmarked and it is a parent. */
function isSection(file: ShippedFile, item: ShippedFile["requirements"][number]) {
  return item.section ?? file.requirements.some((other) => other.parent === item.identifier);
}

function summary(file: ShippedFile, active: boolean): Pack {
  return {
    origin: "shipped", framework: file.framework, edition: file.edition, sourceEdition: file.sourceEdition, name: file.name,
    sourceNote: file.sourceNote, licenceNote: file.licenceNote,
    requirementCount: file.requirements.filter((item) => !isSection(file, item)).length, mappedRequirementCount: 0,
    ...(file.framework === assigned ? { assignedIdentifiers: true } : {}),
    active, activation: active ? { active: true, recordedByMemberId: operator.memberId, recordedAt } : null,
    recorded: active ? { recordedByMemberId: operator.memberId, recordedAt } : null,
  };
}

/** The gap view of a workspace that has just activated the pack: every requirement has no control yet. */
function freshGaps(file: ShippedFile): Gaps {
  const requirements: Requirement[] = file.requirements.map((item) => ({
    identifier: item.identifier, title: item.title, parent: item.parent ?? null, description: null,
    state: isSection(file, item) ? "section" : "no_control", controls: [], notAdopted: [], policies: [],
  }));
  const noControl = requirements.filter((item) => item.state === "no_control").length;
  return { access: operator, pack: summary(file, true), counts: { noControl, mapped: 0 }, requirements, unmappedCitations: [] };
}

async function mockSession(page: Page) {
  // Unmocked API routes answer 404 as the hosted demo API does in CI, so a missing route fails here too.
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockReadiness(page, operator);
}

async function mockShipped(page: Page, files: ShippedFile[], writes: { framework: string; body: unknown }[]) {
  const active = new Set<string>();
  const byPath = new Map(files.map((file) => [`/api/framework-packs/shipped/${file.framework}/${file.edition}`, file]));
  await page.route(/\/api\/framework-packs(?:\/|\?|$)/, (route) => {
    const { pathname } = new URL(route.request().url());
    if (pathname === "/api/framework-packs") {
      return route.fulfill({
        json: { access: operator, packs: files.map((file) => summary(file, active.has(file.framework))), nextBefore: null },
      });
    }
    const suffix = pathname.endsWith("/activation") ? "/activation" : pathname.endsWith("/requirements") ? "/requirements" : null;
    const file = suffix ? byPath.get(pathname.slice(0, -suffix.length)) : undefined;
    if (file && suffix === "/activation") {
      writes.push({ framework: file.framework, body: route.request().postDataJSON() });
      active.add(file.framework);
      return route.fulfill({ json: { access: operator, pack: summary(file, true) } });
    }
    if (file && suffix === "/requirements") {
      return route.fulfill({ json: freshGaps(file) });
    }
    return route.fallback();
  });
}

const escape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

test("framework register identifies official vs Open Compliance identifiers and filters frameworks by search", async ({ page }) => {
  const files = shippedFiles();
  expect(files.some((file) => file.framework === assigned)).toBe(true);
  await mockSession(page);
  await mockShipped(page, files, []);
  await page.goto("/?view=frameworks");
  await expect(page.getByRole("status").filter({ hasText: `${files.length} frameworks` })).toBeVisible();

  const catalogue = page.getByRole("group", { name: "Available frameworks" });
  for (const section of await catalogue.getByRole("button", { name: /^\S+ \d+$/ }).all()) {
    if (await section.getAttribute("aria-expanded") !== "true") await section.click();
  }
  await expect(catalogue.getByText("Official identifiers", { exact: true })).toHaveCount(0);
  for (const file of files) {
    await expect(catalogue.getByRole("button", { name: `View ${file.name}`, exact: true }).first()).toBeVisible();
  }
  // The one framework with assigned codes says so on each row that lists it: under Security and under Regional.
  const assignedPack = files.find((file) => file.framework === assigned)!;
  const marked = catalogue.getByRole("listitem").filter({ hasText: "Open Compliance identifiers" });
  await expect(marked).toHaveCount(2);
  for (const row of await marked.all()) await expect(row).toContainText(assignedPack.name);
  await page.getByRole("textbox", { name: "Search frameworks" }).fill(assignedPack.name);
  await expect(catalogue.getByRole("button", { name: /^View / })).toHaveCount(2);
  await expect(catalogue.getByRole("button", { name: `View ${assignedPack.name}`, exact: true })).toHaveCount(2);
  await expect(marked.first()).toBeVisible();

  await page.getByRole("textbox", { name: "Search frameworks" }).fill("UK");
  const wanted = files.filter((file) => file.framework.startsWith("uk-"));
  expect(wanted.length).toBe(2);
  await expect(page.getByRole("status").filter({ hasText: `${wanted.length} of ${files.length} frameworks` })).toBeVisible();
  for (const file of files) {
    const view = page.getByRole("button", { name: `View ${file.name}`, exact: true });
    if (wanted.includes(file)) await expect(view.first()).toBeVisible();
    else await expect(view).toHaveCount(0);
  }
});

test("with text at 200%, the framework register keeps its header, search and count inside the screen", { tag: ["@narrow", "@tablet"] }, async ({ page }) => {
  const files = shippedFiles();
  await mockSession(page);
  await mockShipped(page, files, []);
  await page.goto("/frameworks");
  const count = page.getByRole("status").filter({ hasText: `${files.length} frameworks` });
  await expect(count).toBeVisible();
  await doubleTextSize(page);

  await expect.poll(() => horizontalOverflow(page)).toBe(0);
  // Under the taller header the search can start below the first screen; scrolled to, it is whole across the screen.
  const search = page.getByRole("textbox", { name: "Search frameworks" });
  await search.scrollIntoViewIfNeeded();
  await expect(search).toBeInViewport({ ratio: 1 });
  await count.scrollIntoViewIfNeeded();
  await expect(count).toBeInViewport({ ratio: 1 });
  await expect.poll(() => clippedButtons(page.locator("header", { has: page.getByRole("heading", { level: 1 }) }))).toEqual([]);
});

test("activates shipped packs with mappable parents and assigned identifiers and verifies attribution metadata across all six packs", async ({ page }) => {
  const files = shippedFiles();
  for (const framework of newPacks) {
    const file = files.find((item) => item.framework === framework);
    expect(file, framework).toBeDefined();
    expect(file!.requirements.some((item) => !isSection(file!, item)), framework).toBe(true);
    const attribution = packAttributions[framework];
    expect(attribution?.source, framework).toBeTruthy();
    expect(attribution?.edition, framework).toBeTruthy();
    expect(attribution?.licence, framework).toBeTruthy();
  }

  const writes: { framework: string; body: unknown }[] = [];
  await mockSession(page);
  await mockConnectorCoverage(page);
  await mockShipped(page, files, writes);

  for (const framework of ["eu-dora", assigned] as const) {
    const file = files.find((item) => item.framework === framework)!;
    const mappable = file.requirements.filter((item) => !isSection(file, item));
    const parents = mappable.filter((item) => file.requirements.some((other) => other.parent === item.identifier));

    await page.goto("/?view=frameworks");
    // Both frameworks are regional ones.
    await previewFramework(page, "Regional", file.name);
    await page.getByRole("dialog", { name: `${file.name}`, exact: true }).getByRole("button", { name: `Activate ${file.name}`, exact: true }).click();
    await page.getByRole("alertdialog", { name: `Activate ${file.name}?` }).getByRole("button", { name: `Activate ${file.name}` }).click();
    await notifications(page).getByRole("link", { name: "View" }).click();
    await expect(page).toHaveURL(new RegExp(`pack=shipped%2F${file.framework}%2F${escape(file.edition)}(&|$)`));
    expect(writes.at(-1)).toEqual({ framework, body: expect.objectContaining({ workspaceId: operator.workspaceId, active: true }) });

    await expect(page.getByRole("heading", { name: file.name, level: 1 })).toBeVisible();
    await expect(page.getByText("Open Compliance identifiers", { exact: true })).toHaveCount(framework === assigned ? 1 : 0);
    await expect(page.getByText("Official identifiers", { exact: true })).toHaveCount(0);
    await expect(page.getByRole("treeitem")).toHaveCount(file.requirements.length);
    await page.getByRole("combobox", { name: /^Requirement status/ }).click();
    await page.getByRole("option", { name: "No control", exact: true }).click();
    await expect(page.getByRole("status").filter({ hasText: /requirements$/ })).toHaveText(`${mappable.length} requirements`);

    for (const parent of parents.slice(0, 1)) {
      const label = `${parent.identifier} ${parent.title}`;
      const item = page.getByRole("treeitem", { name: new RegExp(`^${escape(label)}`) });
      // The parent's own row says it too: its subtree holds one marker for it and one for each requirement under it.
      const below = descendants(file, parent.identifier).filter((entry) => !isSection(file, entry)).length;
      await expect(item.getByText("No control", { exact: true })).toHaveCount(1 + below);
      await item.getByText(label, { exact: true }).click();
      await expect(page.getByRole("region", { name: label, exact: true })
        .getByRole("button", { name: "Map control" })).toBeEnabled();
    }

    // One line under the title says where the pack is adapted from, and its link opens the full notes.
    const attribution = packAttributions[framework]!;
    const line = page.getByRole("button", { name: "Licence note" }).locator("..");
    for (const part of [attribution.source, attribution.edition, attribution.licence]) await expect(line).toContainText(part);
    await page.getByRole("button", { name: "Licence note" }).click();
    const notes = page.getByRole("dialog", { name: "Licence note" });
    await expect(notes.getByText(file.licenceNote, { exact: true })).toBeVisible();
    await expect(notes.getByText(file.sourceNote, { exact: true })).toBeVisible();
    await expect(notes.getByText(file.sourceEdition ?? file.edition, { exact: true })).toBeVisible();
  }
  expect(writes.map((write) => write.framework)).toEqual(["eu-dora", assigned]);
});
