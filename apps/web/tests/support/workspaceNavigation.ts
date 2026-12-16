import { expect, type Locator, type Page } from "@playwright/test";

/**
 * The control that opens the workspace navigation on a narrow screen: below 640 px the bottom bar's
 * "More" (a sheet), from 640 to 1023 px the top bar's menu button (a drawer). Both open a dialog named "Navigation".
 */
export function navigationToggle(page: Page): Locator {
  return (page.viewportSize()?.width ?? 1440) < 640
    ? page.getByRole("navigation", { name: "Primary navigation", exact: true }).getByRole("button", { name: "More", exact: true })
    : page.getByRole("button", { name: "Open navigation", exact: true });
}

/**
 * One section's control in the workspace navigation: from 1024 px the rail's section icon (Home, Evidence, Program,
 * Audits), below it the section tab in the drawer or sheet.
 */
export function railSection(nav: Locator, title: string): Locator {
  return nav.getByRole("tab", { name: title, exact: true })
    .or(nav.getByRole("list", { name: "Sections", exact: true }).getByRole("button", { name: title, exact: true }));
}

/** Every section control, in order. */
function railSections(nav: Locator): Locator {
  return nav.getByRole("tab").or(nav.getByRole("list", { name: "Sections", exact: true }).getByRole("button"));
}

/**
 * Waits until the workspace navigation has settled: on a fresh device it holds its pages behind a skeleton (the nav
 * carries `data-pending`) until the reads that decide them come back.
 */
export async function railSettled(nav: Locator): Promise<void> {
  await expect.poll(() => nav.evaluate((element) =>
    element.matches('[data-pending="true"]') || element.querySelector('nav[data-pending="true"]') !== null)).toBe(false);
}

/**
 * Shows one section's pages in the panel beside the rail (or the drawer's list), as the member does with its icon or
 * tab. The panel follows the route, so a page of another section is reached through its section first.
 */
export async function showSection(nav: Locator, title: string): Promise<void> {
  const control = railSection(nav, title);
  await control.click();
  await expect(control.and(nav.locator('[aria-pressed="true"], [aria-selected="true"]'))).toBeVisible();
}

/**
 * A page's link in the workspace navigation, whichever section holds it: the link as it shows now (Inbox, Settings and
 * the current section's pages), or else each section in turn until it shows.
 */
export async function railLink(nav: Locator, name: string): Promise<Locator> {
  const link = nav.getByRole("link", { name, exact: true });
  await railSettled(nav);
  if (await link.count() > 0) return link;
  const sections = railSections(nav);
  const count = await sections.count();
  for (let index = 0; index < count; index += 1) {
    await sections.nth(index).click();
    if (await link.count() > 0) return link;
  }
  return link;
}

/** A page link as the workspace navigation offers it: its visible label and where it goes. */
export type RailPageLink = { label: string; href: string };

async function readGroupLinks(nav: Locator, into: RailPageLink[]): Promise<void> {
  // The innermost groups are the panel's runs of pages; the sheet itself is a group around them.
  for (const group of await nav.getByRole("group").filter({ hasNot: nav.page().getByRole("group") }).all()) {
    if (await group.getAttribute("aria-label") === "Pinned") continue;
    into.push(...(await group.getByRole("link").evaluateAll((anchors) => anchors.map((anchor) => ({
      label: anchor.textContent?.trim() ?? "",
      href: anchor.getAttribute("href") ?? "",
    })))).filter((link) => link.label !== ""));
  }
}

/**
 * Every page link the workspace navigation offers, in order: each section's pages in turn (without the copies Home
 * pins), then Settings. The inbox, the brand mark and the account are not pages of a section and are left out. The
 * section shown before is shown again after.
 */
export async function readRailLinks(nav: Locator): Promise<RailPageLink[]> {
  const links: RailPageLink[] = [];
  await railSettled(nav);
  const sections = railSections(nav);
  const count = await sections.count();
  let shown = -1;
  for (let index = 0; index < count; index += 1) {
    const state = await sections.nth(index).evaluate((control) =>
      control.getAttribute("aria-pressed") ?? control.getAttribute("aria-selected"));
    if (state === "true") shown = index;
  }
  for (let index = 0; index < count; index += 1) {
    const control = sections.nth(index);
    await control.click();
    await expect(control.and(nav.locator('[aria-pressed="true"], [aria-selected="true"]'))).toBeVisible();
    await readGroupLinks(nav, links);
  }
  if (shown >= 0) await sections.nth(shown).click();
  if (count === 0) await readGroupLinks(nav, links);
  const settings = nav.getByRole("link", { name: "Settings", exact: true });
  if (await settings.count() > 0) links.push({ label: "Settings", href: await settings.getAttribute("href") ?? "" });
  return links;
}

/** The labels of every page the workspace navigation offers, in the order {@link readRailLinks} reads them. */
export async function readRailPages(nav: Locator): Promise<string[]> {
  return (await readRailLinks(nav)).map((link) => link.label);
}

/** Opens a page from the workspace navigation, showing its section first when another section is shown. */
export async function followRailLink(nav: Locator, name: string): Promise<void> {
  await (await railLink(nav, name)).click();
}
