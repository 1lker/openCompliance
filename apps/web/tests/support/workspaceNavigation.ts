import { expect, type Locator, type Page } from "@playwright/test";

/**
 * The control that opens the workspace navigation below 1024 px: the sidebar trigger in the page's header row. It opens
 * a sheet, a dialog named "Navigation", that holds the same sidebar.
 */
export function navigationToggle(page: Page): Locator {
  return page.getByRole("button", { name: "Toggle sidebar", exact: true });
}

/** Every section of the sidebar (Evidence, Program, Audits): a button that opens and closes its list of pages. */
function railSections(nav: Locator): Locator {
  return nav.getByRole("group", { name: "Workspace", exact: true }).locator("button[aria-expanded]");
}

/**
 * Waits until the workspace navigation has settled: on a fresh device it holds its pages behind a skeleton (the nav
 * carries `data-pending`) until the reads that decide them come back.
 */
export async function railSettled(nav: Locator): Promise<void> {
  await expect.poll(() => nav.evaluate((element) =>
    element.matches('[data-pending="true"]') || element.querySelector('nav[data-pending="true"]') !== null)).toBe(false);
}

/** Opens every section, as a member does with its row, so each page's link shows. */
async function openSections(nav: Locator): Promise<void> {
  await railSettled(nav);
  const sections = railSections(nav);
  const count = await sections.count();
  for (let index = 0; index < count; index += 1) {
    const section = sections.nth(index);
    if (await section.getAttribute("aria-expanded") !== "true") await section.click();
    await expect(section).toHaveAttribute("aria-expanded", "true");
  }
}

/**
 * A page's link in the workspace navigation, whichever section holds it: the link as it shows now, or else with every
 * section opened.
 */
export async function railLink(nav: Locator, name: string): Promise<Locator> {
  const link = nav.getByRole("link", { name, exact: true });
  await railSettled(nav);
  if (await link.count() > 0) return link;
  await openSections(nav);
  return link;
}

/** A page link as the workspace navigation offers it: its visible label and where it goes. */
export type RailPageLink = { label: string; href: string };

/**
 * Every page link the workspace navigation offers, in order: Home and My work, each section's pages in turn, then
 * Settings. The inbox and the account are not pages of a section and are left out.
 */
export async function readRailLinks(nav: Locator): Promise<RailPageLink[]> {
  await openSections(nav);
  const groups = nav.getByRole("group", { name: /^(Overview|Workspace)$/ });
  const links = (await groups.getByRole("link").evaluateAll((anchors) => anchors.map((anchor) => ({
    label: anchor.textContent?.trim() ?? "",
    href: anchor.getAttribute("href") ?? "",
    inbox: (anchor.getAttribute("aria-label") ?? "").startsWith("Inbox"),
  })))).filter((link) => link.label !== "" && !link.inbox).map(({ label, href }) => ({ label, href }));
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
