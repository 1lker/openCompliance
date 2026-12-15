import { expect, test, type Page } from "@playwright/test";
import { viewPaths } from "../src/routes/paths";
import { connector, routeInventory } from "./support/connectorInventory";
import { mockOperatorWorkspace, operator } from "./support/headerViews";

type HeadingRecorder = { titles: string[]; marked: boolean[]; restart: () => void };

/**
 * On every document the page opens, records each distinct text its level 1 headings read, in the order they read it,
 * and whether the heading sits beside a connector or scanner mark, from the first paint on.
 */
async function recordHeadings(page: Page) {
  await page.addInitScript(() => {
    const titles: string[] = [];
    const marked: boolean[] = [];
    const read = () => {
      const headings = Array.from(document.querySelectorAll("h1"));
      const text = headings
        .map((heading) => heading.textContent?.trim() ?? "")
        .filter(Boolean)
        .join(" | ");
      if (!text) return;
      if (titles.at(-1) !== text) titles.push(text);
      const withMark = headings.some((heading) => heading.closest(".oc-mark") !== null);
      if (marked.at(-1) !== withMark) marked.push(withMark);
    };
    (window as unknown as { headingRecorder: HeadingRecorder }).headingRecorder = {
      titles,
      marked,
      restart: () => {
        titles.length = 0;
        marked.length = 0;
        read();
      },
    };
    new MutationObserver(read).observe(document, { childList: true, subtree: true, characterData: true });
  });
}

/** Holds each named screen's code back a moment, so the page shows the skeleton that stands in for it. */
async function slowScreens(page: Page, screens: readonly string[]) {
  const names = screens.join("|");
  const code = new RegExp(`/(?:src/routes/screens/(?:${names})\\.tsx|assets/(?:${names})-[\\w-]+\\.js)(?:\\?|$)`);
  await page.route(code, async (route) => {
    await new Promise((resolve) => setTimeout(resolve, 400));
    await route.continue();
  });
}

/** Waits until the screen has drawn its own header action and nothing is loading, then returns the title it settled on. */
async function settledTitle(page: Page, primary: string, primaryIn: "header" | "page" = "header") {
  const heading = page.getByRole("heading", { level: 1 });
  await expect(heading).toHaveCount(1);
  const header = page.locator("header").filter({ has: heading });
  await expect((primaryIn === "page" ? page.getByRole("main") : header).getByRole("button", { name: primary, exact: true })).toBeVisible();
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
  return ((await heading.textContent()) ?? "").trim();
}

/** The page read one title, the one the loaded screen shows, and drew its mark, or none, the same way throughout. */
async function expectOneTitleAndMark(page: Page, loaded: string) {
  expect(loaded).not.toBe("");
  const { titles, marked } = await page.evaluate(() => {
    const { titles, marked } = (window as unknown as { headingRecorder: HeadingRecorder }).headingRecorder;
    return { titles: titles.slice(), marked: marked.slice() };
  });
  expect(titles, "every title the page read from its first paint until it settled").toEqual([loaded]);
  expect(marked, "whether the title sat beside a mark").toHaveLength(1);
}

const areas = [
  { path: viewPaths.audits, screens: ["EngagementsScreen", "AuditsIndexScreen"], primary: "New engagement" },
  { path: viewPaths.privacy, screens: ["DataSubjectRequestsScreen", "PrivacyIndexScreen"], primary: "Log request" },
];

for (const area of areas) {
  test(`the page title does not change while ${area.path} opens straight from the address bar`, async ({ page }) => {
    await recordHeadings(page);
    await mockOperatorWorkspace(page);
    await slowScreens(page, area.screens);
    await page.goto(area.path);
    await expectOneTitleAndMark(page, await settledTitle(page, area.primary));
  });
}

/** Two sections of one area: the page the member is on, the tab that opens the other one, and what the other one draws. */
const sections = [
  {
    from: viewPaths.engagements, fromPrimary: "New engagement",
    tabs: "Audits sections", tab: "Internal audits", screens: ["InternalAuditsScreen"], primary: "Plan internal audit",
  },
  {
    from: viewPaths.connectors, fromPrimary: "Validate GitHub",
    // With no AWS account set, Prowler scans' own action is its setup step in the page.
    tabs: "Connectors sections", tab: "Prowler scans", screens: ["ProwlerScansScreen"], primary: "Set AWS account", primaryIn: "page" as const,
    mock: (page: Page) => routeInventory(page, operator, () => [connector("github")]),
  },
];

for (const section of sections) {
  test(`the page title does not change while moving from ${section.from} to its ${section.tab} tab`, async ({ page }) => {
    await recordHeadings(page);
    await mockOperatorWorkspace(page);
    await section.mock?.(page);
    await slowScreens(page, section.screens);
    await page.goto(section.from);
    const before = await settledTitle(page, section.fromPrimary);
    await page.evaluate(() => (window as unknown as { headingRecorder: HeadingRecorder }).headingRecorder.restart());
    await page.getByRole("navigation", { name: section.tabs, exact: true }).getByRole("link", { name: section.tab, exact: true }).click();
    const after = await settledTitle(page, section.primary, "primaryIn" in section ? section.primaryIn : "header");
    expect(after).toBe(before);
    await expectOneTitleAndMark(page, after);
  });
}
