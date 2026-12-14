import { expect, test, type Page } from "@playwright/test";
import { viewPaths } from "../src/routes/paths";
import { mockOperatorWorkspace } from "./support/headerViews";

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
async function settledTitle(page: Page, primary: string) {
  const heading = page.getByRole("heading", { level: 1 });
  await expect(heading).toHaveCount(1);
  const header = page.locator("header").filter({ has: heading });
  await expect(header.getByRole("button", { name: primary, exact: true })).toBeVisible();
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
  { path: viewPaths["prowler-scans"], screens: ["ProwlerScansScreen"], primary: "Import scan" },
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

test("the page title does not change while moving between the sections of an area", async ({ page }) => {
  await recordHeadings(page);
  await mockOperatorWorkspace(page);
  await slowScreens(page, ["InternalAuditsScreen"]);
  await page.goto(viewPaths.engagements);
  const before = await settledTitle(page, "New engagement");
  await page.evaluate(() => (window as unknown as { headingRecorder: HeadingRecorder }).headingRecorder.restart());
  await page.getByRole("navigation", { name: "Audits sections", exact: true }).getByRole("link", { name: "Internal audits", exact: true }).click();
  const after = await settledTitle(page, "Plan internal audit");
  expect(after).toBe(before);
  await expectOneTitleAndMark(page, after);
});
