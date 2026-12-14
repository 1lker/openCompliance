import { expect, test, type Page } from "@playwright/test";
import { viewPaths } from "../src/routes/paths";
import { mockOperatorWorkspace } from "./support/headerViews";

type HeadingRecorder = { seen: string[]; restart: () => void };

/** On every document the page opens, records each distinct text its level 1 headings read, in the order they read it. */
async function recordHeadings(page: Page) {
  await page.addInitScript(() => {
    const seen: string[] = [];
    const read = () => {
      const text = Array.from(document.querySelectorAll("h1"), (heading) => heading.textContent?.trim() ?? "")
        .filter(Boolean)
        .join(" | ");
      if (text && seen.at(-1) !== text) seen.push(text);
    };
    (window as unknown as { headingRecorder: HeadingRecorder }).headingRecorder = {
      seen,
      restart: () => {
        seen.length = 0;
        read();
      },
    };
    new MutationObserver(read).observe(document, { childList: true, subtree: true, characterData: true });
  });
}

function headingsSeen(page: Page) {
  return page.evaluate(() => (window as unknown as { headingRecorder: HeadingRecorder }).headingRecorder.seen.slice());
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

async function waitForLoadedPage(page: Page, title: string, primary: string) {
  await expect(page.getByRole("heading", { level: 1, name: title, exact: true })).toBeVisible();
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("button", { name: primary, exact: true })).toBeVisible();
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
}

const areas = [
  { title: "Audits", path: viewPaths.audits, screens: ["EngagementsScreen", "AuditsIndexScreen"], primary: "New engagement" },
  { title: "Privacy", path: viewPaths.privacy, screens: ["DataSubjectRequestsScreen", "PrivacyIndexScreen"], primary: "Log request" },
];

for (const area of areas) {
  test(`the page title stays "${area.title}" while ${area.path} opens straight from the address bar`, async ({ page }) => {
    await recordHeadings(page);
    await mockOperatorWorkspace(page);
    await slowScreens(page, area.screens);
    await page.goto(area.path);
    await waitForLoadedPage(page, area.title, area.primary);
    expect(await headingsSeen(page)).toEqual([area.title]);
  });
}

test("the page title stays \"Audits\" while moving between its sections", async ({ page }) => {
  await recordHeadings(page);
  await mockOperatorWorkspace(page);
  await slowScreens(page, ["InternalAuditsScreen"]);
  await page.goto(viewPaths.engagements);
  await waitForLoadedPage(page, "Audits", "New engagement");
  await page.evaluate(() => (window as unknown as { headingRecorder: HeadingRecorder }).headingRecorder.restart());
  await page.getByRole("navigation", { name: "Audits sections", exact: true }).getByRole("link", { name: "Internal audits", exact: true }).click();
  await waitForLoadedPage(page, "Audits", "Plan internal audit");
  expect(await headingsSeen(page)).toEqual(["Audits"]);
});
