import { expect, test, type Page } from "@playwright/test";

/**
 * Walks the example workspace as the operator and the reviewer and fails if any screen draws a
 * badge for a state other than the two that earn one. Needs the example API behind the served
 * build (APPROVAL_EXAMPLE=true); without it the spec skips.
 */
const BADGE_STATES = new Set(["Failed", "Insufficient evidence"]);
const EXAMPLE_READY_MS = 10_000;

const OPERATOR_VIEWS = [
  "/",
  "/?view=my-work",
  "/?view=evidence",
  "/?view=controls",
  "/?view=program-scope",
  "/?view=risk-register",
  "/?view=applicability-statements",
  "/?view=policies",
  "/?view=frameworks",
  "/?view=findings",
  "/?view=engagements",
  "/?view=members",
  "/?view=tests",
  "/?view=notifications",
  "/?view=setup-check",
  "/?view=google-workspace",
  "/?view=roadmap",
];
const REVIEWER_VIEWS = ["/?view=engagements", "/?view=evidence"];

async function exampleServed(page: Page) {
  const response = await page.request.get("/api/example/roster").catch(() => null);
  return response?.status() === 200;
}

const exampleChooser = (page: Page) => page.getByRole("region", { name: "Example workspace" });

async function enterAs(page: Page, role: "Operator" | "Reviewer") {
  await page.goto("/");
  const signedIn = page.waitForResponse((response) =>
    response.url().endsWith("/api/example/session") && response.request().method() === "POST");
  await exampleChooser(page).getByRole("button", { name: new RegExp(`^${role}`) }).click();
  expect((await signedIn).ok()).toBe(true);
  await expect(exampleChooser(page)).toHaveCount(0, { timeout: EXAMPLE_READY_MS });
}

async function badgeLabels(page: Page) {
  await page.waitForLoadState("networkidle");
  return page.locator(".astryx-badge").allInnerTexts();
}

async function expectOnlyResultBadges(page: Page, where: string) {
  const labels = (await badgeLabels(page)).map((label) => label.trim());
  // A walk that lost its session would only see the sign-in screen.
  await expect(exampleChooser(page), where).toHaveCount(0);
  expect(labels.filter((label) => !BADGE_STATES.has(label)), where).toEqual([]);
  return labels.length;
}

/** Opens the first row link of the main table, so a record's own marks are walked too. */
async function openFirstRecord(page: Page) {
  const link = page.getByRole("main").getByRole("table").first().getByRole("link").first();
  if ((await link.count()) === 0) return false;
  await link.click();
  return true;
}

test.beforeEach(async ({ page }) => {
  test.skip(!(await exampleServed(page)), "Serve the build in front of the example API to walk the example workspace.");
  // Each walk loads every screen of the workspace in turn.
  test.slow();
});

test("the operator sees a badge only for a failed check or insufficient evidence", async ({ page }) => {
  await enterAs(page, "Operator");
  let badges = 0;
  for (const view of OPERATOR_VIEWS) {
    await page.goto(view);
    badges += await expectOnlyResultBadges(page, view);
    if (view === "/?view=controls" && (await openFirstRecord(page))) {
      badges += await expectOnlyResultBadges(page, `${view} record`);
    }
  }
  const checks = page.getByRole("table", { name: "Checks", exact: true });
  await page.goto("/?view=evidence");
  await checks.getByRole("button").first().click();
  badges += await expectOnlyResultBadges(page, "evidence detail");
  // The example holds a failed and an insufficient-evidence record, so the walk saw both badges.
  expect(badges).toBeGreaterThan(0);
});

test("the reviewer sees a badge only for a failed check or insufficient evidence", async ({ page }) => {
  await enterAs(page, "Reviewer");
  for (const view of REVIEWER_VIEWS) {
    await page.goto(view);
    await expectOnlyResultBadges(page, view);
  }
  await page.goto("/?view=engagements");
  const engagement = page.getByRole("main").getByRole("button").filter({ hasText: /review|engagement/i }).first();
  if ((await engagement.count()) > 0) {
    await engagement.click();
    await expectOnlyResultBadges(page, "engagement detail");
  }
});
