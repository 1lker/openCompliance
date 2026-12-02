import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import type { Check } from "../src/api";

const checksPath = "**/api/checks";
const recordedAt = "2026-10-15T14:20:17.123456Z";
const checkedAt = "2026-10-15T14:20:32.654321Z";
const approvedCheck = {
  id: "check-42",
  title: "Production change approval",
  description: "Compare review and merge timestamps for a production change.",
  repository: "example/dispatch",
  checkedAt,
  status: "passed",
  rule: "An independent approval must precede the merge.",
  observations: [
    {
      id: "observation-1",
      label: "Independent review recorded",
      detail: "An independent reviewer approved the change before it was merged.",
      recordedAt,
      source: "GitHub review #42",
    },
  ],
} as const satisfies Check;
const incompleteCheck = {
  id: "check-43",
  title: "Emergency change approval",
  description: "Check whether the emergency change has an independent review record.",
  repository: "example/dispatch",
  checkedAt,
  status: "insufficient_evidence",
  rule: "An emergency change needs a recorded independent review.",
  observations: [
    {
      id: "observation-2",
      label: "Review record missing",
      detail: "The imported snapshot did not contain any independent review records.",
      recordedAt,
      source: "GitHub pull request #43",
    },
  ],
} as const satisfies Check;
const sampleChecks = [approvedCheck, incompleteCheck];
const approvedLabel = `${approvedCheck.title} ${approvedCheck.repository}`;
const incompleteLabel = `${incompleteCheck.title} ${incompleteCheck.repository}`;

async function expectAccessible(page: Page) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"])
    .analyze();
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

test("shows the selected check and exposes its evidence at this width", async ({ page }) => {
  await page.route(checksPath, (route) => route.fulfill({ json: { checks: sampleChecks } }));
  await page.goto("/");

  await expect(page.getByRole("heading", { name: "Evidence", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: approvedCheck.title, exact: true })).toBeVisible();
  await expect(page.getByText(approvedCheck.observations[0].source, { exact: true })).toBeVisible();

  const checks = page.getByRole("table", { name: "Checks", exact: true });
  const otherCheck = checks.getByRole("button", { name: incompleteLabel, exact: true });
  await otherCheck.click();

  await expect(otherCheck).toHaveAttribute("aria-current", "true");
  const details = page.getByRole("article", { name: incompleteCheck.title, exact: true });
  const observations = details.getByRole("region", { name: "Observations", exact: true });
  await expect(observations.getByRole("heading", { name: "Observations", exact: true })).toBeVisible();
  await expect(details.getByText(/14:20:32\.654321/)).toHaveAttribute("datetime", checkedAt);
  await expect(observations.getByText(/14:20:17\.123456/)).toHaveAttribute("datetime", recordedAt);
  await expect(details.getByText(incompleteCheck.rule, { exact: true })).toBeVisible();
  await expect(details.getByText(incompleteCheck.observations[0].detail, { exact: true })).toBeVisible();
  await expect(details.getByText(incompleteCheck.observations[0].source, { exact: true })).toBeVisible();
  await expect(details.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  const viewport = await page.evaluate(() => ({
    available: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
  }));
  expect(viewport.document).toBeLessThanOrEqual(viewport.available);
  await expectAccessible(page);
});

test("opens a different check using the keyboard with visible focus", async ({ page, browserName }) => {
  await page.route(checksPath, (route) => route.fulfill({ json: { checks: sampleChecks } }));
  await page.goto("/");

  const nextCheck = page.getByRole("button", { name: incompleteLabel, exact: true });
  await expect(nextCheck).toBeVisible();

  // macOS WebKit uses Option+Tab to navigate links and buttons.
  const focusNext = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  await page.keyboard.press(focusNext);
  await expect(page.getByRole("link", { name: "Skip to content", exact: true })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("main")).toBeFocused();

  const firstCheck = page.getByRole("button", { name: approvedLabel, exact: true });
  // A scrollable table puts its container in the tab order.
  for (let step = 0; step < 2; step += 1) {
    await page.keyboard.press(focusNext);
    if (await firstCheck.evaluate((button) => document.activeElement === button)) break;
  }
  await expect(firstCheck).toBeFocused();
  await page.keyboard.press(focusNext);
  await expect(nextCheck).toBeFocused();
  const focusRing = await nextCheck.evaluate((button) => {
    const style = getComputedStyle(button);
    return button.matches(":focus-visible") && style.outlineStyle !== "none" && parseFloat(style.outlineWidth) >= 2;
  });
  expect(focusRing).toBe(true);

  await page.keyboard.press("Enter");
  await expect(nextCheck).toHaveAttribute("aria-current", "true");
  const detailHeading = page.getByRole("heading", { name: incompleteCheck.title, exact: true });
  await expect(detailHeading).toBeVisible();

  if (page.viewportSize()?.width === 360) {
    await expect(detailHeading).toBeFocused();
    await page.keyboard.press(focusNext);
    await expect(page.getByRole("button", { name: "Back to checks", exact: true })).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(nextCheck).toBeFocused();
  }
});

test("changes appearance by keyboard and remembers the result", async ({ page, browserName }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await page.route(checksPath, (route) => route.fulfill({ json: { checks: sampleChecks } }));
  await page.goto("/");

  const main = page.getByRole("main");
  const appearance = page.getByRole("button", { name: "Appearance", exact: true });
  const activeTitle = main.getByRole("button", { name: approvedLabel, exact: true })
    .getByText(approvedCheck.title, { exact: true });
  const monochrome = /^rgb\((\d+), \1, \1\)$/;
  const option = (name: string) => page.getByRole("menuitemradio", { name, exact: true });
  const choose = async (name: string) => {
    const selected = option(name);
    await expect(selected).toBeVisible();
    const options = page.getByRole("menuitemradio");
    await expect(options.and(page.locator(":focus"))).toBeVisible();
    const count = await options.count();
    for (let step = 0; step < count; step += 1) {
      if (await selected.evaluate((item) => document.activeElement === item)) break;
      await page.keyboard.press("ArrowDown");
    }
    await expect(selected).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(appearance).toHaveAttribute("aria-expanded", "false");
  };

  await expect(main).toHaveCSS("color-scheme", "light");
  await expect(activeTitle).toHaveCSS("color", monochrome);
  const evidenceLink = page.getByRole("link", { name: "Evidence", exact: true });
  const roadmapLink = page.getByRole("link", { name: "Roadmap", exact: true });
  const focusNext = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  await page.keyboard.press(focusNext);
  await page.keyboard.press(focusNext);
  await expect(evidenceLink).toBeFocused();
  await page.keyboard.press(focusNext);
  await expect(roadmapLink).toBeFocused();
  await page.keyboard.press(focusNext);
  await expect(appearance).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(option("Light")).toHaveAttribute("aria-checked", "true");
  await expect(option("Monochrome")).toHaveAttribute("aria-checked", "true");

  await choose("Dark");
  await expect(main).toHaveCSS("color-scheme", "dark");
  await expect(activeTitle).toHaveCSS("color", monochrome);
  await appearance.press("Enter");
  await choose("Blue");
  await expect(activeTitle).not.toHaveCSS("color", monochrome);
  const blue = await activeTitle.evaluate((title) => getComputedStyle(title).color);
  // The accent updates before Astryx's finite button color transitions finish.
  await page.evaluate(async () => {
    const running = document.getAnimations().filter((animation) =>
      animation.playState === "running" && Number.isFinite(animation.effect?.getComputedTiming().endTime),
    );
    await Promise.allSettled(running.map((animation) => animation.finished));
  });
  await expectAccessible(page);

  await page.reload();
  await expect(main).toHaveCSS("color-scheme", "dark");
  await expect(activeTitle).toHaveCSS("color", blue);

  await roadmapLink.click();
  await expect(page).toHaveURL(/\?view=roadmap$/);
  await expect(main).toHaveCSS("color-scheme", "dark");
  await evidenceLink.click();
  await expect(activeTitle).toHaveCSS("color", blue);

  await appearance.press("Enter");
  await expect(option("Dark")).toHaveAttribute("aria-checked", "true");
  await expect(option("Blue")).toHaveAttribute("aria-checked", "true");
  await choose("Light");
  await expect(main).toHaveCSS("color-scheme", "light");
});

test("shows loading until the request completes, then shows the empty workspace", async ({ page }) => {
  let releaseResponse!: () => void;
  const responseReady = new Promise<void>((resolve) => {
    releaseResponse = resolve;
  });
  await page.route(checksPath, async (route) => {
    await responseReady;
    await route.fulfill({ json: { checks: [] } });
  });
  try {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("progressbar", { name: "Loading evidence", exact: true })).toBeVisible();
  } finally {
    releaseResponse();
  }
  await expect(page.getByRole("heading", { name: "No checks yet" })).toBeVisible();
  await expectAccessible(page);
});

test("retries the request after a temporary server error", async ({ page }) => {
  let recovered = false;
  await page.route(checksPath, (route) =>
    recovered
      ? route.fulfill({ json: { checks: sampleChecks } })
      : route.fulfill({ status: 500, json: { message: "Temporary service error" } }),
  );
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Could not load evidence" })).toBeVisible();
  recovered = true;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("heading", { name: approvedCheck.title, exact: true })).toBeVisible();
});

test("renders a permission error without exposing evidence", async ({ page }) => {
  await page.route(checksPath, (route) => route.fulfill({ status: 403, json: { message: "Forbidden" } }));
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Evidence access unavailable" })).toBeVisible();
  await expect(page.getByText("You do not have permission to view these checks.")).toBeVisible();
  await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
  await expectAccessible(page);
});

test("reads demo evidence from the running server", async ({ page, baseURL }) => {
  test.skip((process.env.OPEN_COMPLIANCE_DEMO ?? process.env.PORTABLE_COMPLIANCE_DEMO) !== "1", "Requires a Compose demo instance");

  const origin = new URL("/", baseURL).origin;
  const offOrigin = new Set<string>();
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.origin !== origin) offOrigin.add(url.origin);
  });

  await page.goto("/");
  const checks = page.getByRole("table", { name: "Checks", exact: true });
  await expect(checks.getByRole("button")).toHaveCount(3);
  const incomplete = checks.getByRole("row").filter({
    has: page.getByRole("cell", { name: "Insufficient evidence", exact: true }),
  });
  await incomplete.getByRole("button").click();
  const details = page.getByRole("article", { name: "Change approval", exact: true });
  await expect(details.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(details.getByRole("heading", { name: "Observations", exact: true })).toBeVisible();
  await expect(details.getByText("Merge event on pull request #28", { exact: true })).toBeVisible();
  expect([...offOrigin]).toEqual([]);
});
