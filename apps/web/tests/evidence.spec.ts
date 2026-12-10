import { expect, test, type Page } from "@playwright/test";

import type { Check, Overview } from "../src/api";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";

const overviewPath = "**/api/overview";
const evidencePath = "/evidence";

test.beforeEach(async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
});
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
const failedCheck = {
  ...approvedCheck,
  id: "check-44",
  title: "Infrastructure change approval",
  status: "failed",
  observations: [{
    id: "observation-3",
    label: "Approval recorded after merge",
    detail: "The reviewer approved the change after it was merged.",
    recordedAt,
    source: "GitHub review #44",
  }],
} as const satisfies Check;
const sampleChecks = [approvedCheck, incompleteCheck, failedCheck];
const approvedLabel = `${approvedCheck.title} ${approvedCheck.repository}`;
const incompleteLabel = `${incompleteCheck.title} ${incompleteCheck.repository}`;

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  const violations = results.violations.map(({ id, nodes }) => ({
    id,
    nodes: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }));
  expect(violations).toEqual([]);
}

function isCompact(page: Page) {
  return (page.viewportSize()?.width ?? 1440) < 1024;
}

/** The public pages' navigation: the rail on wide screens, the drawer below 1024 px. */
function publicNavigation(page: Page) {
  return isCompact(page)
    ? page.getByRole("dialog", { name: "Navigation", exact: true })
    : page.getByRole("navigation", { name: "Workspace navigation", exact: true });
}

async function openPublicNavigation(page: Page) {
  if (!isCompact(page)) return;
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  await expect(publicNavigation(page)).toBeVisible();
}

async function closePublicNavigation(page: Page) {
  if (!isCompact(page)) return;
  await page.keyboard.press("Escape");
  await expect(publicNavigation(page)).toBeHidden();
}

function summarizeOverview(checks: readonly Check[]): Overview {
  let passed = 0;
  let failed = 0;
  let insufficientEvidence = 0;
  let latestCheckedAt: string | null = null;
  let latestMs = -Infinity;
  const repositories = new Set<string>();
  for (const check of checks) {
    if (check.status === "passed") passed += 1;
    else if (check.status === "failed") failed += 1;
    else insufficientEvidence += 1;
    repositories.add(check.repository);
    const ms = Date.parse(check.checkedAt);
    if (Number.isFinite(ms) && ms > latestMs) {
      latestMs = ms;
      latestCheckedAt = check.checkedAt;
    }
  }
  return {
    total: checks.length,
    passed,
    failed,
    insufficientEvidence,
    tenantCount: 0, repositoryCount: repositories.size,
    latestCheckedAt,
    recentChecks: checks.slice(0, 5).map(({ id, title, repository, checkedAt: ts, status }) => ({
      id,
      title,
      repository,
      checkedAt: ts,
      status,
    })),
  };
}

test("shows real check totals and links directly to recent evidence", { tag: "@matrix" }, async ({ page }) => {
  const overviewChecks: Check[] = [
    ...sampleChecks,
    { ...failedCheck, id: "check-45", title: "Service change approval" },
    { ...incompleteCheck, id: "check-46", title: "Access policy change approval" },
    { ...incompleteCheck, id: "check-47", title: "Data retention change approval" },
  ];
  let checksRequests = 0;
  await page.route(overviewPath, (route) => route.fulfill({
    json: summarizeOverview(overviewChecks),
  }));
  await routeChecks(page, (route) => {
    checksRequests += 1;
    return route.fulfill({ json: { checks: overviewChecks } });
  });
  await page.goto("/");

  await expect(page.getByRole("heading", { name: "Overview", exact: true })).toBeVisible();
  await openPublicNavigation(page);
  await expect(publicNavigation(page).getByRole("link", { name: "Overview", exact: true })).toHaveAttribute("aria-current", "page");
  await closePublicNavigation(page);
  expect(checksRequests).toBe(0);
  const checkResults = page.getByRole("region", { name: "Check results", exact: true });
  await expect(checkResults.getByRole("term")).toHaveCount(0);
  const failedLink = checkResults.getByRole("link", { name: "Failed: 2 of 6 checks", exact: true });
  const insufficientLink = checkResults.getByRole("link", { name: "Insufficient evidence: 3 of 6 checks", exact: true });
  const passedLink = checkResults.getByRole("link", { name: "Passed: 1 of 6 checks", exact: true });
  await expect(failedLink).toHaveAttribute("href", `${evidencePath}?result=failed`);
  await expect(insufficientLink).toHaveAttribute("href", `${evidencePath}?result=insufficient_evidence`);
  await expect(passedLink).toHaveAttribute("href", `${evidencePath}?result=passed`);

  const recentChecks = page.getByRole("region", { name: "Recent checks", exact: true });
  await expect(recentChecks.getByRole("listitem")).toHaveCount(5);
  await expect(recentChecks.locator("time").first()).toHaveAttribute("datetime", checkedAt);
  await expect(recentChecks.locator("time").first()).toHaveText(/14:20 UTC$/);
  const recent = recentChecks.getByRole("link", { name: incompleteLabel, exact: true });
  await expect(recent).toHaveAttribute("href", `${evidencePath}?check=${incompleteCheck.id}`);
  await expectAccessible(page);
  await recent.click();
  await expect(page).toHaveURL((url) => url.pathname === evidencePath
    && url.searchParams.get("check") === incompleteCheck.id);
  const details = page.getByRole("article", { name: incompleteCheck.title, exact: true });
  await expect(details).toBeVisible();
  await expect(details).toContainText(incompleteCheck.observations[0].source);

  await page.goto("/");
  await page.getByRole("region", { name: "Check results", exact: true })
    .getByRole("link", { name: "Failed: 2 of 6 checks", exact: true })
    .click();
  await expect(page).toHaveURL((url) => url.pathname === evidencePath
    && url.searchParams.get("result") === "failed");
  const filteredChecks = page.getByRole("table", { name: "Checks", exact: true });
  await expect(filteredChecks).toBeVisible();
  await expect(filteredChecks).toContainText(failedCheck.title);
  await expect(filteredChecks).toContainText("Service change approval");
  await expect(filteredChecks).not.toContainText(approvedCheck.title);
  await expect(filteredChecks).not.toContainText(incompleteCheck.title);

  await page.goto("/?view=evidence&check=missing");
  await expect(page.getByRole("heading", { name: "Check unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("article")).toHaveCount(0);
  await page.getByRole("link", { name: "Back to checks", exact: true }).click();
  await expect(page).toHaveURL(/\/evidence$/);
  await expect(page.getByRole("table", { name: "Checks", exact: true })).toBeVisible();
});

test("shows the selected check and exposes its evidence at this width", { tag: "@matrix" }, async ({ page }) => {
  await routeChecks(page, (route) => route.fulfill({ json: { checks: sampleChecks } }));
  await page.goto(evidencePath);

  await expect(page.getByRole("heading", { name: "Evidence", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: approvedCheck.title, exact: true })).toBeVisible();
  await expect(page.getByText(approvedCheck.observations[0].source, { exact: true })).toBeVisible();

  const checks = page.getByRole("table", { name: "Checks", exact: true });
  await expect(checks.getByRole("button")).toHaveCount(0);
  const otherCheck = checks.getByRole("link", { name: incompleteLabel, exact: true });
  await expect(otherCheck).toHaveAttribute("href", `${evidencePath}?check=${incompleteCheck.id}`);
  await otherCheck.click();

  await expect(otherCheck).toHaveAttribute("aria-current", "true");
  const details = page.getByRole("article", { name: incompleteCheck.title, exact: true });
  const breadcrumbs = details.getByRole("navigation", { name: "Check navigation", exact: true });
  await expect(breadcrumbs.getByRole("link", { name: "Checks", exact: true })).toHaveAttribute("href", evidencePath);
  await expect(details.getByRole("button", { name: "Back to checks" })).toHaveCount(0);
  const observations = details.getByRole("region", { name: "Observations", exact: true });
  await expect(observations.getByRole("heading", { name: "Observations", exact: true })).toBeVisible();
  await expect(details.locator(`time[datetime="${checkedAt}"]`)).toHaveText(/14:20 UTC$/);
  await expect(observations.locator(`time[datetime="${recordedAt}"]`)).toHaveText(/14:20 UTC$/);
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

test("a review is named by its reviewer's login, and one recorded before logins were stored in words, never by account or review number", async ({ page }) => {
  const commit = "a".repeat(40);
  const observation = (detail: string) => [{ ...approvedCheck.observations[0], detail }];
  const named = { ...approvedCheck, id: "check-50", title: "Release approval",
    observations: [{ ...observation(`GitHub records a review by octocat as approved. Reviewed commit ${commit}.`)[0],
      identifiers: [{ label: "GitHub account", value: "2" }, { label: "Review", value: "3" }] }] };
  const older = { ...approvedCheck, id: "check-51", title: "Hotfix approval",
    observations: observation(`GitHub records review #3 by actor #2 as approved. Reviewed commit ${commit}.`) };
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [named, older] } }));
  await page.goto(evidencePath);

  const namedDetails = page.getByRole("article", { name: named.title, exact: true });
  await expect(namedDetails).toContainText("GitHub records a review by octocat as approved.");
  // The account and the review number are kept under Details, as identifiers, and not in the sentence.
  const namedFacts = namedDetails.getByRole("region", { name: "Details", exact: true });
  await expect(namedFacts).toContainText("GitHub account");
  await expect(namedFacts.locator(".oc-identifier", { hasText: /^2$/ })).toBeVisible();
  await expect(namedFacts.locator(".oc-identifier", { hasText: /^3$/ })).toBeVisible();
  await expect(namedFacts.getByRole("button", { name: "Copy GitHub account", exact: true })).toBeVisible();
  await expect(namedFacts.getByRole("button", { name: "Copy review", exact: true })).toBeVisible();
  await page.getByRole("table", { name: "Checks", exact: true })
    .getByRole("link", { name: `${older.title} ${older.repository}`, exact: true }).click();
  const olderDetails = page.getByRole("article", { name: older.title, exact: true });
  await expect(olderDetails).toContainText("GitHub records a review by a GitHub account whose login was not recorded as approved.");
  await expect(olderDetails).toContainText(`Reviewed commit ${commit}.`);
  await expect(olderDetails).not.toContainText("actor #");
  await expect(olderDetails).not.toContainText("review #3");
  await expect(olderDetails.getByRole("region", { name: "Details", exact: true })).not.toContainText("GitHub account");
});

test("opens a different check using the keyboard with visible focus", { tag: "@matrix" }, async ({ page, browserName }) => {
  await routeChecks(page, (route) => route.fulfill({ json: { checks: sampleChecks } }));
  await page.goto(evidencePath);

  const nextCheck = page.getByRole("link", { name: incompleteLabel, exact: true });
  await expect(nextCheck).toBeVisible();

  // macOS WebKit uses Option+Tab to navigate links and buttons.
  const focusNext = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  const focusPrev = browserName === "webkit" && process.platform === "darwin" ? "Alt+Shift+Tab" : "Shift+Tab";
  await page.keyboard.press(focusNext);
  await expect(page.getByRole("link", { name: "Skip to content", exact: true })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("main")).toBeFocused();

  const firstCheck = page.getByRole("link", { name: approvedLabel, exact: true });
  // The result filter and a scrollable table container sit before the first row in tab order.
  for (let step = 0; step < 4; step += 1) {
    await page.keyboard.press(focusNext);
    if (await firstCheck.evaluate((link) => document.activeElement === link)) break;
  }
  await expect(firstCheck).toBeFocused();
  await page.keyboard.press(focusNext);
  await expect(nextCheck).toBeFocused();
  const focusRing = await nextCheck.evaluate((link) => {
    const style = getComputedStyle(link);
    return link.matches(":focus-visible") && style.outlineStyle !== "none" && parseFloat(style.outlineWidth) >= 2;
  });
  expect(focusRing).toBe(true);

  await page.keyboard.press("Enter");
  await expect(nextCheck).toHaveAttribute("aria-current", "true");
  const detailHeading = page.getByRole("heading", { name: incompleteCheck.title, exact: true });
  await expect(detailHeading).toBeVisible();

  if (page.viewportSize()?.width === 360) {
    await expect(detailHeading).toBeFocused();
    await expect(page.getByRole("button", { name: "Back to checks" })).toHaveCount(0);
    await page.keyboard.press(focusPrev);
    await expect(
      page.getByRole("navigation", { name: "Check navigation", exact: true }).getByRole("link", { name: "Checks", exact: true }),
    ).toBeFocused();
    await page.keyboard.press("Enter");
    await expect(nextCheck).toBeFocused();
  }
});

test("opens a connector check and copies its full check ID", { tag: "@narrow" }, async ({ page }) => {
  const connectorCheck = {
    ...incompleteCheck,
    id: `google-directory-2sv-${"4f9a1c07".repeat(8)}`,
    title: "Super admin 2-Step Verification",
    repository: "Google Workspace C03n7wnd",
    source: {
      provider: "google_workspace",
      targetName: "Google Workspace C03n7wnd",
      coverage: "partial",
      coverageReasons: ["missing_permission"],
      health: "revoked",
    },
  } as const satisfies Check;
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText: async (text: string) => { (window as unknown as { copied: string }).copied = text; } },
    });
  });
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [approvedCheck, connectorCheck] } }));
  await page.goto(evidencePath);

  const trigger = page.getByRole("link", { name: `${connectorCheck.title} ${connectorCheck.repository}`, exact: true });
  await trigger.click();
  await expect(trigger).toHaveAttribute("aria-current", "true");
  const details = page.getByRole("article", { name: connectorCheck.title, exact: true });
  await expect(details).toBeVisible();
  await expect(details.getByText(connectorCheck.id, { exact: true })).toHaveCount(0);
  await expect(details.locator('[data-status-form="attention"]', { hasText: "Needs attention" })).toBeVisible();
  await expect(details.locator("code", { hasText: connectorCheck.repository })).toHaveCount(0);
  await details.getByRole("button", { name: "Copy check", exact: true }).click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { copied?: string }).copied)).toBe(connectorCheck.id);
  const viewport = await page.evaluate(() => ({
    available: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
  }));
  expect(viewport.document).toBeLessThanOrEqual(viewport.available);
  await expectAccessible(page);
});

test("changes appearance by keyboard and remembers the result", { tag: "@matrix" }, async ({ page, browserName }) => {
  await page.emulateMedia({ colorScheme: "dark" });
  await routeChecks(page, (route) => route.fulfill({ json: { checks: sampleChecks } }));
  await page.goto(evidencePath);

  const main = page.getByRole("main");
  const navigation = publicNavigation(page);
  const appearance = navigation.getByRole("button", { name: "Appearance", exact: true });
  const activeTitle = main.getByRole("link", { name: approvedLabel, exact: true });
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
  const overviewLink = navigation.getByRole("link", { name: "Overview", exact: true });
  const evidenceLink = navigation.getByRole("link", { name: "Evidence", exact: true });
  const focusNext = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  await openPublicNavigation(page);
  await overviewLink.focus();
  await expect(overviewLink).toBeFocused();
  await page.keyboard.press(focusNext);
  await expect(evidenceLink).toBeFocused();
  await page.keyboard.press(focusNext);
  await expect(appearance).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(option("Light")).toHaveAttribute("aria-checked", "true");
  await expect(option("Monochrome")).toHaveAttribute("aria-checked", "true");
  await expect(page.getByRole("menuitemradio")).toHaveText([
    "Light", "Dark", "System", "Monochrome", "Blue", "Violet", "Teal", "Cyan", "Pink", "Orange", "Amber",
  ]);

  await choose("Dark");
  await expect(main).toHaveCSS("color-scheme", "dark");
  await expect(activeTitle).toHaveCSS("color", monochrome);
  const checksTable = main.getByRole("table", { name: "Checks", exact: true });
  const failed = checksTable.locator('[data-variant="error"]').first();
  const warning = checksTable.locator('[data-variant="warning"]').first();
  const failureColor = await failed.evaluate((badge) => getComputedStyle(badge).backgroundColor);
  const warningColor = await warning.evaluate((badge) => getComputedStyle(badge).backgroundColor);
  const [failureRed, failureGreen, failureBlue] = failureColor.match(/\d+/g) ?? [];
  const [warningRed, warningGreen, warningBlue] = warningColor.match(/\d+/g) ?? [];
  expect(Number(failureRed)).toBeGreaterThan(Math.max(Number(failureGreen), Number(failureBlue)));
  expect(Number(warningRed)).toBeGreaterThan(Number(warningGreen));
  expect(Number(warningGreen)).toBeGreaterThan(Number(warningBlue));

  await appearance.press("Enter");
  await choose("Teal");
  await expect(activeTitle).not.toHaveCSS("color", monochrome);
  await activeTitle.evaluate((el) => Promise.all(el.getAnimations().map((animation) => animation.finished.catch(() => {}))));
  const teal = await activeTitle.evaluate((title) => getComputedStyle(title).color);
  await expect(failed).toHaveCSS("background-color", failureColor);
  await expect(warning).toHaveCSS("background-color", warningColor);
  await closePublicNavigation(page);
  await expectAccessible(page);

  await page.reload();
  await expect(main).toHaveCSS("color-scheme", "dark");
  await expect(activeTitle).toHaveCSS("color", teal);

  await openPublicNavigation(page);
  await overviewLink.click();
  await expect(page).toHaveURL(/\/$/);
  await expect(main).toHaveCSS("color-scheme", "dark");
  await openPublicNavigation(page);
  await evidenceLink.click();
  await expect(activeTitle).toHaveCSS("color", teal);

  await openPublicNavigation(page);
  await appearance.press("Enter");
  await expect(option("Dark")).toHaveAttribute("aria-checked", "true");
  await expect(option("Teal")).toHaveAttribute("aria-checked", "true");
  await choose("Light");
  await expect(main).toHaveCSS("color-scheme", "light");
});

test("shows loading until the request completes, then shows the empty workspace", async ({ page }) => {
  let releaseResponse!: () => void;
  const responseReady = new Promise<void>((resolve) => {
    releaseResponse = resolve;
  });
  await routeChecks(page, async (route) => {
    await responseReady;
    await route.fulfill({ json: { checks: [] } });
  });
  try {
    await page.goto(evidencePath, { waitUntil: "domcontentloaded" });
    await expect(page.getByRole("status").filter({ hasText: "Loading workspace" })).toHaveCount(1);
    await expect(page.getByRole("heading", { name: "No checks yet", exact: true })).toHaveCount(0);
  } finally {
    releaseResponse();
  }
  await expect(page.getByRole("heading", { name: "No checks yet" })).toBeVisible();
  await expectAccessible(page);
});

test("retries the request after a temporary server error", async ({ page }) => {
  let recovered = false;
  await routeChecks(page, (route) =>
    recovered
      ? route.fulfill({ json: { checks: sampleChecks } })
      : route.fulfill({ status: 500, json: { message: "Temporary service error" } }),
  );
  await page.goto(evidencePath);
  await expect(page.getByRole("heading", { name: "Could not load evidence" })).toBeVisible();
  recovered = true;
  await page.getByRole("region", { name: "Could not load evidence", exact: true })
    .getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("heading", { name: approvedCheck.title, exact: true })).toBeVisible();
});

test("renders a permission error without exposing evidence", async ({ page }) => {
  await routeChecks(page, (route) => route.fulfill({ status: 403, json: { message: "Forbidden" } }));
  await page.goto(evidencePath);
  await expect(page.getByRole("heading", { name: "Evidence access unavailable" })).toBeVisible();
  await expect(page.getByText("You do not have permission to view these checks.")).toBeVisible();
  await expect(page.getByRole("table", { name: "Checks", exact: true })).toHaveCount(0);
  await expectAccessible(page);
});

test("reads demo evidence from the running server", { tag: "@matrix" }, async ({ page, baseURL }) => {
  test.skip((process.env.OPEN_COMPLIANCE_DEMO ?? process.env.PORTABLE_COMPLIANCE_DEMO) !== "1", "Requires a Compose demo instance");

  const origin = new URL("/", baseURL).origin;
  const offOrigin = new Set<string>();
  page.on("request", (request) => {
    const url = new URL(request.url());
    if (url.origin !== origin) offOrigin.add(url.origin);
  });

  await page.goto(evidencePath);
  const checks = page.getByRole("table", { name: "Checks", exact: true });
  await expect(checks.getByRole("link")).toHaveCount(3);
  const incomplete = checks.getByRole("row").filter({
    has: page.locator('[data-variant="warning"]', { hasText: "Insufficient evidence" }),
  });
  await incomplete.getByRole("link").click();
  const details = page.getByRole("article", { name: "Change approval", exact: true });
  await expect(details.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(details.getByRole("heading", { name: "Observations", exact: true })).toBeVisible();
  await expect(details.getByText("Merge event on pull request #28", { exact: true })).toBeVisible();
  expect([...offOrigin]).toEqual([]);
});

test("selecting a check moves focus to the detail heading whenever the split stacks below 1024 px", { tag: "@matrix" }, async ({ page }) => {
  await routeChecks(page, (route) => route.fulfill({ json: { checks: sampleChecks } }));
  await page.goto(evidencePath);

  const trigger = page.getByRole("link", { name: incompleteLabel, exact: true });
  await expect(trigger).toBeVisible();
  await trigger.click();

  const detailHeading = page.locator("#selected-check");
  await expect(detailHeading).toHaveText(incompleteCheck.title);
  if (isCompact(page)) {
    await expect(detailHeading).toBeFocused();
  } else {
    await expect(trigger).toBeFocused();
  }

  // Opening a check directly by URL also focuses the stacked detail heading below 1024 px.
  await page.goto(`${evidencePath}?check=${failedCheck.id}`);
  await expect(detailHeading).toHaveText(failedCheck.title);
  if (isCompact(page)) {
    await expect(detailHeading).toBeFocused();
  }
});
