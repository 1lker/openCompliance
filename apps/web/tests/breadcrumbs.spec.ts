import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { mockReadiness } from "./support/readiness";

type TestCatalog = components["schemas"]["TestCatalog"];
type TestRuleDetail = components["schemas"]["TestRuleDetail"];
type CustomCatalogEntry = components["schemas"]["CustomCatalogEntry"];
type CustomRuleDetail = components["schemas"]["CustomRuleDetail"];
type PackSummary = components["schemas"]["PackSummary"];
type GapView = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];

/** DESIGN.md 4.4 touch-target span (`var(--spacing-11)`), probed 2 px inside each outer edge. */
const TOUCH_TARGET_PX = 44;
const EDGE_INSET_PX = 2;

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = { id: "priya-shah", displayName: "Priya Shah", active: true };
const timestamp = "2026-12-06T09:00:00Z";

const restoreEntry: CustomCatalogEntry = {
  rule: {
    id: "backups.restore-tested",
    title: "Backup restore tested",
    description: "A backup of each production database was restored into a scratch instance and read back.",
    passesWhen: "The restore finished and every table was read.",
    failsWhen: "The restore failed or a table could not be read.",
    cadenceHours: 24,
    createdBy: priya,
    createdAt: timestamp,
  },
  state: "not_reported",
  latestReportedAt: null,
  results: { subjects: 0, passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 0 },
};

const superAdminEntry: TestCatalog["entries"][number] = {
  ruleId: "google-workspace.super-admin-count",
  title: "Number of super admin accounts within range",
  provider: "google_workspace",
  version: "google-workspace.super-admin-count@2",
  permissions: [],
  resourceScope: "Active Google Workspace users.",
  cadence: { kind: "on_request" },
  requirements: [],
  howToFix: "Connect Google Workspace and run the test.",
  versions: [{
    version: "google-workspace.super-admin-count@2",
    checks: "Reads every user of the tenant and counts active super admins.",
    passesWhen: "Count is within the configured range.",
    failsWhen: "Count is outside the configured range.",
    insufficientWhen: "Users could not be read.",
  }],
  connectorHealth: "not_configured",
  state: "disabled",
  scopes: [],
};

const soc2Pack: PackSummary = {
  origin: "shipped",
  framework: "aicpa-soc2-security",
  edition: "2017",
  name: "SOC 2 Security (Common Criteria)",
  sourceNote: "Identifiers only.",
  licenceNote: "Titles are paraphrased.",
  requirementCount: 2,
  mappedRequirementCount: 0,
  active: true,
  activation: { active: true, recordedByMemberId: operator.memberId, recordedAt: timestamp },
  recorded: { recordedByMemberId: operator.memberId, recordedAt: timestamp },
};

function requirement(identifier: string, title: string, parent: string | null, state: Requirement["state"]): Requirement {
  return { identifier, title, parent, description: null, state, controls: [], notAdopted: [], policies: [] };
}

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

async function mockTestsAndCustomRule(page: Page) {
  await mockSession(page);
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, entries: [superAdminEntry], unknown: [] } satisfies TestCatalog }),
  );
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, rules: [restoreEntry], nextAfter: null, total: 1 } }),
  );
  await page.route(/\/api\/custom-rules\/backups\.restore-tested(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        entry: restoreEntry,
        results: [],
        nextAfter: null,
        controls: [],
      } satisfies CustomRuleDetail,
    }),
  );
  await page.route(/\/api\/test-catalog\/google-workspace\.super-admin-count(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        entry: superAdminEntry,
        runs: [],
        nextAfter: null,
        controls: [],
        intendedControls: [],
        starterControls: [],
        detachedControls: [],
        settings: [],
      } satisfies TestRuleDetail,
    }),
  );
}

async function mockFrameworkRequirement(page: Page) {
  await mockSession(page);
  await mockReadiness(page, operator);
  const requirements = [
    requirement("CC8", "Change management", null, "section"),
    requirement("CC8.1", "Authorising and testing changes", "CC8", "no_control"),
  ];
  const gapView: GapView = {
    access: operator,
    pack: soc2Pack,
    counts: { noControl: 1, mapped: 0 },
    requirements,
    unmappedCitations: [],
  };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Pack] } }),
  );
  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/requirements(?:\?|$)/, (route) =>
    route.fulfill({ json: gapView }),
  );
  await page.route(/\/api\/connector-coverage\/requirements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, rules: [] } }),
  );
  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/requirements\/.*\/control-tests(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, tests: [] } }),
  );
}

function isTouchTargetLayout(page: Page) {
  return page.evaluate(() => window.matchMedia("(width < 40rem), (pointer: coarse)").matches);
}

type EdgeName = "top" | "bottom" | "left" | "right";
type Point = { x: number; y: number };
type PointerAction = (point: Point) => Promise<void>;

async function outerEdgePoint(link: Locator, edge: EdgeName): Promise<Point> {
  const box = await link.boundingBox();
  expect(box).not.toBeNull();
  const cx = box!.x + box!.width / 2;
  const cy = box!.y + box!.height / 2;
  const halfX = Math.max(box!.width, TOUCH_TARGET_PX) / 2 - EDGE_INSET_PX;
  const halfY = Math.max(box!.height, TOUCH_TARGET_PX) / 2 - EDGE_INSET_PX;
  if (edge === "top") return { x: cx, y: cy - halfY };
  if (edge === "bottom") return { x: cx, y: cy + halfY };
  if (edge === "left") return { x: cx - halfX, y: cy };
  return { x: cx + halfX, y: cy };
}

/**
 * Verifies that a tap or click near the top edge of `heading` (horizontally aligned with `linkAbove`
 * when the heading spans that column) reaches `heading` itself instead of triggering a breadcrumb above it.
 */
async function expectHeadingReceivesPointer(
  heading: Locator,
  linkAbove: Locator,
  act: PointerAction,
) {
  const headingBox = await heading.boundingBox();
  const linkBox = await linkAbove.boundingBox();
  expect(headingBox).not.toBeNull();
  expect(linkBox).not.toBeNull();

  const preferredX = linkBox!.x + linkBox!.width / 2;
  const x = Math.min(
    Math.max(preferredX, headingBox!.x + EDGE_INSET_PX),
    headingBox!.x + headingBox!.width - EDGE_INSET_PX,
  );
  const y = headingBox!.y + EDGE_INSET_PX;

  await heading.evaluate((element) => {
    const win = window as unknown as { __ocHeadingPointerReached?: boolean };
    win.__ocHeadingPointerReached = false;
    element.addEventListener("pointerdown", (event: Event) => {
      win.__ocHeadingPointerReached = element.contains(event.target as Node | null);
    }, { once: true });
  });

  await act({ x, y });

  const reachedHeading = await heading.page().evaluate(() => {
    const win = window as unknown as { __ocHeadingPointerReached?: boolean };
    const hit = win.__ocHeadingPointerReached === true;
    delete win.__ocHeadingPointerReached;
    return hit;
  });
  expect(reachedHeading).toBe(true);
}

/**
 * Verifies that a real click or tap at `point` reaches `link` without leaving the current page,
 * so every outer edge can be checked before following the link on the final edge.
 */
async function expectLinkReceivesPointer(
  link: Locator,
  point: Point,
  act: PointerAction,
  message: string,
) {
  await link.evaluate((element) => {
    const win = window as unknown as { __ocLinkPointerReached?: boolean };
    win.__ocLinkPointerReached = false;
    element.addEventListener("click", (event: Event) => {
      event.preventDefault();
      event.stopPropagation();
      win.__ocLinkPointerReached = element.contains(event.target as Node | null);
    }, { once: true });
  });

  await act(point);

  const reachedLink = await link.page().evaluate(() => {
    const win = window as unknown as { __ocLinkPointerReached?: boolean };
    const hit = win.__ocLinkPointerReached === true;
    delete win.__ocLinkPointerReached;
    return hit;
  });
  expect(reachedLink, message).toBe(true);
}

test("custom rule breadcrumb follows clicks across its outer touch target without covering the page heading below", { tag: "@matrix" }, async ({ page }) => {
  await mockTestsAndCustomRule(page);
  const clickPoint: PointerAction = ({ x, y }) => page.mouse.click(x, y);
  const touchLayout = await isTouchTargetLayout(page);

  await page.goto("/tests?custom=backups.restore-tested");
  const customHeading = page.getByRole("heading", { level: 1, name: restoreEntry.rule.title });
  await expect(customHeading).toBeVisible();

  const customCrumbs = page.getByRole("navigation", { name: "Test navigation" });
  const customTestsLink = customCrumbs.getByRole("link", { name: "Tests", exact: true });
  await expectHeadingReceivesPointer(customHeading, customTestsLink, clickPoint);
  await expect(page).toHaveURL(/[?&]custom=backups\.restore-tested(&|$)/);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  expect(overflow).toBe(false);

  if (touchLayout) {
    for (const edge of ["bottom", "left", "right"] as const) {
      await expectLinkReceivesPointer(
        customTestsLink,
        await outerEdgePoint(customTestsLink, edge),
        clickPoint,
        `clicking ${edge} edge of Tests`,
      );
    }
    await clickPoint(await outerEdgePoint(customTestsLink, "top"));
  } else {
    await customTestsLink.click();
  }
  await expect(page, "clicking top edge of Tests").toHaveURL(/\/tests$/);
  await expect(page.getByRole("heading", { level: 1, name: "Tests" })).toBeVisible();
});

test("wrapped test record breadcrumb follows clicks across its outer touch target without covering the page heading below", { tag: "@matrix" }, async ({ page }) => {
  await mockTestsAndCustomRule(page);
  const clickPoint: PointerAction = ({ x, y }) => page.mouse.click(x, y);
  const touchLayout = await isTouchTargetLayout(page);

  await page.goto("/tests?rule=google-workspace.super-admin-count");
  const testHeading = page.getByRole("heading", { level: 1, name: superAdminEntry.title });
  await expect(testHeading).toBeVisible();

  const testCrumbs = page.getByRole("navigation", { name: "Test navigation" });
  const testTestsLink = testCrumbs.getByRole("link", { name: "Tests", exact: true });
  await expectHeadingReceivesPointer(testHeading, testTestsLink, clickPoint);
  await expect(page).toHaveURL(/[?&]rule=google-workspace\.super-admin-count(&|$)/);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  expect(overflow).toBe(false);

  if (touchLayout) {
    for (const edge of ["bottom", "left", "right"] as const) {
      await expectLinkReceivesPointer(
        testTestsLink,
        await outerEdgePoint(testTestsLink, edge),
        clickPoint,
        `clicking ${edge} edge of wrapped Tests`,
      );
    }
    await clickPoint(await outerEdgePoint(testTestsLink, "top"));
  } else {
    await testTestsLink.click();
  }
  await expect(page, "clicking top edge of wrapped Tests").toHaveURL(/\/tests$/);
  await expect(page.getByRole("heading", { level: 1, name: "Tests" })).toBeVisible();
});

test("framework requirement breadcrumbs keep their touch target without covering the requirement heading", { tag: "@matrix" }, async ({ page }) => {
  await mockFrameworkRequirement(page);
  const clickPoint: PointerAction = ({ x, y }) => page.mouse.click(x, y);
  const touchLayout = await isTouchTargetLayout(page);

  await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017&requirement=CC8.1");
  const crumbs = page.getByRole("navigation", { name: "Requirement navigation" });
  const requirementsLink = crumbs.getByRole("link", { name: "Requirements", exact: true });
  const cc8Link = crumbs.getByRole("link", { name: "CC8", exact: true });
  const heading = page.locator("#framework-requirement-heading");
  await expect(crumbs).toBeVisible();
  await expect(heading).toBeVisible();
  await crumbs.evaluate((nav) => nav.scrollIntoView({ block: "center", behavior: "instant" }));

  await expectHeadingReceivesPointer(heading, requirementsLink, clickPoint);
  await expect(page).toHaveURL(/[?&]requirement=CC8\.1(&|$)/);
  await expectHeadingReceivesPointer(heading, cc8Link, clickPoint);
  await expect(page).toHaveURL(/[?&]requirement=CC8\.1(&|$)/);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  expect(overflow).toBe(false);

  if (touchLayout) {
    for (const edge of ["top", "bottom"] as const) {
      await expectLinkReceivesPointer(
        requirementsLink,
        await outerEdgePoint(requirementsLink, edge),
        clickPoint,
        `clicking ${edge} edge of Requirements`,
      );
    }
    for (const edge of ["top", "bottom", "left"] as const) {
      await expectLinkReceivesPointer(
        cc8Link,
        await outerEdgePoint(cc8Link, edge),
        clickPoint,
        `clicking ${edge} edge of CC8`,
      );
    }
    await clickPoint(await outerEdgePoint(cc8Link, "right"));
  } else {
    await cc8Link.click();
  }
  await expect(page, "clicking right edge of CC8").toHaveURL(/[?&]requirement=CC8(&|$)/);
});

test("embedded split-pane breadcrumbs keep unclipped touch targets at 1024 px with a coarse pointer", { tag: "@matrix" }, async ({ browser, baseURL, page: defaultPage }) => {
  test.skip((defaultPage.viewportSize()?.width ?? 0) < 1024, "Embedded split pane renders side by side at 1024 px and wider");

  const context = await browser.newContext({
    baseURL,
    viewport: { width: 1024, height: 900 },
    hasTouch: true,
  });
  const page = await context.newPage();
  try {
    await mockFrameworkRequirement(page);

    await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017&requirement=CC8.1");
    const detailPane = page.getByRole("complementary", { name: "Selected requirement" });
    const crumbs = detailPane.getByRole("navigation", { name: "Requirement navigation" });
    const requirementsLink = crumbs.getByRole("link", { name: "Requirements", exact: true });
    const cc8Link = crumbs.getByRole("link", { name: "CC8", exact: true });
    const heading = detailPane.locator("#framework-requirement-heading");
    await expect(detailPane).toBeVisible();
    await expect(crumbs).toBeVisible();
    await expect(heading).toBeVisible();
    await crumbs.evaluate((nav) => nav.scrollIntoView({ block: "center", behavior: "instant" }));

    expect(await page.evaluate(() => window.matchMedia("(pointer: coarse)").matches)).toBe(true);

    const tapPoint: PointerAction = ({ x, y }) => page.touchscreen.tap(x, y);

    // Tapping the top edge of #framework-requirement-heading directly below Requirements and CC8 hits the heading.
    await expectHeadingReceivesPointer(heading, requirementsLink, tapPoint);
    await expect(page).toHaveURL(/[?&]requirement=CC8\.1(&|$)/);
    await expectHeadingReceivesPointer(heading, cc8Link, tapPoint);
    await expect(page).toHaveURL(/[?&]requirement=CC8\.1(&|$)/);

    // Every outer edge of CC8 and the bottom edge of Requirements reach their links inside the clipped split pane.
    for (const edge of ["top", "bottom", "left", "right"] as const) {
      await expectLinkReceivesPointer(
        cc8Link,
        await outerEdgePoint(cc8Link, edge),
        tapPoint,
        `tapping ${edge} edge of CC8 in split pane`,
      );
    }
    await expectLinkReceivesPointer(
      requirementsLink,
      await outerEdgePoint(requirementsLink, "bottom"),
      tapPoint,
      "tapping bottom edge of Requirements in split pane",
    );

    // Tapping the outer top edge of Requirements (at the LayoutPanel clip boundary) navigates to the requirement list.
    await tapPoint(await outerEdgePoint(requirementsLink, "top"));
    await expect(page, "tapping top edge of Requirements in split pane").not.toHaveURL(/[?&]requirement=/);
  } finally {
    await context.close();
  }
});

test("page-header breadcrumbs keep their touch target without covering the heading at 1024 px with a coarse pointer", { tag: "@matrix" }, async ({ browser, baseURL, page: defaultPage }) => {
  test.skip((defaultPage.viewportSize()?.width ?? 0) < 1024, "PageHeader uses the wider gap at 640 px and above");

  const context = await browser.newContext({
    baseURL,
    viewport: { width: 1024, height: 900 },
    hasTouch: true,
  });
  const page = await context.newPage();
  try {
    await mockTestsAndCustomRule(page);

    await page.goto("/tests?custom=backups.restore-tested");
    const customHeading = page.getByRole("heading", { level: 1, name: restoreEntry.rule.title });
    const testsLink = page.getByRole("navigation", { name: "Test navigation" }).getByRole("link", { name: "Tests", exact: true });
    await expect(customHeading).toBeVisible();
    expect(await page.evaluate(() => window.matchMedia("(pointer: coarse)").matches)).toBe(true);

    const tapPoint: PointerAction = ({ x, y }) => page.touchscreen.tap(x, y);
    await expectHeadingReceivesPointer(customHeading, testsLink, tapPoint);
    await expect(page).toHaveURL(/[?&]custom=backups\.restore-tested(&|$)/);

    for (const edge of ["bottom", "left", "right"] as const) {
      await expectLinkReceivesPointer(
        testsLink,
        await outerEdgePoint(testsLink, edge),
        tapPoint,
        `tapping ${edge} edge of Tests at 1024 px coarse`,
      );
    }
    await tapPoint(await outerEdgePoint(testsLink, "top"));
    await expect(page, "tapping top edge of Tests at 1024 px coarse").toHaveURL(/\/tests$/);
    await expect(page.getByRole("heading", { level: 1, name: "Tests" })).toBeVisible();
  } finally {
    await context.close();
  }
});
