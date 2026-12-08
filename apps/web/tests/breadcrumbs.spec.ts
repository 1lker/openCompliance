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

const TOUCH_TARGET_TOKEN = "--spacing-11";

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

/** Resolves DESIGN.md 4.4's touch-target spacing token in CSS pixels. */
function touchTargetPx(page: Page) {
  return page.evaluate((token) => {
    const probe = document.createElement("div");
    probe.style.inlineSize = getComputedStyle(document.documentElement).getPropertyValue(token).trim();
    document.body.append(probe);
    const width = probe.getBoundingClientRect().width;
    probe.remove();
    return width;
  }, TOUCH_TARGET_TOKEN);
}

function isTouchTargetLayout(page: Page) {
  return page.evaluate(() => window.matchMedia("(width < 40rem), (pointer: coarse)").matches);
}

/** Measures the horizontal space before and after each visible separator sharing a line with its neighbours. */
async function measureSeparatorGaps(breadcrumbs: Locator) {
  return breadcrumbs.evaluate((nav) => {
    const textBox = (element: Element) => {
      const range = document.createRange();
      range.selectNodeContents(element);
      return range.getBoundingClientRect();
    };
    const items = Array.from(nav.querySelectorAll("li"));
    const gaps: Array<{ previous: string; next: string; before: number; after: number }> = [];
    for (let index = 1; index < items.length; index += 1) {
      const prevContent = items[index - 1]!.querySelector("a, [aria-current='page']");
      const separator = items[index]!.querySelector("[aria-hidden='true']");
      const nextContent = items[index]!.querySelector("a, [aria-current='page']");
      if (!prevContent || !separator || !nextContent) continue;
      const prevRect = textBox(prevContent);
      const sepRect = separator.getBoundingClientRect();
      const nextRect = textBox(nextContent);
      if (sepRect.width <= 0) continue;
      // Only compare separators that sit on the same visual line as both adjacent items.
      const sameLine = Math.abs(prevRect.top - sepRect.top) < prevRect.height
        && Math.abs(nextRect.top - sepRect.top) < nextRect.height;
      if (!sameLine) continue;
      gaps.push({
        previous: prevContent.textContent?.trim() ?? "",
        next: nextContent.textContent?.trim() ?? "",
        before: sepRect.left - prevRect.right,
        after: nextRect.left - sepRect.right,
      });
    }
    return gaps;
  });
}

/** Checks that a breadcrumb link receives pointer hits across a `target` x `target` square around its centre. */
async function measureLinkHitSpan(link: Locator, target: number) {
  return link.evaluate((anchor, size) => {
    const rect = anchor.getBoundingClientRect();
    const cx = rect.left + rect.width / 2;
    const cy = rect.top + rect.height / 2;
    const half = size / 2 - 2;
    const hits = (x: number, y: number) => {
      const element = document.elementFromPoint(x, y);
      return element === anchor || (element !== null && anchor.contains(element));
    };
    return {
      cx,
      cy,
      center: hits(cx, cy),
      left: hits(cx - half, cy),
      right: hits(cx + half, cy),
      top: hits(cx, cy - half),
      bottom: hits(cx, cy + half),
    };
  }, target);
}

test("short breadcrumb links leave even space around the separator on narrow screens while keeping their touch target", { tag: "@matrix" }, async ({ page }) => {
  await mockTestsAndCustomRule(page);
  await page.goto("/tests?custom=backups.restore-tested");
  await expect(page.getByRole("heading", { level: 1, name: restoreEntry.rule.title })).toBeVisible();

  const testCrumbs = page.getByRole("navigation", { name: "Test navigation" });
  const testGaps = await measureSeparatorGaps(testCrumbs);
  expect(testGaps).toHaveLength(1);
  expect(Math.abs(testGaps[0]!.before - testGaps[0]!.after)).toBeLessThanOrEqual(1.5);

  const touchLayout = await isTouchTargetLayout(page);
  const target = await touchTargetPx(page);
  if (touchLayout) {
    const testsLink = testCrumbs.getByRole("link", { name: "Tests", exact: true });
    const hit = await measureLinkHitSpan(testsLink, target);
    expect(hit).toMatchObject({ center: true, left: true, right: true, top: true, bottom: true });

    // Tapping near the outer top edge of the touch target (above the text box) follows the breadcrumb back to Tests.
    await page.mouse.click(hit.cx, hit.cy - (target / 2 - 3));
    await expect(page).toHaveURL(/\/tests$/);
    await expect(page.getByRole("heading", { level: 1, name: "Tests" })).toBeVisible();
  }

  // Second screen with a short middle breadcrumb link (`CC8` between `Requirements` and `CC8.1`).
  await mockFrameworkRequirement(page);
  await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017&requirement=CC8.1");
  const reqCrumbs = page.getByRole("navigation", { name: "Requirement navigation" });
  await expect(reqCrumbs).toBeVisible();
  await reqCrumbs.evaluate((nav) => nav.scrollIntoView({ block: "center", behavior: "instant" }));

  const reqGaps = await measureSeparatorGaps(reqCrumbs);
  expect(reqGaps).toHaveLength(2);
  for (const gap of reqGaps) {
    expect(
      Math.abs(gap.before - gap.after),
      `separator between "${gap.previous}" and "${gap.next}" (before=${gap.before.toFixed(1)}, after=${gap.after.toFixed(1)})`,
    ).toBeLessThanOrEqual(1.5);
  }

  if (touchLayout) {
    const cc8Link = reqCrumbs.getByRole("link", { name: "CC8", exact: true });
    const hit = await measureLinkHitSpan(cc8Link, target);
    expect(hit).toMatchObject({ center: true, left: true, right: true, top: true, bottom: true });

    // Tapping near the outer right edge of CC8's touch target navigates to CC8.
    await page.mouse.click(hit.cx + (target / 2 - 3), hit.cy);
    await expect(page).toHaveURL(/[?&]requirement=CC8(&|$)/);
  }

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  expect(overflow).toBe(false);
});

test("wrapped breadcrumbs at 360 px leave no vertical gap between lines while keeping the link's touch target", { tag: "@matrix" }, async ({ page }) => {
  test.skip(!(await isTouchTargetLayout(page)), "Breadcrumb touch-target wrapping applies on narrow/touch layouts");
  await mockTestsAndCustomRule(page);
  await page.goto("/tests?rule=google-workspace.super-admin-count");
  await expect(page.getByRole("heading", { level: 1, name: superAdminEntry.title })).toBeVisible();

  const crumbs = page.getByRole("navigation", { name: "Test navigation" });
  const wrapMetrics = await crumbs.evaluate((nav) => {
    const items = Array.from(nav.querySelectorAll("li"));
    const first = items[0]!;
    const second = items[1]!;
    const link = first.querySelector("a[href]")!;
    const current = second.querySelector("[aria-current='page']")!;
    const textTop = (el: Element) => {
      const range = document.createRange();
      range.selectNodeContents(el);
      return range.getBoundingClientRect().top;
    };
    const firstBox = first.getBoundingClientRect();
    const secondBox = second.getBoundingClientRect();
    const lineHeight = Number.parseFloat(getComputedStyle(link).lineHeight);
    return {
      wrapped: secondBox.top >= firstBox.bottom - 1,
      rowGap: secondBox.top - firstBox.bottom,
      linePitch: textTop(current) - textTop(link),
      lineHeight,
    };
  });

  expect(wrapMetrics.wrapped).toBe(true);
  expect(wrapMetrics.rowGap).toBeLessThanOrEqual(1);
  expect(wrapMetrics.linePitch).toBeLessThanOrEqual(wrapMetrics.lineHeight + 2);

  const target = await touchTargetPx(page);
  const testsLink = crumbs.getByRole("link", { name: "Tests", exact: true });
  const hit = await measureLinkHitSpan(testsLink, target);
  expect(hit).toMatchObject({ center: true, left: true, right: true, top: true, bottom: true });

  await page.mouse.click(hit.cx, hit.cy - (target / 2 - 3));
  await expect(page).toHaveURL(/\/tests$/);

  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  expect(overflow).toBe(false);
});
