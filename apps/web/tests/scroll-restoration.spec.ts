import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { readHistoryEntryKey, surfaceKey } from "../src/routes/scrollRestoration";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type CatalogEntry = components["schemas"]["TestCatalogEntry"];
type TestRuleDetail = components["schemas"]["TestRuleDetail"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
  ],
};

const priya = person("priya-shah", "Priya Shah");
const soc2 = { framework: "aicpa-soc2-security", frameworkName: "SOC 2 Security (Common Criteria)", edition: "2017" };

function buildControls(count: number): Control[] {
  return Array.from({ length: count }, (_, index) => {
    const id = String(index + 1);
    return {
      id,
      title: `Control ${String(index + 1).padStart(2, "0")} — Independent production review`,
      objective: "Every production change receives independent review before deployment.",
      scope: "Production services and deployment pipelines",
      ownerMemberId: priya.id,
      ownerActive: true,
      owner: priya,
      applicability: "applicable",
      applicabilityRationale: null,
      nextReviewOn: "2026-12-20",
      reviewDueOn: "2026-12-20",
      reviewState: "upcoming",
      freshness: { state: "current", date: "2026-12-01" },
      evidenceCadence: "continuous_automated",
      createdByMemberId: priya.id,
      createdAt: "2026-06-01T09:00:00Z",
      revision: 1,
      revisedByMemberId: priya.id,
      revisedBy: priya,
      revisedAt: "2026-11-01T09:00:00Z",
    };
  });
}

function buildTestEntries(count: number): CatalogEntry[] {
  return Array.from({ length: count }, (_, index) => {
    const num = String(index + 1).padStart(2, "0");
    const ruleId = `github.scroll-rule-${num}`;
    const version = `${ruleId}@1`;
    return {
      ruleId,
      title: `Automated rule ${num} — Branch protection review`,
      provider: "github",
      version,
      permissions: ["pull_requests:read", "metadata:read"],
      resourceScope: "Merged pull requests in connected repositories.",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [
        { ...soc2, identifier: "CC8.1", title: "Authorising and testing changes" },
      ],
      howToFix: "Require an approving review before merging.",
      versions: [{
        version,
        checks: "Every merged pull request was approved by someone other than its author.",
        passesWhen: "An independent reviewer approved the final head.",
        failsWhen: "The pull request merged without independent approval.",
        insufficientWhen: "Reviews could not be read in full.",
      }],
      connectorHealth: "configured",
      state: "run",
      scopes: [{
        targetId: "77",
        targetName: "northwind/payments-api",
        result: "passed",
        ruleVersion: version,
        versionKnown: true,
        checkId: `github-check-${num}`,
        checkedAt: "2026-12-02T09:05:00Z",
        coverage: "complete",
        coverageReasons: [],
        runReason: null,
        lastCompleteRunAt: "2026-12-02T09:05:00Z",
      }],
    };
  });
}

function buildTestDetail(entry: CatalogEntry): TestRuleDetail {
  return {
    access: operator,
    entry,
    settings: [],
    runs: [{
      checkId: `${entry.ruleId}-run-1`,
      title: entry.title,
      pullRequest: 184,
      ruleVersion: entry.version,
      versionKnown: true,
      targetName: "northwind/payments-api",
      result: "passed",
      checkedAt: "2026-12-02T09:00:00Z",
      coverage: "complete",
      coverageReasons: [],
    }],
    controls: [],
    intendedControls: [],
    starterControls: [],
    detachedControls: [],
  };
}

async function mockWorkspace(
  page: Page,
  options: {
    controlsDelayOnReloadMs?: number;
    catalogDelayOnReloadMs?: number;
  } = {},
) {
  const controls = buildControls(30);
  const testEntries = buildTestEntries(30);
  let controlsReads = 0;
  let catalogReads = 0;

  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: memberPage(operator, [[priya.id, priya.displayName]]) }));
  await page.route(/\/api\/overview(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        total: 1,
        passed: 1,
        failed: 0,
        insufficientEvidence: 0,
        tenantCount: 1,
        repositoryCount: 1,
        latestCheckedAt: "2026-12-02T09:05:00Z",
        recentChecks: [],
      },
    }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  await page.route("**/api/remediations*", (route) => route.fulfill({ json: { tasks: [] } }));
  await page.route("**/api/my-work*", (route) =>
    route.fulfill({ json: { access: operator, groups: [], total: 0 } }));
  await page.route("**/api/workspace/setup-checklist*", (route) =>
    route.fulfill({ json: { access: operator, items: [] } }));
  await page.route("**/api/workspace/readiness/needs-attention*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-02T09:05:00Z",
        groups: {
          overduePolicyAcknowledgements: { total: 0, partial: false, rows: [] },
          policyAcknowledgementRenewalsDue: { total: 0, partial: false, rows: [] },
        },
      },
    }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], total: 0, nextBefore: null } }));
  await page.route("**/api/workspace/readiness/control-evidence*", (route) =>
    route.fulfill({ json: { access: operator, scopes: [], nextBefore: null } }));
  await page.route("**/api/connectors/github/**", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }));

  await page.route(/\/api\/controls(?:\?|$)/, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    controlsReads += 1;
    if (controlsReads > 1 && options.controlsDelayOnReloadMs) {
      await new Promise((resolve) => setTimeout(resolve, options.controlsDelayOnReloadMs));
    }
    return route.fulfill({
      json: { access: operator, controls, nextBefore: null, hasMore: false, owners: [priya] },
    });
  });

  // Register more general route before specific ones (Playwright evaluates route handlers in LIFO order).
  await page.route(/\/api\/test-catalog\/(?!custom-rules(?:[/?]|$))[^/?]+/, (route) => {
    const match = /\/api\/test-catalog\/([^/?]+)/.exec(route.request().url());
    const ruleId = match?.[1] ? decodeURIComponent(match[1]) : testEntries[0]!.ruleId;
    const entry = testEntries.find((item) => item.ruleId === ruleId) ?? testEntries[0]!;
    return route.fulfill({ json: buildTestDetail(entry) });
  });
  await page.route(/\/api\/test-catalog(?:\?|$)/, async (route) => {
    catalogReads += 1;
    if (catalogReads > 1 && options.catalogDelayOnReloadMs) {
      await new Promise((resolve) => setTimeout(resolve, options.catalogDelayOnReloadMs));
    }
    return route.fulfill({ json: { access: operator, entries: testEntries, unknown: [] } });
  });
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, rules: [], nextAfter: null, total: 0 } }));

  return { controls, testEntries };
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

type ScrollState = {
  active: "shell" | "page";
  shellTop: number;
  pageTop: number;
  activeTop: number;
  maxScroll: number;
};

async function readScrollState(page: Page): Promise<ScrollState> {
  return page.evaluate(() => {
    const shell = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const pageEl = shell
      ? [...shell.querySelectorAll<HTMLElement>(".astryx-layout-content")].find(
          (el) => !el.closest('dialog, [role="dialog"], [role="alertdialog"]'),
        ) ?? null
      : null;
    const shellMax = shell ? Math.max(0, shell.scrollHeight - shell.clientHeight) : 0;
    const pageMax = pageEl ? Math.max(0, pageEl.scrollHeight - pageEl.clientHeight) : 0;
    const active: "shell" | "page" = pageMax > shellMax ? "page" : "shell";
    const activeEl = active === "page" ? pageEl : shell;
    return {
      active,
      shellTop: shell?.scrollTop ?? 0,
      pageTop: pageEl?.scrollTop ?? 0,
      activeTop: activeEl?.scrollTop ?? 0,
      maxScroll: Math.max(shellMax, pageMax),
    };
  });
}

async function scrollActiveContainer(page: Page, desiredTop: number): Promise<number> {
  return page.evaluate((top) => {
    const shell = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const pageEl = shell
      ? [...shell.querySelectorAll<HTMLElement>(".astryx-layout-content")].find(
          (el) => !el.closest('dialog, [role="dialog"], [role="alertdialog"]'),
        ) ?? null
      : null;
    const shellMax = shell ? Math.max(0, shell.scrollHeight - shell.clientHeight) : 0;
    const pageMax = pageEl ? Math.max(0, pageEl.scrollHeight - pageEl.clientHeight) : 0;
    const activeEl = pageMax > shellMax ? pageEl : shell;
    if (!activeEl) return 0;
    const target = Math.min(top, Math.max(0, activeEl.scrollHeight - activeEl.clientHeight));
    activeEl.scrollTop = target;
    return activeEl.scrollTop;
  }, desiredTop);
}

test(
  "moving forward to another top-level screen starts at the top with the heading and primary header action visible",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    const { testEntries } = await mockWorkspace(page);
    await page.goto("/tests");
    await expect(page.getByRole("link", { name: testEntries[0]!.title })).toBeVisible();

    const beforeScroll = await readScrollState(page);
    expect(beforeScroll.maxScroll).toBeGreaterThan(250);
    const scrolledTo = await scrollActiveContainer(page, Math.min(520, Math.floor(beforeScroll.maxScroll * 0.6)));
    expect(scrolledTo).toBeGreaterThanOrEqual(200);

    const nav = await openNavigation(page);
    await nav.getByRole("link", { name: "Controls", exact: true }).click();
    await expect(page).toHaveURL("/controls");
    const heading = page.getByRole("heading", { level: 1, name: "Controls", exact: true });
    const newControl = page.getByRole("button", { name: "New control", exact: true });
    await expect(heading).toBeVisible();
    await expect(newControl).toBeVisible();

    await expect.poll(async () => {
      const state = await readScrollState(page);
      return state.shellTop === 0 && state.pageTop === 0;
    }).toBe(true);

    await expect(heading).toBeInViewport();
    await expect(newControl).toBeInViewport();
  },
);

test(
  "Browser Back restores the exact scroll position on the Tests catalog across async reload",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    const { testEntries } = await mockWorkspace(page, { catalogDelayOnReloadMs: 150 });
    await page.goto("/tests");
    await expect(page.getByRole("link", { name: testEntries[0]!.title })).toBeVisible();

    const targetEntry = testEntries[11]!;
    const targetRowLink = page.getByRole("link", { name: targetEntry.title, exact: true });
    await targetRowLink.scrollIntoViewIfNeeded();

    const midState = await readScrollState(page);
    if (midState.activeTop < 200) {
      await scrollActiveContainer(page, Math.min(480, Math.floor(midState.maxScroll * 0.6)));
    }
    const visibleRowLink = await page.evaluate(() => {
      const shell = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
      const pageEl = shell
        ? [...shell.querySelectorAll<HTMLElement>(".astryx-layout-content")].find(
            (el) => !el.closest('dialog, [role="dialog"], [role="alertdialog"]'),
          ) ?? null
        : null;
      const shellMax = shell ? Math.max(0, shell.scrollHeight - shell.clientHeight) : 0;
      const pageMax = pageEl ? Math.max(0, pageEl.scrollHeight - pageEl.clientHeight) : 0;
      const container = pageMax > shellMax ? pageEl : shell;
      if (!container) return null;
      const bounds = container.getBoundingClientRect();
      for (const link of container.querySelectorAll<HTMLAnchorElement>("table a[href]")) {
        const rect = link.getBoundingClientRect();
        if (rect.top >= bounds.top + 8 && rect.bottom <= bounds.bottom - 8) {
          return link.textContent?.trim() ?? null;
        }
      }
      return null;
    });
    expect(visibleRowLink).not.toBeNull();
    const scrolledBeforeLeave = (await readScrollState(page)).activeTop;
    expect(scrolledBeforeLeave).toBeGreaterThanOrEqual(200);

    const width = page.viewportSize()?.width ?? 1440;
    await page.getByRole("link", { name: visibleRowLink!, exact: true }).click();
    if (width >= 640) {
      // On desktop/tablet, opening the peek keeps the list mounted at its exact scroll position.
      const openFullRecord = page.getByRole("link", { name: "Open full record", exact: true });
      await expect(openFullRecord).toBeVisible();
      const scrollUnderPeek = (await readScrollState(page)).activeTop;
      expect(Math.abs(scrollUnderPeek - scrolledBeforeLeave)).toBeLessThanOrEqual(2);
      await openFullRecord.click();
    }

    await expect(page).toHaveURL(/\/tests\?.*rule=/);
    const recordHeading = page.getByRole("heading", { level: 1, name: visibleRowLink!, exact: true });
    await expect(recordHeading).toBeVisible();
    await expect.poll(async () => {
      const state = await readScrollState(page);
      return state.shellTop === 0 && state.pageTop === 0;
    }).toBe(true);
    await expect(recordHeading).toBeInViewport();

    await page.goBack();
    await expect(page.getByRole("link", { name: testEntries[0]!.title })).toBeVisible();
    await expect.poll(async () => {
      const state = await readScrollState(page);
      return Math.abs(state.activeTop - scrolledBeforeLeave);
    }, { timeout: 5000 }).toBeLessThanOrEqual(2);

    if (width >= 640) {
      // One more Back closes the peek and keeps the restored list position untouched.
      await page.goBack();
      await expect(page).toHaveURL("/tests");
      await expect(page.getByRole("link", { name: testEntries[0]!.title })).toBeVisible();
      await expect.poll(async () => {
        const state = await readScrollState(page);
        return Math.abs(state.activeTop - scrolledBeforeLeave);
      }, { timeout: 5000 }).toBeLessThanOrEqual(2);
    }

    expect(await page.evaluate(() => window.sessionStorage.length)).toBe(0);
  },
);

test(
  "Browser Back restores the exact scroll position on Controls after leaving to Home, while a fresh forward visit starts at top",
  { tag: ["@narrow", "@webkit"] },
  async ({ page }) => {
    const { controls } = await mockWorkspace(page, { controlsDelayOnReloadMs: 120 });
    await page.goto("/controls");
    await expect(page.getByRole("link", { name: controls[0]!.title })).toBeVisible();

    const initialState = await readScrollState(page);
    expect(initialState.maxScroll).toBeGreaterThan(250);
    const scrolledTo = await scrollActiveContainer(page, Math.min(520, Math.floor(initialState.maxScroll * 0.6)));
    expect(scrolledTo).toBeGreaterThanOrEqual(200);

    const navToHome = await openNavigation(page);
    await navToHome.getByRole("link", { name: "Home", exact: true }).click();
    await expect(page).toHaveURL("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();
    await expect.poll(async () => {
      const state = await readScrollState(page);
      return state.shellTop === 0 && state.pageTop === 0;
    }).toBe(true);

    await page.goBack();
    await expect(page).toHaveURL("/controls");
    await expect(page.getByRole("link", { name: controls[0]!.title })).toBeVisible();
    await expect.poll(async () => {
      const state = await readScrollState(page);
      return Math.abs(state.activeTop - scrolledTo);
    }, { timeout: 5000 }).toBeLessThanOrEqual(2);

    // Forward to Home, then a brand-new forward push to Controls starts at the top (per history entry, not sticky by URL).
    await page.goForward();
    await expect(page).toHaveURL("/");
    await expect(page.getByRole("heading", { level: 1, name: "Home", exact: true })).toBeVisible();

    const navToControls = await openNavigation(page);
    await navToControls.getByRole("link", { name: "Controls", exact: true }).click();
    await expect(page).toHaveURL("/controls");
    await expect(page.getByRole("link", { name: controls[0]!.title })).toBeVisible();
    await expect.poll(async () => {
      const state = await readScrollState(page);
      return state.shellTop === 0 && state.pageTop === 0;
    }).toBe(true);

    // Scroll restoration keeps storage and history state clean.
    expect(await page.evaluate(() => window.sessionStorage.length)).toBe(0);
  },
);

test("surfaceKey and readHistoryEntryKey separate screens and records while keeping peeks, filters and tabs in place", () => {
  expect(surfaceKey("/controls", "")).toBe("/controls");
  expect(surfaceKey("/controls", "?peek=control:14&q=review&sort=newest")).toBe("/controls");
  expect(surfaceKey("/controls/14", "?tab=evidence")).toBe("/controls/14");
  expect(surfaceKey("/controls/14", "?tab=history")).toBe("/controls/14");
  expect(surfaceKey("/policies", "")).toBe("/policies");
  expect(surfaceKey("/policies", "?policy=49&tab=history")).not.toBe(surfaceKey("/policies", ""));
  expect(surfaceKey("/policies/49", "?tab=history")).toBe("/policies/49");
  expect(surfaceKey("/policies/49", "?tab=revision")).toBe("/policies/49");
  expect(surfaceKey("/tests", "")).toBe("/tests");
  expect(surfaceKey("/tests", "?peek=github.change-approval&page=2")).toBe("/tests");
  expect(surfaceKey("/tests", "?rule=github.change-approval&tab=runs")).not.toBe(surfaceKey("/tests", ""));
  expect(surfaceKey("/frameworks", "?pack=soc2")).not.toBe(surfaceKey("/frameworks", ""));
  expect(surfaceKey("/frameworks", "?pack=soc2&requirement=CC6.1")).toBe(surfaceKey("/frameworks", "?pack=soc2"));
  expect(surfaceKey("/evidence", "?check=chk-1")).toBe(surfaceKey("/evidence", "?check=chk-2"));
  expect(surfaceKey("/evidence", "?section=documents")).not.toBe(surfaceKey("/evidence", ""));
  expect(surfaceKey("/settings/import", "?import=42")).not.toBe(surfaceKey("/settings/import", ""));
  expect(surfaceKey("/settings/import", "?new=1")).not.toBe(surfaceKey("/settings/import", ""));
  expect(surfaceKey("/settings/import", "?import=42")).not.toBe(surfaceKey("/settings/import", "?new=1"));

  expect(readHistoryEntryKey({ pathname: "/tests", search: "", state: { __TSR_key: "abc", key: "k1", __TSR_index: 1 } }))
    .toBe("tsr:abc");
  expect(readHistoryEntryKey({ pathname: "/tests", search: "", state: { key: "k1", __TSR_index: 1 } }))
    .toBe("key:k1");
  expect(readHistoryEntryKey({ pathname: "/tests", search: "?page=2", state: { __TSR_index: 0 } }))
    .toBe("idx:0:/tests?page=2");
  expect(readHistoryEntryKey({ pathname: "/tests", search: "", state: null }))
    .toBe("loc:/tests");
});
