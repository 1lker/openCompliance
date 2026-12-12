import { expect, test, type Page } from "@playwright/test";
import { ESLint } from "eslint";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { WorkItem } from "../src/my-work/transport";
import { activityEvent, activityPath, operator, priya } from "./support/activityMocks";
import { routeChecks } from "./support/checkRoutes";
import { mockOperatorWorkspace, routeOpenedCheck } from "./support/headerViews";

const webRoot = fileURLToPath(new URL("..", import.meta.url));
const srcRoot = join(webRoot, "src");

function findCssOutsideUi(dir: string, found: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    const rel = relative(srcRoot, full).replaceAll("\\", "/");
    if (entry.isDirectory()) {
      if (rel === "ui" || rel.startsWith("ui/")) continue;
      findCssOutsideUi(full, found);
    } else if (entry.isFile() && /\.(css|pcss|postcss|sss|scss|sass|less|styl|stylus)$/.test(entry.name)) {
      found.push(`src/${rel}`);
    }
  }
  return found.sort();
}

let srcLintResultsPromise: Promise<ESLint.LintResult[]> | undefined;

function lintSrc(): Promise<ESLint.LintResult[]> {
  srcLintResultsPromise ??= new ESLint({ cwd: webRoot }).lintFiles(["src"]);
  return srcLintResultsPromise;
}

test("no screen file outside src/ui violates oc-layout/screen-owns-no-layout", async () => {
  const results = await lintSrc();
  const violations = results.flatMap((result) =>
    result.messages
      .filter(({ ruleId }) => ruleId === "oc-layout/screen-owns-no-layout")
      .map(({ line, column, message }) => `${relative(webRoot, result.filePath)}:${line}:${column} ${message}`),
  );
  expect(violations, `${violations.length} oc-layout violations remain`).toEqual([]);
});

test("no file in src violates oc-layout/no-deep-heading or oc-layout/no-small-buttons", async () => {
  const results = await lintSrc();
  const violations = results.flatMap((result) =>
    result.messages
      .filter(({ ruleId }) => ruleId === "oc-layout/no-deep-heading" || ruleId === "oc-layout/no-small-buttons")
      .map(({ ruleId, line, column, message }) => `${relative(webRoot, result.filePath)}:${line}:${column} [${ruleId}] ${message}`),
  );
  expect(violations, `${violations.length} heading/button hierarchy violations remain`).toEqual([]);
});

test("eslint-suppressions.json has no oc-layout/*, no-restricted-imports, or no-restricted-syntax suppressions", () => {
  const suppressions = JSON.parse(
    readFileSync(join(webRoot, "eslint-suppressions.json"), "utf8"),
  ) as Record<string, Record<string, { count?: number }>>;

  const ocLayoutKeys: string[] = [];
  const restrictedImportKeys: string[] = [];
  let restrictedSyntaxTotal = 0;
  for (const [file, rules] of Object.entries(suppressions)) {
    for (const [rule, entry] of Object.entries(rules)) {
      if (rule.startsWith("oc-layout/")) ocLayoutKeys.push(`${file}:${rule}`);
      if (rule === "no-restricted-imports") restrictedImportKeys.push(`${file}:${rule}`);
      if (rule === "no-restricted-syntax") restrictedSyntaxTotal += entry.count ?? 0;
    }
  }

  expect(ocLayoutKeys).toEqual([]);
  expect(restrictedImportKeys).toEqual([]);
  expect(restrictedSyntaxTotal).toBe(0);
});

test("no stylesheet exists under src outside src/ui", () => {
  expect(findCssOutsideUi(srcRoot)).toEqual([]);
});

async function measurePageScrollOwnership(page: Page) {
  return page.evaluate(() => {
    const main = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const heading = document.querySelector<HTMLElement>("h1");
    const inner = main
      ? [...main.querySelectorAll<HTMLElement>(".astryx-layout-content")].find(
          (el) => !el.closest('dialog, [role="dialog"], [role="alertdialog"]'),
        ) ?? null
      : null;
    const splitPanes = main?.querySelector<HTMLElement>(".oc-split-panes") ?? null;
    const detailPane = splitPanes?.querySelector<HTMLElement>(':scope > [role="complementary"]') ?? null;
    const allowsScroll = (el: HTMLElement | null) => {
      if (!el) return false;
      const style = window.getComputedStyle(el);
      return style.overflowY === "auto" || style.overflowY === "scroll";
    };
    const isScrollable = (el: HTMLElement | null) =>
      allowsScroll(el) && el !== null && el.scrollHeight > el.clientHeight + 2;

    const mainScrollable = isScrollable(main);
    const innerAllowsScroll = allowsScroll(inner);
    const innerScrollable = isScrollable(inner);
    const detailAllowsScroll = allowsScroll(detailPane);
    const detailScrollable = isScrollable(detailPane);
    const splitPanesScrollable = isScrollable(splitPanes);
    const headingTopBefore = heading?.getBoundingClientRect().top ?? 0;

    let headingScrolledWithMain = false;
    if (main && mainScrollable) {
      const previousTop = main.scrollTop;
      const maxTop = main.scrollHeight - main.clientHeight;
      main.scrollTop = previousTop > 20 ? 0 : Math.min(240, maxTop);
      const after = heading?.getBoundingClientRect().top ?? headingTopBefore;
      headingScrolledWithMain = Math.abs(after - headingTopBefore) > 10;
      main.scrollTop = previousTop;
    }

    let headingStayedPinnedOnInnerScroll = false;
    if (inner && innerScrollable) {
      const previousTop = inner.scrollTop;
      const maxTop = inner.scrollHeight - inner.clientHeight;
      inner.scrollTop = previousTop > 20 ? 0 : Math.min(240, maxTop);
      const after = heading?.getBoundingClientRect().top ?? headingTopBefore;
      headingStayedPinnedOnInnerScroll = Math.abs(after - headingTopBefore) <= 1;
      inner.scrollTop = previousTop;
    }

    const mainHeight = main ? main.getBoundingClientRect().height : 0;
    const viewportHeight = window.innerHeight;

    return {
      mainScrollable,
      innerAllowsScroll,
      innerScrollable,
      detailAllowsScroll,
      detailScrollable,
      splitPanesScrollable,
      mainMeetsHeightFloor: mainHeight > viewportHeight * 0.6,
      headingScrolledWithMain,
      headingStayedPinnedOnInnerScroll,
      horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    };
  });
}

async function measureScrolledSelectionToolbar(page: Page, toolbarName: string) {
  return page.evaluate((name) => {
    const main = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"]');
    const heading = document.querySelector<HTMLElement>("h1");
    const toolbar = document.querySelector<HTMLElement>(`[role="toolbar"][aria-label="${name}"]`);
    const frame = toolbar?.closest<HTMLElement>(".oc-selection-toolbar") ?? null;
    if (!main || !heading || !toolbar || !frame) {
      return {
        found: false,
        headingScrolledOff: false,
        inViewport: false,
        stuckToBottom: false,
        sticky: false,
        horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      };
    }

    const previousTop = main.scrollTop;
    main.scrollTop = 0;
    const mainRect = main.getBoundingClientRect();
    const headingRectBefore = heading.getBoundingClientRect();
    const maxScroll = Math.max(0, main.scrollHeight - main.clientHeight);
    const minOffscreenScroll = Math.max(320, Math.ceil(headingRectBefore.bottom - mainRect.top + 40));
    main.scrollTop = Math.min(minOffscreenScroll, Math.floor(maxScroll / 2));

    const headingRect = heading.getBoundingClientRect();
    const frameRect = frame.getBoundingClientRect();
    const position = window.getComputedStyle(frame).position;
    main.scrollTop = previousTop;

    return {
      found: true,
      headingScrolledOff: headingRect.bottom <= mainRect.top + 1,
      inViewport: frameRect.height > 0 && frameRect.top >= mainRect.top - 1 && frameRect.bottom <= mainRect.bottom + 1,
      stuckToBottom: Math.abs(frameRect.bottom - mainRect.bottom) <= 2,
      sticky: position === "sticky",
      horizontalOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    };
  }, toolbarName);
}

test("Page unpins its header on short and text-zoomed viewports and keeps it pinned at desktop height", async ({ page }) => {
  await mockOperatorWorkspace(page);
  const events = Array.from({ length: 25 }, (_, index) =>
    activityEvent(
      String(1000 - index),
      "control_revised",
      `2026-12-07T${String(10 + Math.floor(index / 60)).padStart(2, "0")}:${String(59 - index).padStart(2, "0")}:00Z`,
      priya,
      { controlId: String(index + 1), controlRevision: 2, controlTitle: `Control ${index + 1}` },
    ),
  );
  await page.route(activityPath, (route) =>
    route.fulfill({ json: { access: operator, events, nextBefore: null } }),
  );
  const observations = Array.from({ length: 18 }, (_, index) => ({
    id: `obs-${index + 1}`,
    label: `Observation ${index + 1}`,
    detail: `Verified deployment review artifact ${index + 1} with independent approver sign-off.`,
    recordedAt: `2026-12-07T08:${String(59 - index).padStart(2, "0")}:00Z`,
    source: "github:pull_request_review",
  }));
  const makeCheck = (index: number): Check => ({
    id: `check-${index + 1}`,
    title: `Automated check ${index + 1}`,
    description: `Recorded verification summary ${index + 1}.`,
    repository: "northwind/platform",
    checkedAt: `2026-12-07T09:${String(59 - index).padStart(2, "0")}:00Z`,
    status: "passed",
    rule: "Production repositories must retain verified change records.",
    observations: index === 0 ? observations : [],
  });
  const firstCheck = makeCheck(0);
  const checks = Array.from({ length: 25 }, (_, index) => (index === 0 ? firstCheck : makeCheck(index)));
  await routeOpenedCheck(page, firstCheck);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks } }));

  const controls: components["schemas"]["Control"][] = Array.from({ length: 25 }, (_, index) => ({
    id: String(index + 1),
    title: `Control ${index + 1}`,
    objective: `Verify requirement ${index + 1}.`,
    scope: "Production",
    ownerMemberId: operator.memberId,
    ownerActive: true,
    owner: priya,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-01-12",
    createdByMemberId: operator.memberId,
    createdAt: "2026-12-01T09:00:00Z",
    revision: 2,
    revisedByMemberId: operator.memberId,
    revisedBy: priya,
    revisedAt: "2026-12-01T12:00:00Z",
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls, nextBefore: null } }),
  );

  const overdueItems: WorkItem[] = Array.from({ length: 25 }, (_, index) => ({
    kind: "control_review",
    id: String(800 + index),
    title: `Quarterly control review ${index + 1}`,
    primaryAction: "review_control",
    parentId: null,
    revision: 1,
    checkId: null,
    evidenceRevisionDigest: null,
    detail: null,
    dueOn: "2026-11-28",
    waitingSince: null,
    count: 1,
    owner: priya,
    ownerActive: true,
    canAssignOwner: true,
    canMoveDueDate: true,
  }));
  const emptyGroup = { total: 0, items: [], nextCursor: null };
  await page.route(/\/api\/my-work(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        asOf: "2026-12-03T09:00:00Z",
        dueSoonDays: 7,
        asked: ["control_review"],
        groups: {
          overdue: { total: overdueItems.length, items: overdueItems, nextCursor: null },
          dueSoon: emptyGroup,
          upcoming: emptyGroup,
          waiting: emptyGroup,
          noDate: emptyGroup,
        },
      },
    }),
  );

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/settings/activity");
  await expect(page.getByRole("table", { name: "Activity events", exact: true }).locator("tbody tr").first()).toBeVisible();

  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: false,
    innerScrollable: true,
    headingStayedPinnedOnInnerScroll: true,
    horizontalOverflow: 0,
  });

  // 200% browser zoom on a 1440x900 display (720x450 CSS px): header unpins and main scrolls the full page.
  await page.setViewportSize({ width: 720, height: 450 });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: true,
    innerScrollable: false,
    mainMeetsHeightFloor: true,
    headingScrolledWithMain: true,
    horizontalOverflow: 0,
  });

  // 200% root text resize at desktop height also unpins the header, then restores pinning at default scale.
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.evaluate(() => {
    document.documentElement.style.fontSize = "200%";
  });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: true,
    innerScrollable: false,
    mainMeetsHeightFloor: true,
    headingScrolledWithMain: true,
  });
  await page.evaluate(() => {
    document.documentElement.style.fontSize = "";
  });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: false,
    innerScrollable: true,
    headingStayedPinnedOnInnerScroll: true,
  });

  // Split-view Page (/evidence) keeps pinned header + pane scroll at 1440x900, unpins cleanly on wide
  // text-zoomed (!isCompact && isAutoHeight) and 200%-zoomed viewports, and restores desktop pinning.
  await page.goto("/evidence");
  await expect(page.getByRole("link", { name: /Automated check 1\b/ }).first()).toBeVisible();
  await expect(page.getByText("Observation 18", { exact: true })).toBeVisible();
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: false,
    innerScrollable: true,
    detailScrollable: true,
    headingStayedPinnedOnInnerScroll: true,
    horizontalOverflow: 0,
  });

  await page.evaluate(
    () =>
      new Promise<void>((resolve) => {
        const list = document.querySelector<HTMLElement>('.astryx-layout-content[role="main"] .astryx-layout-content');
        if (list) list.scrollTop = 120;
        requestAnimationFrame(() => requestAnimationFrame(() => resolve()));
      }),
  );

  await page.evaluate(() => {
    document.documentElement.style.fontSize = "200%";
  });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: true,
    innerAllowsScroll: false,
    innerScrollable: false,
    detailAllowsScroll: false,
    detailScrollable: false,
    splitPanesScrollable: false,
    mainMeetsHeightFloor: true,
    headingScrolledWithMain: true,
    horizontalOverflow: 0,
  });

  await page.evaluate(() => {
    document.documentElement.style.fontSize = "";
  });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: false,
    innerScrollable: true,
    detailScrollable: true,
    headingStayedPinnedOnInnerScroll: true,
    horizontalOverflow: 0,
  });
  await expect
    .poll(() =>
      page.evaluate(
        () => document.querySelector<HTMLElement>('.astryx-layout-content[role="main"] .astryx-layout-content')?.scrollTop ?? 0,
      ),
    )
    .toBeGreaterThanOrEqual(80);

  await page.setViewportSize({ width: 720, height: 450 });
  await expect.poll(() => measurePageScrollOwnership(page)).toMatchObject({
    mainScrollable: true,
    innerAllowsScroll: false,
    innerScrollable: false,
    detailAllowsScroll: false,
    detailScrollable: false,
    splitPanesScrollable: false,
    mainMeetsHeightFloor: true,
    headingScrolledWithMain: true,
    horizontalOverflow: 0,
  });

  // Bulk-selection toolbars follow the same rule as Page header pinning: pinned header slot at desktop
  // height, bottom-sticky bar below the table whenever Page unpins its header (720x450 and 200% text).
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/controls");
  const controlsTable = page.getByRole("table", { name: "Control definitions", exact: true });
  await controlsTable.getByRole("checkbox", { name: "Select Control 1", exact: true }).check();
  await expect(page.getByRole("toolbar", { name: "Selected controls", exact: true })).toBeVisible();
  await expect(page.getByRole("searchbox", { name: "Search controls", exact: true })).toHaveCount(0);

  await page.setViewportSize({ width: 720, height: 450 });
  await expect(page.getByRole("searchbox", { name: "Search controls", exact: true })).toBeVisible();
  await expect.poll(() => measureScrolledSelectionToolbar(page, "Selected controls")).toEqual({
    found: true,
    headingScrolledOff: true,
    inViewport: true,
    stuckToBottom: true,
    sticky: true,
    horizontalOverflow: 0,
  });

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.evaluate(() => {
    document.documentElement.style.fontSize = "200%";
  });
  await expect.poll(() => measureScrolledSelectionToolbar(page, "Selected controls")).toEqual({
    found: true,
    headingScrolledOff: true,
    inViewport: true,
    stuckToBottom: true,
    sticky: true,
    horizontalOverflow: 0,
  });

  await page.evaluate(() => {
    document.documentElement.style.fontSize = "";
  });
  await expect(page.getByRole("toolbar", { name: "Selected controls", exact: true })).toBeVisible();
  await expect(page.getByRole("searchbox", { name: "Search controls", exact: true })).toHaveCount(0);

  // My work uses the same bottom-sticky placement at 200% zoom while keeping both actions side-by-side (>= 640 px).
  await page.setViewportSize({ width: 720, height: 450 });
  await page.goto("/my-work");
  await page.getByRole("region", { name: "Overdue" }).getByRole("checkbox", { name: "Select Quarterly control review 1", exact: true }).check();
  const myWorkToolbar = page.getByRole("toolbar", { name: "Selected work items", exact: true });
  await expect(myWorkToolbar.getByRole("button", { name: "Assign owner", exact: true })).toBeVisible();
  await expect(myWorkToolbar.getByRole("button", { name: "Move due date", exact: true })).toBeVisible();
  await expect.poll(() => measureScrolledSelectionToolbar(page, "Selected work items")).toEqual({
    found: true,
    headingScrolledOff: true,
    inViewport: true,
    stuckToBottom: true,
    sticky: true,
    horizontalOverflow: 0,
  });
});

test("Page keeps standalone headerless empty pages centred at desktop width (IAN-772)", async ({ page }) => {
  await mockOperatorWorkspace(page);

  const measureHeadingCentring = () =>
    page.evaluate(() => {
      const main = document.querySelector<HTMLElement>('[role="main"]');
      const heading = document.querySelector<HTMLElement>("h1");
      if (!main || !heading) return null;
      const mainRect = main.getBoundingClientRect();
      const headingRect = heading.getBoundingClientRect();
      return {
        offsetFromMainCenter: Math.abs((headingRect.left + headingRect.right) / 2 - (mainRect.left + mainRect.right) / 2),
        mainOverflow: main.scrollWidth - main.clientWidth,
        docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      };
    });

  // Standalone WorkspaceNotFound (type="form" hideHeader) stays centred at 1440 px.
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/does-not-exist");
  await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
  await expect.poll(measureHeadingCentring).toMatchObject({ mainOverflow: 0, docOverflow: 0 });
  expect((await measureHeadingCentring())!.offsetFromMainCenter).toBeLessThanOrEqual(2);

  // InternalAuditsView records a contributor may not read keep their record header and show the denied notice, with no overflow.
  const contributor: WorkspaceAccess = {
    workspaceId: operator.workspaceId,
    memberId: "elena-vargas",
    role: "operator",
    presets: ["contributor"],
    capabilities: [{ capability: "contribution", reach: "assigned_work" }],
  };
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) => route.fulfill({ json: contributor }));
  for (const [path, pageTitle, deniedTitle] of [
    ["/audits/internal?audit=1", "Internal audit", "Internal audits are not available"],
    ["/audits/internal?review=1", "Management review", "Management reviews are not available"],
  ] as const) {
    await page.goto(path);
    await expect(page.getByRole("heading", { level: 1, name: pageTitle, exact: true })).toBeVisible();
    await expect(page.getByRole("main").getByRole("alert").filter({ hasText: deniedTitle })).toBeVisible();
    await expect.poll(measureHeadingCentring).toMatchObject({ mainOverflow: 0, docOverflow: 0 });
  }
});

test("full-bleed Page tabs keep keyboard focus inside LayoutHeader without overflowing main (IAN-772)", async ({ page }) => {
  await mockOperatorWorkspace(page);

  // Full-width register with full-bleed TabList (/vendors at 1440 px).
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/vendors");
  const vendorTabs = page.getByRole("tablist", { name: "Vendor lists", exact: true });
  const allVendorsTab = vendorTabs.getByRole("tab", { name: "All vendors", exact: true });
  await expect(allVendorsTab).toBeVisible();
  await allVendorsTab.focus();
  await page.keyboard.press("ArrowRight");
  await expect(vendorTabs.getByRole("tab", { name: "Subprocessors", exact: true })).toBeFocused();
  await expect
    .poll(() =>
      page.evaluate(() => {
        const main = document.querySelector<HTMLElement>('[role="main"]');
        return {
          focusVisible: document.activeElement?.matches(":focus-visible") ?? false,
          mainOverflow: main ? main.scrollWidth - main.clientWidth : -1,
          mainTabIndex: main?.getAttribute("tabindex") ?? null,
          docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        };
      }),
    )
    .toEqual({ focusVisible: true, mainOverflow: 0, mainTabIndex: "-1", docOverflow: 0 });

  // Narrow record page with overflowing full-bleed TabList (/controls/1 at 360 px).
  const control: components["schemas"]["Control"] = {
    id: "1",
    title: "Periodic access review",
    objective: "Review production access quarterly.",
    scope: "Production",
    ownerMemberId: operator.memberId,
    ownerActive: true,
    owner: priya,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-01-12",
    createdByMemberId: operator.memberId,
    createdAt: "2026-12-01T09:00:00Z",
    revision: 1,
    revisedByMemberId: operator.memberId,
    revisedBy: priya,
    revisedAt: "2026-12-01T12:00:00Z",
  };
  await page.route("**/api/controls/1/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/1/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [] } }));
  await page.route("**/api/controls/1/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/1/mappings*", (route) =>
    route.fulfill({ json: { access: operator, mappings: [] } }));
  await page.route("**/api/controls/1/reviews*", (route) =>
    route.fulfill({ json: { access: operator, reviews: [], nextBefore: null } }));
  await page.setViewportSize({ width: 360, height: 800 });
  await page.goto("/controls/1");
  const controlNav = page.getByRole("navigation", { name: "Control sections", exact: true });
  const evidenceTab = controlNav.getByRole("button", { name: "Evidence", exact: true });
  await expect(evidenceTab).toBeVisible();
  await evidenceTab.focus();
  await page.keyboard.press("ArrowRight");
  await expect(controlNav.getByRole("button", { name: "Details", exact: true })).toBeFocused();
  await expect
    .poll(() =>
      page.evaluate(() => {
        const main = document.querySelector<HTMLElement>('[role="main"]');
        return {
          focusVisible: document.activeElement?.matches(":focus-visible") ?? false,
          mainOverflow: main ? main.scrollWidth - main.clientWidth : -1,
          docOverflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
        };
      }),
    )
    .toEqual({ focusVisible: true, mainOverflow: 0, docOverflow: 0 });
});

test("Page pinned header stays unbordered at rest and shows hairline separation only while scrolled", async ({ page }) => {
  await mockOperatorWorkspace(page);
  const controls: components["schemas"]["Control"][] = Array.from({ length: 28 }, (_, index) => ({
    id: String(index + 1),
    title: `Control ${index + 1}`,
    objective: `Verify requirement ${index + 1}.`,
    scope: "Production",
    ownerMemberId: operator.memberId,
    ownerActive: true,
    owner: priya,
    applicability: "applicable",
    applicabilityRationale: null,
    nextReviewOn: "2027-01-12",
    createdByMemberId: operator.memberId,
    createdAt: "2026-12-01T09:00:00Z",
    revision: 1,
    revisedByMemberId: operator.memberId,
    revisedBy: priya,
    revisedAt: "2026-12-01T12:00:00Z",
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls, nextBefore: null, hasMore: false, owners: [priya] } }),
  );

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/controls");
  await expect(page.getByRole("link", { name: "Control 1", exact: true })).toBeVisible();

  const header = page.locator(".oc-layout-header").first();
  await expect(header).toBeVisible();

  const atRest = await header.evaluate((el) => {
    const style = getComputedStyle(el);
    return {
      scrolledAttr: el.getAttribute("data-oc-scrolled"),
      boxShadow: style.boxShadow,
      backgroundColor: style.backgroundColor,
      height: Math.round(el.getBoundingClientRect().height),
    };
  });
  expect(atRest.scrolledAttr).toBeNull();
  expect(atRest.boxShadow).toBe("none");
  expect(atRest.backgroundColor).not.toBe("rgba(0, 0, 0, 0)");

  await page.evaluate(() => {
    const scroller = document.querySelector<HTMLElement>(".oc-page-content-compact-top, .oc-page-content-after-header");
    if (!scroller) throw new Error("Expected pinned LayoutContent scroller");
    scroller.scrollTop = 240;
    scroller.dispatchEvent(new Event("scroll"));
  });

  await expect(header).toHaveAttribute("data-oc-scrolled", "true");
  const whileScrolled = await header.evaluate((el) => {
    const style = getComputedStyle(el);
    return {
      boxShadow: style.boxShadow,
      height: Math.round(el.getBoundingClientRect().height),
    };
  });
  expect(whileScrolled.boxShadow).not.toBe("none");
  expect(whileScrolled.height).toBe(atRest.height);

  await page.evaluate(() => {
    const scroller = document.querySelector<HTMLElement>(".oc-page-content-compact-top, .oc-page-content-after-header");
    if (!scroller) throw new Error("Expected pinned LayoutContent scroller");
    scroller.scrollTop = 0;
    scroller.dispatchEvent(new Event("scroll"));
  });

  await expect(header).not.toHaveAttribute("data-oc-scrolled", "true");
  await expect.poll(() => header.evaluate((el) => getComputedStyle(el).boxShadow)).toBe("none");
});
