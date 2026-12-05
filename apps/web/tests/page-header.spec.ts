import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { viewPaths } from "../src/routes/paths";
import { routeChecks } from "./support/checkRoutes";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

/** DESIGN.md 4.8: the header actions share the title's row from this width. */
const HEADER_ROW_MIN_WIDTH = 1024;

/**
 * The operator's views and the one primary action each shows in its header (DESIGN.md 4.6), on a workspace with no
 * records yet. A view whose rows carry their own action has none.
 */
const operatorViews: { path: string; title?: string; primary?: string }[] = [
  { path: viewPaths.overview, title: "Home" },
  { path: viewPaths["my-work"] },
  { path: viewPaths.controls, primary: "New control" },
  { path: viewPaths["risk-register"], primary: "Add risk" },
  { path: viewPaths["program-scope"], primary: "Add scope entry" },
  { path: viewPaths["applicability-statements"], primary: "New statement" },
  { path: viewPaths.policies, primary: "New policy" },
  { path: viewPaths.engagements, primary: "Create engagement" },
  { path: viewPaths.findings, primary: "New finding" },
  { path: viewPaths.members, primary: "Add member" },
  { path: viewPaths.frameworks, primary: "Add starter controls" },
  { path: viewPaths.connectors, primary: "Validate GitHub" },
  { path: viewPaths["setup-check"], primary: "Run again" },
  { path: viewPaths.activity },
  { path: viewPaths.roadmap },
  { path: viewPaths.tests },
];

/** An operator workspace with no records: every list read answers an empty first page. */
async function mockEmptyWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 503, json: { error: "unavailable" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route(/\/api\/overview(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, repositoryCount: 0, latestCheckedAt: null,
    recentChecks: [],
  } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  const emptyGroup = { total: 0, items: [], nextCursor: null };
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => route.fulfill({ json: {
    access: operator, asOf: "2026-12-03T09:00:00Z", dueSoonDays: 7,
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
  } }));
  const emptyPages: [RegExp, Record<string, unknown>][] = [
    [/\/api\/controls(?:\?|$)/, { controls: [], nextBefore: null }],
    [/\/api\/program\/risks(?:\?|$)/, { risks: [], nextBefore: null }],
    [/\/api\/program\/scope(?:\?|$)/, { entries: [], nextBefore: null }],
    [/\/api\/program\/applicability-statements(?:\?|$)/, { statements: [], nextBefore: null }],
    [/\/api\/program\/policies(?:\?|$)/, { policies: [], nextBefore: null }],
    [/\/api\/program\/policies\/required(?:\?|$)/, { required: [], nextAfter: null }],
    [/\/api\/external-findings(?:\?|$)/, { findings: [], nextAfter: null }],
  ];
  for (const [path, body] of emptyPages) {
    await page.route(path, (route) => route.fulfill({ json: { access: operator, ...body } }));
  }
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

/** The visible filled buttons: Astryx sets its fill variable only on a primary (or destructive) button. */
async function filledButtonLabels(scope: Locator) {
  return scope.locator("button, a").evaluateAll((controls) => controls
    .filter((control) => control.checkVisibility({ visibilityProperty: true })
      && getComputedStyle(control).getPropertyValue("--_button-fill").trim() !== ""
      && getComputedStyle(control.parentElement!).getPropertyValue("--_button-fill").trim() === "")
    .map((control) => control.textContent?.trim() ?? ""));
}

async function box(locator: Locator) {
  const measured = await locator.boundingBox();
  expect(measured).not.toBeNull();
  return measured!;
}

/** The box around the header's visible actions. */
async function actionsBox(header: Locator) {
  const boxes = await header.locator("button, a[href]").evaluateAll((controls) => controls
    .filter((control) => control.checkVisibility({ visibilityProperty: true }))
    .map((control) => control.getBoundingClientRect())
    .map(({ left, right, top }) => ({ left, right, top })));
  expect(boxes.length).toBeGreaterThan(0);
  return {
    left: Math.min(...boxes.map((measured) => measured.left)),
    right: Math.max(...boxes.map((measured) => measured.right)),
    top: Math.min(...boxes.map((measured) => measured.top)),
  };
}

async function openNavigation(page: Page) {
  if ((page.viewportSize()?.width ?? 0) >= HEADER_ROW_MIN_WIDTH) {
    return page.getByRole("navigation", { name: "Workspace navigation", exact: true });
  }
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
  return page.getByRole("dialog", { name: "Navigation", exact: true });
}

test("every view opens with the same header, its one primary action in the header, and the same margins", async ({ page }) => {
  test.setTimeout(120_000);
  await mockEmptyWorkspace(page);
  const wide = (page.viewportSize()?.width ?? 0) >= HEADER_ROW_MIN_WIDTH;
  let margins: { left: number; right: number } | undefined;

  for (const view of operatorViews) {
    await page.goto(view.path);
    const header = pageHeader(page);
    const heading = header.getByRole("heading", { level: 1 });
    await expect(heading).toBeVisible();
    if (view.title) await expect(heading).toHaveText(view.title);
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    if (view.primary) await expect(header.getByRole("button", { name: view.primary, exact: true })).toBeVisible();
    expect(await filledButtonLabels(page.locator("body")), view.path).toEqual(view.primary ? [view.primary] : []);

    const headerBox = await box(header);
    const headingBox = await box(heading);
    const viewMargins = { left: headingBox.x, right: headerBox.x + headerBox.width };
    margins ??= viewMargins;
    expect(viewMargins, `${view.path} keeps the page margins`).toEqual(margins);

    if (!view.primary) continue;
    const actions = await actionsBox(header);
    if (wide) {
      expect(actions.right, `${view.path} ends its actions at the margin`).toBeCloseTo(margins.right, 0);
      expect(actions.top, `${view.path} puts its actions on the title row`).toBeCloseTo(headingBox.y, 0);
    } else {
      expect(actions.left, `${view.path} starts its actions at the margin`).toBeCloseTo(margins.left, 0);
      expect(actions.top, `${view.path} stacks its actions under the title`).toBeGreaterThanOrEqual(headingBox.y + headingBox.height);
    }
  }
});

test("each navigation label is the title of the page it opens", async ({ page }) => {
  await mockEmptyWorkspace(page);
  await page.goto(viewPaths.overview);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  const links = await (await openNavigation(page)).getByRole("group").getByRole("link").evaluateAll((anchors) => anchors
    .map((anchor) => ({ label: anchor.textContent?.trim() ?? "", href: anchor.getAttribute("href") ?? "" })));
  expect(links.length).toBeGreaterThan(0);
  for (const link of links) {
    await page.goto(link.href);
    await expect(page.getByRole("heading", { level: 1 }), link.href).toHaveText(link.label);
  }
});
