import { expect, test, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";

/**
 * ViewTabs (tabs.md, toolbar.md), shown through My work, the first list that uses it: the views are links with
 * `aria-current="page"` on the current one, the current tab differs only by a thin ink underline, the row has no
 * rule, and the list's quiet filters and count sit on the same row at its right end. Below 640 px the tabs keep their
 * own row and scroll inside it.
 */

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

function overview(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 0,
    passed: 0,
    failed: 0,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 0,
    latestCheckedAt: null,
    recentChecks: [],
  };
}

function review(id: string, title: string, dueOn: string): WorkItem {
  return {
    kind: "control_review",
    id,
    title,
    primaryAction: "review_control",
    parentId: null,
    revision: 1,
    checkId: null,
    evidenceRevisionDigest: null,
    detail: null,
    dueOn,
    waitingSince: null,
    count: 1,
  };
}

function queue(scope: string): MyWork {
  const items = scope === "everyone"
    ? [review("701", "Access review for payment operators", "2026-11-28"), review("702", "Backup restore test", "2026-11-29")]
    : [review("701", "Access review for payment operators", "2026-11-28")];
  return {
    access: operator,
    asOf: "2026-12-03T09:15:00Z",
    dueSoonDays: 7,
    asked: ["control_review", "evidence_request"],
    groups: {
      overdue: { total: items.length, items, nextCursor: null },
      dueToday: emptyGroup,
      dueSoon: emptyGroup,
      upcoming: emptyGroup,
      waiting: emptyGroup,
      noDate: emptyGroup,
    },
  };
}

async function routeWorkspace(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overview(operator) }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  await page.route("**/api/my-work?*", (route) => {
    const scope = new URL(route.request().url()).searchParams.get("scope") ?? "mine";
    return route.fulfill({ json: queue(scope) });
  });
  await page.route("**/api/my-work", (route) => route.fulfill({ json: queue("mine") }));
}

test("a tab keeps the filters that are on", async ({ page }) => {
  await routeWorkspace(page);
  await page.goto("/my-work?kind=control_review");

  const tabs = page.getByRole("navigation", { name: "Queue scope" });
  await expect(tabs.getByRole("link", { name: "Everyone", exact: true }))
    .toHaveAttribute("href", "/my-work?scope=everyone&kind=control_review");
  await expect(tabs.getByRole("link", { name: "Mine", exact: true })).toHaveAttribute("href", "/my-work?kind=control_review");
});

test("below 640 px the tabs keep their own row, scroll inside it and never widen the page", { tag: "@narrow" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 1440) >= 640, "narrow layout only");
  await routeWorkspace(page);
  await page.goto("/?view=my-work");

  const tabs = page.getByRole("navigation", { name: "Queue scope" });
  await expect(tabs.getByRole("link")).toHaveCount(3);
  const links = await tabs.getByRole("link").all();
  const tops = await Promise.all(links.map(async (link) => (await link.boundingBox())!.y));
  expect(new Set(tops.map(Math.round)).size).toBe(1);
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
});
