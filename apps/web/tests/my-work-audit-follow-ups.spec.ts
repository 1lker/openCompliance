import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { routeChecks } from "./support/checkRoutes";

const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

function item(overrides: Partial<WorkItem> & Pick<WorkItem, "kind" | "primaryAction" | "id" | "title">): WorkItem {
  return {
    parentId: null,
    revision: null,
    checkId: null,
    evidenceRevisionDigest: null,
    detail: null,
    dueOn: null,
    waitingSince: null,
    count: 1,
    ...overrides,
  };
}

function queue(access: WorkspaceAccess, groups: Partial<MyWork["groups"]>, asked: MyWork["asked"]): MyWork {
  return {
    access,
    asOf: "2026-12-03T09:15:00.123456Z",
    dueSoonDays: 7,
    asked,
    groups: { overdue: emptyGroup, dueToday: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup, ...groups },
  };
}

async function routeQueue(page: Page, access: WorkspaceAccess, work: MyWork) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: work }));
}

test("an auditor's follow-up on an engagement waits for the operator in My work and opens its engagement thread", async ({ page }) => {
  const followUp = item({
    kind: "review_follow_up",
    primaryAction: "respond",
    id: "engagement:41",
    parentId: "eng-soc2",
    title: "External report · Weak TLS ciphers, revision 1",
    detail: "Who approved the exception on the payments repository?",
    waitingSince: "2026-12-02",
  });
  await routeQueue(page, operator, queue(operator, { waiting: { total: 1, items: [followUp], nextCursor: null } }, ["review_follow_up"]));

  await page.goto("/my-work");
  const waiting = page.getByRole("region", { name: "Waiting for you" });
  const row = waiting.getByRole("listitem").filter({ hasText: "Weak TLS ciphers" });
  const link = row.getByRole("link", { name: followUp.title, exact: true });
  await expect(link).toBeVisible();
  await link.click();
  await expect(page).toHaveURL(/\/audits\/engagements\?(?=.*engagement=eng-soc2)(?=.*followUp=41(&|$))/);
});
