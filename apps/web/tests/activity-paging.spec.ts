import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { person } from "./support/people";

const activityPath = /\/api\/workspace\/activity(?:\?|$)/;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const priya = person(operator.memberId, "Priya Shah");
const omar = person("omar-haddad", "Omar Haddad");

function activityEvent(
  id: string,
  kind: string,
  recordedAt: string,
  member: ReturnType<typeof person>,
  extra: Record<string, unknown> = {},
) {
  return {
    id,
    kind,
    memberId: member.id,
    member,
    actor: null,
    previousMember: null,
    reviewer: null,
    recordedAt,
    checkId: null,
    externalFindingId: null,
    auditEngagementId: null,
    auditItemId: null,
    controlId: null,
    controlRevision: null,
    ...extra,
  };
}

const pageOne = [
  activityEvent("50", "control_revised", "2026-12-06T10:00:00Z", priya, {
    controlId: "12",
    controlRevision: 3,
    controlTitle: "Production change approval",
  }),
  activityEvent("49", "signed_in", "2026-12-06T09:00:00Z", omar),
];

const pageTwo = [
  activityEvent("48", "policy_revision_published", "2026-12-05T15:30:00Z", priya, {
    policyId: "7",
    policyRevision: 2,
    policyTitle: "Access control policy",
  }),
  activityEvent("47", "api_token_created", "2026-12-05T12:15:00Z", omar, {
    apiTokenName: "Nightly compliance export",
  }),
];

const pageThree = [
  activityEvent("46", "audit_engagement_created", "2026-12-04T08:00:00Z", priya, {
    auditEngagementId: "eng-2026",
    auditEngagementTitle: "2026 SOC 2 Type II",
  }),
];

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

function activityTable(page: Page) {
  return page.getByRole("table", { name: "Activity events", exact: true });
}

function activityRows(page: Page) {
  return activityTable(page).getByRole("row").filter({ has: page.getByRole("cell") });
}

function activityPagination(page: Page) {
  return page.getByRole("navigation", { name: "Activity pages", exact: true });
}

test("activity renders as a table with Time, Actor, Action and Record columns and pages forward and back with Pagination", async ({ page }) => {
  await mockSession(page);
  const cursors: Array<string | null> = [];
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    if (before === null) return route.fulfill({ json: { access: operator, events: pageOne, nextBefore: "49" } });
    if (before === "49") return route.fulfill({ json: { access: operator, events: pageTwo, nextBefore: "47" } });
    if (before === "47") return route.fulfill({ json: { access: operator, events: pageThree, nextBefore: null } });
    return route.fulfill({ status: 400, json: { error: "invalid_cursor" } });
  });

  await page.goto("/activity");
  const table = activityTable(page);
  await expect(table).toBeVisible();
  for (const header of ["Time", "Actor", "Action", "Record"]) {
    await expect(table.getByRole("columnheader", { name: header, exact: true })).toBeVisible();
  }
  await expect(page.getByRole("button", { name: /Load older/i })).toHaveCount(0);

  const rows = activityRows(page);
  await expect(rows).toHaveCount(2);
  const firstRow = rows.nth(0);
  await expect(firstRow).toContainText("Production change approval, revision 3");
  // Signed-in actor shows avatar, name and "You" inline on one line.
  const selfActor = firstRow.getByRole("cell").nth(1);
  await expect(selfActor).toContainText("Priya Shah · You");

  const pager = activityPagination(page);
  const previous = pager.getByRole("button", { name: "Go to previous page" });
  const next = pager.getByRole("button", { name: "Go to next page" });
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();

  await next.click();
  await expect(rows).toHaveCount(2);
  await expect(table).toContainText("Access control policy, revision 2");
  await expect(table).toContainText("Nightly compliance export");
  await expect(table).not.toContainText("Production change approval");
  await expect(previous).toBeEnabled();
  await expect(next).toBeEnabled();

  await next.click();
  await expect(rows).toHaveCount(1);
  await expect(table).toContainText("2026 SOC 2 Type II");
  await expect(table).not.toContainText("Access control policy");
  await expect(previous).toBeEnabled();
  await expect(next).toBeDisabled();

  await previous.click();
  await expect(rows).toHaveCount(2);
  await expect(table).toContainText("Access control policy, revision 2");
  await expect(previous).toBeEnabled();
  await expect(next).toBeEnabled();

  await previous.click();
  await expect(rows).toHaveCount(2);
  await expect(table).toContainText("Production change approval, revision 3");
  await expect(previous).toBeDisabled();
  await expect(next).toBeEnabled();

  expect(cursors.slice(0, 3)).toEqual([null, "49", "47"]);
});

test("a failed page load shows a heading-titled error Banner with Retry, keeps the shown rows, and Retry loads the next page", async ({ page }) => {
  await mockSession(page);
  let failPageTwo = true;
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === null) return route.fulfill({ json: { access: operator, events: pageOne, nextBefore: "49" } });
    if (failPageTwo) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, events: pageTwo, nextBefore: null } });
  });

  await page.goto("/activity");
  const table = activityTable(page);
  const rows = activityRows(page);
  await expect(rows).toHaveCount(2);
  await expect(table).toContainText("Production change approval, revision 3");

  const pager = activityPagination(page);
  await pager.getByRole("button", { name: "Go to next page" }).click();

  const alert = page.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert.getByRole("heading", { level: 2 })).toBeVisible();
  const retry = alert.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  // Rows already shown remain visible under the failure banner, and Previous stays reachable.
  await expect(rows).toHaveCount(2);
  await expect(table).toContainText("Production change approval, revision 3");
  await expect(pager.getByRole("button", { name: "Go to previous page" })).toBeEnabled();

  failPageTwo = false;
  await retry.click();

  await expect(alert).toHaveCount(0);
  await expect(rows).toHaveCount(2);
  await expect(table).toContainText("Access control policy, revision 2");
  await expect(table).not.toContainText("Production change approval");
  await expect(pager.getByRole("button", { name: "Go to next page" })).toBeDisabled();
});

test("an empty later page keeps Pagination so the previous page stays reachable, and a single-page log hides Pagination", async ({ page }) => {
  await mockSession(page);
  let singlePage = false;
  await page.route(activityPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === null) {
      return route.fulfill({ json: { access: operator, events: pageOne, nextBefore: singlePage ? null : "49" } });
    }
    return route.fulfill({ json: { access: operator, events: [], nextBefore: null } });
  });

  await page.goto("/activity");
  await expect(activityRows(page)).toHaveCount(2);
  const pager = activityPagination(page);
  await pager.getByRole("button", { name: "Go to next page" }).click();

  await expect(activityTable(page)).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 2 })).toBeVisible();
  await expect(pager.getByRole("button", { name: "Go to previous page" })).toBeEnabled();
  await expect(pager.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  singlePage = true;
  await pager.getByRole("button", { name: "Go to previous page" }).click();
  await expect(activityRows(page)).toHaveCount(2);
  await expect(activityPagination(page)).toHaveCount(0);
});
