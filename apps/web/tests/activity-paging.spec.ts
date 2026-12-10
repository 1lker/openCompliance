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
  await expect(selfActor).toContainText(/Priya Shah\s+You/);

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

  const alert = page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
  await expect(alert).toBeVisible();
  const retry = page.getByRole("button", { name: "Retry", exact: true });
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

test("multi-detail activity events and numbered audit items keep all details readable across viewports", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  const events = [
    activityEvent("60", "audit_feedback_recorded", "2026-12-06T17:37:00Z", priya, {
      auditEngagementId: "eng-2026",
      auditEngagementTitle: "Example change approval review (synthetic)",
      auditItemId: "4",
    }),
    activityEvent("59", "control_evidence_request_due_date_changed", "2026-12-06T17:35:00Z", priya, {
      auditItemId: "17",
      controlId: "12",
      controlRevision: 2,
      controlTitle: "Access reviews",
      evidenceRequestPrompt: "Export the quarterly access review",
      previousDueOn: "2026-12-07",
      dueOn: "2026-12-21",
      dueChangeReason: "The reviewer is away until the 18th",
    }),
    activityEvent("58", "google_roster_changed", "2026-12-06T17:30:00Z", omar, {
      auditItemId: "41",
      googleAdministrator: "it-helpdesk@northwind.example",
      googleRosterDecision: "excluded",
      googleRosterReason: "Break-glass account kept offline",
    }),
    activityEvent("57", "audit_access_extended", "2026-12-06T17:20:00Z", priya, {
      auditEngagementId: "eng-2026",
      auditEngagementTitle: "FY2026 SOC 2 Type II",
      auditItemId: "7",
      accessEndsOn: "2027-04-30",
      accessChangeReason: "Fieldwork moved by two weeks at the auditor's request.",
    }),
  ];
  await page.route(activityPath, (route) => route.fulfill({ json: { access: operator, events, nextBefore: null } }));

  await page.goto("/activity");
  const rows = activityRows(page);
  await expect(rows).toHaveCount(4);

  const feedback = rows.nth(0);
  await expect(feedback).toContainText("Audit feedback recorded");
  await expect(feedback).toContainText("Audit engagement: Example change approval review (synthetic)");
  await expect(feedback).toContainText("Audit item 4");
  await expect(feedback.getByRole("button", { name: /^Copy audit item/ })).toHaveCount(0);

  const dueDate = rows.nth(1);
  await expect(dueDate).toContainText("Export the quarterly access review");
  await expect(dueDate).toContainText("Access reviews, revision 2");
  await expect(dueDate).toContainText("The reviewer is away until the 18th");

  const roster = rows.nth(2);
  await expect(roster).toContainText("it-helpdesk@northwind.example");
  await expect(roster).toContainText("Break-glass account kept offline");

  const extended = rows.nth(3);
  await expect(extended).toContainText("FY2026 SOC 2 Type II");
  await expect(extended).toContainText("Access until 30 Apr 2027");
  await expect(extended).toContainText("Fieldwork moved by two weeks at the auditor's request.");
});

test(
  "selecting an inline Person's supporting text on Activity never includes a separator",
  { tag: "@webkit" },
  async ({ page }) => {
    await mockSession(page);
    await page.route(activityPath, (route) => route.fulfill({
      json: {
        access: operator,
        events: [
          activityEvent("70", "control_revised", "2026-12-06T17:40:00Z", priya, {
            controlId: "12",
            controlRevision: 3,
            controlTitle: "Production change approval",
          }),
        ],
        nextBefore: null,
      },
    }));

    await page.goto("/activity");
    const actorCell = activityRows(page).first().getByRole("cell").nth(1);
    await expect(actorCell).toContainText("Priya Shah");
    await expect(actorCell).toContainText("You");

    const selected = await actorCell.evaluate((element) => {
      const selection = window.getSelection();
      if (!selection) return "";
      const range = document.createRange();
      range.selectNodeContents(element);
      selection.removeAllRanges();
      selection.addRange(range);
      const text = selection.toString();
      selection.removeAllRanges();
      return text;
    });
    expect(selected).toContain("Priya Shah");
    expect(selected).toContain("You");
    expect(selected).not.toContain("·");
    expect(await actorCell.textContent()).not.toContain("·");
    expect(await actorCell.ariaSnapshot()).not.toContain("·");
  },
);
