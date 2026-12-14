import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { CreateAuditEngagement } from "../src/audit-engagements/types";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { routeChecks } from "./support/checkRoutes";
import { person } from "./support/people";
import { chooseAuditType } from "./support/engagementAssurance";
import { chooseEvidenceTypes, statementCandidate, trayCount, continueToEvidence } from "./support/engagementPicker";

const operator = { workspaceId: "audit-scope", memberId: "operator", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { ...operator, memberId: "reviewer", role: "reviewer" } satisfies WorkspaceAccess;
const engagement = {
  id: "audit-statement-1", workspaceId: operator.workspaceId, title: "Review the saved program statement",
  ...releasedTeam, createdByMemberId: operator.memberId, createdBy: person(operator.memberId, "Priya Shah"),
  periodFrom: "2026-10-01", periodUntil: "2026-11-01", periodState: "ended", createdAt: "2026-12-01T12:30:00Z",
} satisfies components["schemas"]["AuditEngagement"];
const statement = {
  id: "16", title: "Saved program statement", createdAt: "2026-12-02T11:12:13.123456Z",
  createdByMemberId: operator.memberId, createdBy: person(operator.memberId, "Priya Shah"), entryCount: 31,
} satisfies components["schemas"]["StatementHeader"];
const entry = {
  controlId: "31", controlRevision: 1, controlTitle: "Historical release review", controlScope: "Old private scope.",
  applicability: "excluded", controlApplicabilityRationale: "Original control reason.",
  rationale: "Operator statement reason.", implementationStatus: "not_implemented",
} satisfies components["schemas"]["StatementEntry"];
const older = { ...entry, controlId: "1", controlTitle: "Oldest exact control" };
const currentEntries = Array.from({ length: 30 }, (_, index) => ({ ...entry, controlId: String(31 - index) }));
const auditPath = "**/api/audit-engagements*";
const detailPath = "**/api/audit-engagements/audit-statement-1";
const pinnedPath = /\/api\/audit-engagements\/audit-statement-1\/applicability-statement(?:\?|$)/;
const cataloguePath = /\/api\/program\/applicability-statements(?:\/|\?|$)/;

async function mockWorkspace(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/external-findings", (route) => route.fulfill({ json: { access, findings: [], nextAfter: null } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: { access, memberIds: [reviewer.memberId], nextAfter: null } }));
}

test("pins a single saved statement explicitly and retries the exact statement-only creation", async ({ page }) => {
  await mockWorkspace(page, operator);
  const writes: CreateAuditEngagement[] = [];
  const cursors: Array<string | null> = [];
  let created = false;
  await page.route(auditPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: { access: operator, engagements: created ? [engagement] : [], nextAfter: null } });
    }
    writes.push(route.request().postDataJSON());
    if (writes.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    created = true;
    return route.fulfill({ status: 201, json: engagement });
  });
  await page.route(detailPath, (route) =>
    route.fulfill({ json: { access: operator, engagement, selections: [], applicabilityStatement: statement } }));
  const newerStatement = statementCandidate({
    id: "17",
    title: "Draft comparison statement",
    entryCount: 2,
    createdAt: "2026-12-03T11:12:13Z",
  });
  const savedStatement = statementCandidate({
    id: statement.id,
    title: statement.title,
    entryCount: statement.entryCount,
    createdAt: statement.createdAt,
  });
  await page.route("**/api/audit-engagements/evidence-candidates*", (route) => {
    const cursor = new URL(route.request().url()).searchParams.get("afterKey");
    cursors.push(cursor);
    return route.fulfill({
      json: cursor === newerStatement.key
        ? { access: operator, items: [savedStatement], nextCursor: null }
        : {
          access: operator,
          items: [newerStatement],
          nextCursor: { sortAt: newerStatement.sortAt, kind: newerStatement.detail.kind, key: newerStatement.key },
        },
    });
  });
  let pinnedReads = 0;
  await page.route(pinnedPath, (route) => {
    pinnedReads += 1;
    return route.fulfill({ json: { access: operator, statement, entries: currentEntries, nextBefore: "2" } });
  });

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Create audit engagement" });
  await form.getByLabel("Engagement title").fill(engagement.title);
  await chooseAuditType(page);
  await form.getByLabel("Audit period start").fill(engagement.periodFrom);
  await form.getByLabel("Audit period end").fill("2026-10-31");
  await form.getByLabel("Access starts").fill("2026-12-01");
  await form.getByLabel("Access ends").fill("2027-12-31");
  await continueToEvidence(form);
  const submit = form.getByRole("button", { name: "Create engagement", exact: true });
  await expect(submit).toBeDisabled();
  await chooseEvidenceTypes(page, ["Applicability statement"], form);
  await form.getByRole("button", { name: "Load more evidence records", exact: true }).click();
  const pickerTable = form.getByRole("table", { name: "Evidence records", exact: true });
  await expect(pickerTable.getByRole("row").filter({ hasText: statement.title })).toContainText("31 controls");
  await expect(submit).toBeDisabled();
  expect(writes).toHaveLength(0);
  await pickerTable.getByRole("checkbox", { name: statement.title, exact: true }).check();
  await expect(pickerTable.getByRole("checkbox", { name: newerStatement.title, exact: true })).toBeDisabled();
  await expect(trayCount(form)).toHaveText("1 of 50 selected");
  await submit.click();
  await expect(form.getByRole("alert").filter({ hasText: "Could not create the audit engagement" })).toBeVisible();
  await submit.click();
  await page.getByRole("navigation", { name: "Audit engagement sections", exact: true }).getByRole("link", { name: "Policies & scope", exact: true }).click();
  const pinned = page.getByRole("region", { name: "Pinned applicability statement" });
  await expect(pinned).toContainText(statement.title);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  expect(writes[0]).toEqual({
    assuranceType: "soc2_type2",
    workspaceId: operator.workspaceId, memberId: operator.memberId, requestId: expect.stringMatching(/^eng-/),
    title: engagement.title, accessStartsOn: "2026-12-01", accessEndsOn: "2027-12-31", periodFrom: engagement.periodFrom, periodUntil: engagement.periodUntil,
    selections: [], applicabilityStatementId: statement.id,
  });
  expect(cursors.filter((cursor) => cursor !== null)).toEqual(["17"]);
  expect(pinnedReads).toBe(0);
});

test("assigned reviewer reads only the pinned statement and loses it on a later revocation", async ({ page }) => {
  await mockWorkspace(page, reviewer);
  let catalogueReads = 0;
  let revoked = false;
  let feedbackReads = 0;
  const cursors: Array<string | null> = [];
  await page.route(cataloguePath, (route) => { catalogueReads += 1; return route.fulfill({ status: 404 }); });
  await page.route(auditPath, (route) =>
    route.fulfill({ json: { access: reviewer, engagements: revoked ? [] : [engagement], nextAfter: null } }));
  await page.route(detailPath, (route) => revoked
    ? route.fulfill({ status: 404, json: { error: "not_found" } })
    : route.fulfill({ json: { access: reviewer, engagement, selections: [], applicabilityStatement: statement } }));
  await page.route("**/api/audit-engagements/audit-statement-1/feedback*", (route) => {
    feedbackReads += 1;
    return route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } });
  });
  await page.route(pinnedPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    cursors.push(before);
    if (revoked) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: {
      access: reviewer, statement, entries: before ? [older] : currentEntries, nextBefore: before ? null : "2",
    } });
  });

  await page.goto("/?view=engagements&engagement=audit-statement-1&applicabilityStatementId=999&section=governance");
  const pinned = page.getByRole("region", { name: "Pinned applicability statement" });
  await expect(pinned).toBeVisible();
  expect(cursors).toEqual([]);
  await pinned.getByRole("button", { name: "View pinned statement" }).click();
  const details = pinned.getByRole("region", { name: "Pinned statement details" });
  await expect(details).toContainText(entry.controlTitle);
  await expect(pinned.getByRole("button", { name: "Export statement" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Open follow-up" })).toHaveCount(0);
  await details.getByRole("button", { name: "Go to next page" }).click();
  await expect(details).toContainText(older.controlTitle);
  await expect(details).not.toContainText(entry.controlTitle);
  await pinned.getByRole("button", { name: "Hide pinned statement" }).click();
  await pinned.getByRole("button", { name: "View pinned statement" }).click();
  await expect(details).toContainText(entry.controlTitle);
  revoked = true;
  await details.getByRole("button", { name: "Go to next page" }).click();
  await expect(page.getByRole("heading", { name: "Engagement unavailable" })).toBeVisible();
  await expect(details).toHaveCount(0);
  await expect(page.getByText(entry.controlScope, { exact: true })).toHaveCount(0);
  expect(cursors.filter((cursor) => cursor !== null)).toEqual(["2", "2"]);
  expect(catalogueReads).toBe(0);
  expect(feedbackReads).toBe(0);
});

test("a pinned statement's controls page by number, and a page that fails offers Retry where the pager is", async ({ page }) => {
  await mockWorkspace(page, reviewer);
  const reads: Array<string | null> = [];
  let olderFailures = 1;
  await page.route(auditPath, (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route(detailPath, (route) =>
    route.fulfill({ json: { access: reviewer, engagement, selections: [], applicabilityStatement: statement } }));
  await page.route(pinnedPath, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before);
    if (before && olderFailures-- > 0) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: {
      access: reviewer, statement, entries: before ? [older] : currentEntries, nextBefore: before ? null : "2",
    } });
  });

  await page.goto("/?view=engagements&engagement=audit-statement-1&section=governance");
  const pinned = page.getByRole("region", { name: "Pinned applicability statement" });
  await pinned.getByRole("button", { name: "View pinned statement" }).click();
  const details = pinned.getByRole("region", { name: "Pinned statement details" });
  const rows = details.getByRole("list", { name: "Statement controls" }).getByRole("listitem");
  await expect(rows).toHaveCount(30);
  await expect(details.getByRole("button", { name: "Go to previous page" })).toBeDisabled();

  await details.getByRole("button", { name: "Go to next page" }).click();
  const retry = details.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await expect(rows).toHaveCount(30);
  await retry.click();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText(older.controlTitle);
  await expect(retry).toHaveCount(0);
  await expect(details.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  await details.getByRole("button", { name: "Go to previous page" }).click();
  await expect(rows).toHaveCount(30);
  expect(reads).toEqual([null, "2", "2", null]);
});

test("rechecks a missing statement once and waits for an explicit retry", async ({ page }) => {
  await mockWorkspace(page, reviewer);
  const single = { ...statement, entryCount: 1 };
  let reads = 0;
  await page.route(auditPath, (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route(detailPath, (route) =>
    route.fulfill({ json: { access: reviewer, engagement, selections: [], applicabilityStatement: single } }));
  await page.route(pinnedPath, (route) => {
    reads += 1;
    return reads === 1 ? route.fulfill({ status: 404, json: { error: "not_found" } })
      : route.fulfill({ json: { access: reviewer, statement: single, entries: [entry], nextBefore: null } });
  });
  await page.goto("/?view=engagements&engagement=audit-statement-1&section=governance");
  const pinned = page.getByRole("region", { name: "Pinned applicability statement" });
  const view = pinned.getByRole("button", { name: "View pinned statement" });
  await expect(view).toBeVisible();
  const refresh = page.waitForResponse(detailPath);
  await view.click();
  await refresh;
  await expect(pinned.getByRole("alert").filter({ hasText: "Pinned statement unavailable" })).toBeVisible();
  await expect(pinned.getByRole("list", { name: "Statement controls" })).toHaveCount(0);
  expect(reads).toBe(1);
  await pinned.getByRole("button", { name: "Retry" }).click();
  await expect(pinned.getByRole("list", { name: "Statement controls" })).toContainText(entry.controlTitle);
  expect(reads).toBe(2);
});

test("rechecks engagement access on a second missing response after the first recheck failed", async ({ page }) => {
  await mockWorkspace(page, reviewer);
  const single = { ...statement, entryCount: 1 };
  let statementReads = 0;
  let engagementReads = 0;
  let revoked = false;
  await page.route(auditPath, (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }));
  await page.route(detailPath, (route) => {
    engagementReads += 1;
    if (revoked) return route.fulfill({ status: 404, json: { error: "not_found" } });
    if (statementReads > 0) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ json: {
      access: reviewer, engagement, selections: [], applicabilityStatement: single,
      manualEvidenceSelections: [{ controlId: "31", manualEvidenceId: "9", title: "Access register", controlTitle: "Quarterly access review", controlRevision: 1 }],
    } });
  });
  await page.route(pinnedPath, (route) => {
    statementReads += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/?view=engagements&engagement=audit-statement-1&section=governance");
  const pinned = page.getByRole("region", { name: "Pinned applicability statement" });
  const engagementHeading = page.getByRole("heading", { level: 1, name: engagement.title, exact: true });
  await expect(engagementHeading).toBeVisible();
  const initialEngagementReads = engagementReads;
  const refresh = page.waitForResponse(detailPath);
  await pinned.getByRole("button", { name: "View pinned statement" }).click();
  expect((await refresh).status()).toBe(503);
  await expect(pinned.getByRole("alert").filter({ hasText: "Pinned statement unavailable" })).toBeVisible();
  expect(statementReads).toBe(1);
  await expect(engagementHeading).toBeVisible();
  revoked = true;
  await pinned.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("heading", { name: "Engagement unavailable" })).toBeVisible();
  await expect(pinned).toHaveCount(0);
  await expect(engagementHeading).toHaveCount(0);
  expect(statementReads).toBe(2);
  expect(engagementReads).toBe(initialEngagementReads + 2);
});

test("shows pinned-statement read activity by title and preserves older activity", async ({ page }) => {
  await mockWorkspace(page, operator);
  const legacy = {
    id: "40", kind: "signed_in", memberId: operator.memberId, recordedAt: statement.createdAt,
    checkId: null, auditEngagementId: null, auditItemId: null, externalFindingId: null,
  };
  await page.route("**/api/workspace/activity", (route) => route.fulfill({ json: {
    access: operator, nextBefore: null, events: [
      {
        ...legacy, id: "42", kind: "audit_applicability_statement_read", auditEngagementId: engagement.id,
        auditEngagementTitle: engagement.title, applicabilityStatementId: statement.id, statementTitle: statement.title,
      },
      { ...legacy, id: "41", kind: "applicability_statement_exported", applicabilityStatementId: statement.id, statementTitle: statement.title },
      legacy,
    ],
  } }));
  await page.goto("/?view=activity");
  const table = page.getByRole("table", { name: "Activity events" });
  const rows = table.getByRole("row").filter({ has: page.getByRole("cell") });
  const viewed = rows.filter({ hasText: "Pinned statement viewed" });
  await expect(viewed).toContainText(`Audit engagement: ${engagement.title}`);
  await expect(viewed).toContainText(`Statement: ${statement.title}`);
  await expect(viewed).not.toContainText(engagement.id);
  const exported = rows.filter({ hasText: "Statement exported" });
  await expect(exported).toContainText(`Statement: ${statement.title}`);
  await expect(exported).not.toContainText("Audit engagement");
  await expect(rows.filter({ hasText: "Signed in" })).not.toContainText("Statement");
});
