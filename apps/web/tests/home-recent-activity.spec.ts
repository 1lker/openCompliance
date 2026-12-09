import { expect, test, type Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
import { scanAccessibility } from "./support/accessibility";
import { person } from "./support/people";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const priya = person("priya-shah", "Priya Shah");
const daniel = person("daniel-okafor", "Daniel Okafor");
const marco = person("marco-alvarez", "Marco Alvarez");

const sampleCheck: Check = {
  id: "chk-failed-104",
  title: "Change approval for release 4.2",
  description: "An independent reviewer approves the final pull request head.",
  repository: "example/payments",
  checkedAt: "2026-12-03T09:20:00Z",
  status: "failed",
  rule: "An independent reviewer approves the final head.",
  observations: [],
};

function overviewFor(access: WorkspaceAccess): Overview {
  return {
    access,
    total: 1,
    passed: 0,
    failed: 1,
    insufficientEvidence: 0,
    tenantCount: 0,
    repositoryCount: 1,
    latestCheckedAt: sampleCheck.checkedAt,
    recentChecks: [{
      id: sampleCheck.id,
      title: sampleCheck.title,
      repository: sampleCheck.repository,
      checkedAt: sampleCheck.checkedAt,
      status: sampleCheck.status,
    }],
  };
}

function group(items: WorkItem[]): WorkGroup {
  return { total: items.length, items, nextCursor: null };
}

const emptyGroup = group([]);

const myWork: MyWork = {
  access: operator,
  asOf: "2026-12-03T09:30:00Z",
  dueSoonDays: 7,
  asked: ["evidence_request", "failed_check"],
  groups: {
    overdue: group([{
      kind: "evidence_request",
      primaryAction: "upload_evidence",
      id: "301",
      parentId: "701",
      revision: null,
      checkId: null,
      evidenceRevisionDigest: null,
      title: "Upload the approved change record",
      detail: "The latest approved change record for the settlement service.",
      dueOn: "2026-11-28",
      waitingSince: null,
      count: 1,
    }]),
    waiting: group([{
      kind: "failed_check",
      primaryAction: "open_check",
      id: sampleCheck.id,
      parentId: null,
      revision: null,
      checkId: sampleCheck.id,
      evidenceRevisionDigest: null,
      title: sampleCheck.title,
      detail: sampleCheck.repository,
      dueOn: null,
      waitingSince: "2026-12-03",
      count: 1,
    }]),
    dueSoon: emptyGroup,
    upcoming: emptyGroup,
    noDate: emptyGroup,
  },
};

function baseEvent(id: string, kind: string, recordedAt: string, member: typeof priya | null, memberId: string) {
  return {
    id,
    kind,
    memberId,
    member,
    actorMemberId: null,
    actor: null,
    previousMemberId: null,
    previousMember: null,
    reviewer: null,
    recordedAt,
    checkId: null,
    checkTitle: null,
    externalFindingId: null,
    externalFindingTitle: null,
    auditEngagementId: null,
    auditEngagementTitle: null,
    auditItemId: null,
    reportFileId: null,
    accessChangeReason: null,
    accessEndsOn: null,
    vendorName: null,
    googleAdministrator: null,
    googleRosterDecision: null,
    googleRosterReason: null,
    controlId: null,
    controlRevision: null,
    controlTitle: null,
    policyId: null,
    policyRevision: null,
    policyTitle: null,
    documentId: null,
    documentVersion: null,
    documentTitle: null,
    applicabilityStatementId: null,
    statementTitle: null,
    iso27001SoaTitle: null,
    riskSnapshotTitle: null,
    riskTreatmentItemTitle: null,
    ismsObjectiveTitle: null,
    githubRepositoryName: null,
    apiTokenName: null,
    apiTokenRefusal: null,
    testRuleId: null,
    testTitle: null,
    testSettingLabel: null,
    testSettingBefore: null,
    testSettingAfter: null,
    customRuleId: null,
    customRuleTitle: null,
    evidenceRequestPrompt: null,
    previousDueOn: null,
    dueOn: null,
    dueChangeReason: null,
    exceptionDecision: null,
    riskId: null,
    riskTitle: null,
    riskAcceptance: null,
    signInThrottle: null,
    restoreDrill: null,
    incidentId: null,
    incidentTitle: null,
    vulnerabilityId: null,
    vulnerabilityTitle: null,
    dsrRef: null,
    internalAuditTitle: null,
    managementReviewTitle: null,
    nonconformityTitle: null,
  };
}

const sixEvents = [
  {
    ...baseEvent("60", "policy_revision_published", "2026-12-03T09:25:00Z", priya, priya.id),
    policyId: "42",
    policyRevision: 4,
    policyTitle: "Access control policy",
  },
  {
    ...baseEvent("59", "check_exception_proposed", "2026-12-03T09:15:00Z", daniel, daniel.id),
    checkId: sampleCheck.id,
    checkTitle: sampleCheck.title,
  },
  {
    ...baseEvent("58", "control_created", "2026-12-03T09:05:00Z", priya, priya.id),
    controlId: "701",
    controlRevision: 1,
    controlTitle: "Production change approval",
  },
  {
    ...baseEvent("57", "member_added", "2026-12-03T08:50:00Z", marco, marco.id),
    actorMemberId: priya.id,
    actor: priya,
  },
  {
    ...baseEvent("56", "okta_collected", "2026-12-03T08:30:00Z", null, "system"),
  },
  {
    ...baseEvent("55", "signed_in", "2026-12-03T08:00:00Z", daniel, daniel.id),
  },
];

async function routeHomeBase(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: overviewFor(access) }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: { ...myWork, access } }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [] } }));
  await page.route("**/api/workspace/readiness/evidence-requests*", (route) => route.fulfill({
    json: { access, scope: "mine", asOf: "2026-12-03", totalOverdue: 0, requests: [], nextAfter: null },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({
    json: { access, entries: [], nextBefore: null },
  }));
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      configured: false,
      repository: null,
      scopeStatus: "not_configured",
      lastVerifiedAt: null,
      asOf: "2026-12-03T09:00:00Z",
      coverage: null,
      cadence: null,
      freshness: "unknown",
    },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      configured: false,
      requiresScopeRefresh: false,
      schedule: null,
      runs: [],
      nextBefore: null,
    },
  }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({
    json: { workspaceId: access.workspaceId, memberId: access.memberId, tasks: [], nextBefore: null },
  }));
}

async function returnToTab(page: Page) {
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
  });
}

test("replaces Recent checks with five Recent activity sentences starting with actor names and a View all link", { tag: "@narrow" }, async ({ page }) => {
  await routeHomeBase(page, operator);
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: sixEvents, nextBefore: "55" },
  }));

  await page.goto("/");

  await expect(page.getByRole("region", { name: "Recent checks", exact: true })).toHaveCount(0);
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  await expect(activity).toBeVisible();
  await expect(activity.getByRole("link", { name: "View all", exact: true })).toHaveAttribute("href", "/activity");

  // Only the five newest events appear on Home; the sixth stays on Activity.
  const rows = activity.getByRole("listitem");
  await expect(rows).toHaveCount(5);
  await expect(rows.nth(0)).toContainText(/^Priya Shah /);
  await expect(rows.nth(0).getByRole("link", { name: "Access control policy, revision 4", exact: true }))
    .toHaveAttribute("href", "/policies");
  await expect(rows.nth(1)).toContainText(/^Daniel Okafor /);
  await expect(rows.nth(1).getByRole("link", { name: sampleCheck.title, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${sampleCheck.id}`);
  await expect(rows.nth(2)).toContainText(/^Priya Shah /);
  await expect(rows.nth(2).getByRole("link", { name: "Production change approval, revision 1", exact: true }))
    .toHaveAttribute("href", "/controls/701");
  await expect(rows.nth(3)).toContainText(/^Priya Shah .*Marco Alvarez/);
  await expect(rows.nth(4)).toContainText(/^System /);

  // Never prints raw member IDs as labels.
  await expect(activity).not.toContainText("priya-shah");
  await expect(activity).not.toContainText("daniel-okafor");
  await expect(activity).not.toContainText("marco-alvarez");

  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"]));
  expect(scan.violations.map(({ id }) => id)).toEqual([]);
});

test("shows one Retry banner when Recent activity fails, keeps earlier items on refresh failure, and combines with GitHub remediations", async ({ page }) => {
  await routeHomeBase(page, operator);
  let activityFails = true;
  let remediationFails = true;
  let activityReads = 0;
  let remediationReads = 0;
  await page.route("**/api/workspace/activity*", (route) => {
    activityReads += 1;
    if (activityFails) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, events: sixEvents.slice(0, 5), nextBefore: null } });
  });
  await page.route("**/api/remediations/github*", (route) => {
    remediationReads += 1;
    if (remediationFails) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({
      json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [], nextBefore: null },
    });
  });

  await page.goto("/");

  // Both sections share one page-level error banner and one Retry; neither draws its own alert banner.
  const combined = page.getByRole("alert").filter({ hasText: /recent activity and GitHub remediations/ });
  await expect(combined).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  const remediations = page.getByRole("region", { name: "GitHub remediations", exact: true });
  await expect(activity.getByRole("alert")).toHaveCount(0);
  await expect(remediations.getByRole("alert")).toHaveCount(0);
  await expect(activity.getByText("Not available", { exact: true })).toBeVisible();
  await expect(remediations.getByText("Not available", { exact: true })).toBeVisible();

  activityFails = false;
  remediationFails = false;
  const beforeRetry = { activityReads, remediationReads };
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(combined).toHaveCount(0);
  await expect(activity.getByRole("listitem")).toHaveCount(5);
  await expect(remediations.getByText("No GitHub remediation tasks yet")).toBeVisible();
  expect(activityReads - beforeRetry.activityReads).toBe(1);
  expect(remediationReads - beforeRetry.remediationReads).toBe(1);

  // Refresh failure keeps the five loaded sentences under one warning banner with Retry and shows the load time.
  activityFails = true;
  await returnToTab(page);
  const stale = page.getByRole("status").filter({ hasText: /Recent activity could not be refreshed/ });
  await expect(stale).toBeVisible({ timeout: 15_000 });
  await expect(activity.getByRole("listitem")).toHaveCount(5);
  await expect(activity.getByRole("alert")).toHaveCount(0);
  await expect(activity.locator(".oc-region-title-row")).toContainText(/Loaded .*20\d\d/);

  activityFails = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(stale).toHaveCount(0);
  await expect(activity.getByRole("listitem")).toHaveCount(5);
});

test("hides Recent activity without calling the activity endpoint for operators lacking workspace administration and in the demo workspace", async ({ page }) => {
  const controlOwner: WorkspaceAccess = {
    ...operator,
    memberId: "sam-owner",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  let activityRequests = 0;
  await routeHomeBase(page, controlOwner);
  await page.route("**/api/workspace/activity*", (route) => {
    activityRequests += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/");
  await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent activity", exact: true })).toHaveCount(0);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  expect(activityRequests).toBe(0);

  const demo: WorkspaceAccess = { ...operator, workspaceId: "demo" };
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHomeBase(page, demo);
  await page.route("**/api/workspace/activity*", (route) => {
    activityRequests += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/");
  await expect(page.getByRole("region", { name: "Recent checks", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Recent activity", exact: true })).toHaveCount(0);
  expect(activityRequests).toBe(0);
});

test("loads Home queue, recent activity, and GitHub remediation panels as skeletons with no bare spinners", async ({ page }) => {
  await routeHomeBase(page, operator);

  let releaseWork!: () => void;
  const workGate = new Promise<void>((resolve) => { releaseWork = resolve; });
  let releaseActivity!: () => void;
  const activityGate = new Promise<void>((resolve) => { releaseActivity = resolve; });
  let releaseRemediations!: () => void;
  const remediationsGate = new Promise<void>((resolve) => { releaseRemediations = resolve; });
  let releaseSchedule!: () => void;
  const scheduleGate = new Promise<void>((resolve) => { releaseSchedule = resolve; });

  const openTask = {
    id: "201",
    failureRunId: "44",
    failureCheckId: sampleCheck.id,
    observedAt: "2026-12-03T09:20:00Z",
    openedAt: "2026-12-03T09:20:00Z",
    assignedAt: "2026-12-03T09:25:00Z",
    ownerMemberId: priya.id,
    owner: priya,
    proof: null,
    history: [],
    historyTruncated: false,
  };

  await page.route("**/api/my-work", async (route) => {
    await workGate;
    return route.fulfill({ json: myWork });
  });
  await page.route("**/api/workspace/activity*", async (route) => {
    await activityGate;
    return route.fulfill({ json: { access: operator, events: sixEvents.slice(0, 5), nextBefore: null } });
  });
  await page.route("**/api/remediations/github*", async (route) => {
    await remediationsGate;
    return route.fulfill({
      json: { workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [openTask], nextBefore: null },
    });
  });
  await page.route("**/api/connectors/github/schedule*", async (route) => {
    await scheduleGate;
    return route.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        configured: true,
        requiresScopeRefresh: false,
        schedule: null,
        runs: [],
        nextBefore: null,
      },
    });
  });

  try {
    await page.goto("/");

    // Initial loading states use skeletons, never bare Spinner progressbars.
    await expect(page.getByRole("status", { name: "Loading your work" })).toHaveCount(1);
    await expect(page.getByRole("status", { name: "Loading recent activity" })).toHaveCount(1);
    await expect(page.getByRole("status", { name: "Loading GitHub remediations" })).toHaveCount(1);
    await expect(page.getByRole("progressbar").filter({ visible: true })).toHaveCount(0);

    releaseWork();
    releaseActivity();
    releaseRemediations();

    const remediations = page.getByRole("region", { name: "GitHub remediations", exact: true });
    await expect(remediations.getByText("Task 201")).toBeVisible();

    // Assign and Verify panels load scheduled runs as skeletons rather than bare Spinners.
    await remediations.getByRole("button", { name: "Assign failed run", exact: true }).click();
    await expect(remediations.getByRole("status", { name: "Loading failed scheduled runs" })).toHaveCount(1);
    await expect(remediations.getByRole("progressbar").filter({ visible: true })).toHaveCount(0);

    await remediations.getByRole("button", { name: "Verify with passing run", exact: true }).click();
    await expect(remediations.getByRole("status", { name: "Loading passing scheduled runs" })).toHaveCount(1);
    await expect(remediations.getByRole("progressbar").filter({ visible: true })).toHaveCount(0);

    releaseSchedule();
    await expect(remediations.getByRole("status", { name: "Loading passing scheduled runs" })).toHaveCount(0);
    await expect(remediations.getByRole("status", { name: "Loading failed scheduled runs" })).toHaveCount(0);
  } finally {
    releaseWork();
    releaseActivity();
    releaseRemediations();
    releaseSchedule();
  }
});

test("shows an empty state in Recent activity when no workspace events exist yet", async ({ page }) => {
  await routeHomeBase(page, operator);
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: [], nextBefore: null },
  }));

  await page.goto("/");
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  await expect(activity.getByRole("heading", { level: 3, name: "No recent activity yet", exact: true })).toBeVisible();
  await expect(activity.getByRole("link", { name: "View all", exact: true })).toHaveAttribute("href", "/activity");
  await expect(activity.getByRole("alert")).toHaveCount(0);
});
