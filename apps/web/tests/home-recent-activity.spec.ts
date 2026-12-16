import { expect, test, type BrowserContext, type Page, type Route } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../src/api";
import type { MyWork, WorkGroup, WorkItem } from "../src/my-work/transport";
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
    dueToday: emptyGroup,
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
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: { ...myWork, access } }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [] } }));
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

test("replaces Recent checks with five Recent activity sentences starting with actor names and a View all link", async ({ page }) => {
  await routeHomeBase(page, operator);
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: sixEvents, nextBefore: "55" },
  }));

  await page.goto("/");

  await expect(page.getByRole("region", { name: "Recent checks", exact: true })).toHaveCount(0);
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  await expect(activity).toBeVisible();
  await expect(activity.getByRole("link", { name: "View all", exact: true })).toHaveAttribute("href", "/settings/activity");

  // The optional initials belong to the decorative avatar before the sentence.
  const rows = activity.getByRole("listitem");
  await expect(rows).toHaveCount(5);
  await expect(rows.nth(0)).toContainText(/^(?:PS\s*)?Priya Shah /);
  await expect(rows.nth(0).getByRole("link", { name: "Access control policy, revision 4", exact: true }))
    .toHaveAttribute("href", "/policies/42");
  await expect(rows.nth(1)).toContainText(/^(?:DO\s*)?Daniel Okafor /);
  await expect(rows.nth(1).getByRole("link", { name: sampleCheck.title, exact: true }))
    .toHaveAttribute("href", `/evidence?check=${sampleCheck.id}`);
  await expect(rows.nth(2)).toContainText(/^(?:PS\s*)?Priya Shah /);
  await expect(rows.nth(2).getByRole("link", { name: "Production change approval, revision 1", exact: true }))
    .toHaveAttribute("href", "/controls/701");
  await expect(rows.nth(3)).toContainText(/^(?:PS\s*)?Priya Shah .*Marco Alvarez/);
  await expect(rows.nth(4)).toContainText(/^System /);

  // Never prints raw member IDs as labels.
  await expect(activity).not.toContainText("priya-shah");
  await expect(activity).not.toContainText("daniel-okafor");
  await expect(activity).not.toContainText("marco-alvarez");
});

test("Recent activity asks for the list without sign-ins and shows none, while the Activity log asks for every kind", async ({ page }) => {
  await routeHomeBase(page, operator);
  const asked: Array<string | null> = [];
  const withSignIns = [
    baseEvent("61", "signed_in", "2026-12-03T09:28:00Z", daniel, daniel.id),
    baseEvent("62", "signed_in", "2026-12-03T09:27:00Z", marco, marco.id),
    ...sixEvents,
  ];
  await page.route("**/api/workspace/activity*", (route) => {
    const leftOut = new URL(route.request().url()).searchParams.get("excludeKind");
    asked.push(leftOut);
    const kinds = new Set((leftOut ?? "").split(",").filter(Boolean));
    return route.fulfill({
      json: { access: operator, events: withSignIns.filter((event) => !kinds.has(event.kind)), nextBefore: null },
    });
  });

  await page.goto("/");

  const rows = page.getByRole("region", { name: "Recent activity", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(5);
  await expect(rows.nth(0)).toContainText(/^(?:PS\s*)?Priya Shah /);
  await expect(rows.filter({ hasText: /signed in/ })).toHaveCount(0);
  expect(asked).toEqual(["signed_in"]);

  await page.goto("/settings/activity");
  await expect.poll(() => asked.length).toBeGreaterThan(1);
  expect(asked.at(-1)).toBeNull();
});

test("the first administrator setting the workspace up reads as one person, never as adding themselves", async ({ page }) => {
  await routeHomeBase(page, operator);
  const setup = [
    { ...baseEvent("81", "access_issued", "2026-12-03T08:01:00Z", priya, priya.id), actorMemberId: priya.id, actor: priya },
    { ...baseEvent("80", "member_added", "2026-12-03T08:00:00Z", priya, priya.id), actorMemberId: priya.id, actor: priya },
  ];
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({ json: { access: operator, events: setup, nextBefore: null } }));

  await page.goto("/");

  const rows = page.getByRole("region", { name: "Recent activity", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText(/^(?:PS\s*)?Priya Shah issued a sign-in link for themselves/);
  await expect(rows.nth(1)).toContainText(/^(?:PS\s*)?Priya Shah set up the workspace/);
  await expect(rows.filter({ hasText: /added Priya Shah|access to Priya Shah/ })).toHaveCount(0);
});

test("each policy named in Recent activity opens that policy, whatever the event did to it", async ({ page }) => {
  await routeHomeBase(page, operator);
  const policyEvent = (id: string, kind: string, policyId: string, title: string, recordedAt: string) => ({
    ...baseEvent(id, kind, recordedAt, priya, priya.id),
    policyId,
    policyRevision: 2,
    policyTitle: title,
  });
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: {
      access: operator,
      events: [
        policyEvent("83", "policy_revision_published", "42", "Access control policy", "2026-12-03T09:25:00Z"),
        policyEvent("82", "policy_acknowledgement_assigned", "43", "Acceptable use policy", "2026-12-03T09:15:00Z"),
        policyEvent("81", "policy_acknowledged", "44", "Incident response policy", "2026-12-03T09:05:00Z"),
      ],
      nextBefore: null,
    },
  }));

  await page.goto("/");

  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  await expect(activity.getByRole("link", { name: "Access control policy, revision 2", exact: true })).toHaveAttribute("href", "/policies/42");
  await expect(activity.getByRole("link", { name: "Acceptable use policy, revision 2", exact: true })).toHaveAttribute("href", "/policies/43");
  await expect(activity.getByRole("link", { name: "Incident response policy, revision 2", exact: true })).toHaveAttribute("href", "/policies/44");
});

test("groups Recent activity under the day each event was recorded, newest day first, with each event's own time", async ({ page }) => {
  await routeHomeBase(page, operator);
  const DAY = 24 * 60 * 60 * 1000;
  const recorded = [new Date(Date.now() - 60_000), new Date(Date.now() - 2 * 60_000), new Date(Date.now() - DAY), new Date(Date.now() - 6 * DAY)]
    .map((at) => at.toISOString());
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: {
      access: operator,
      events: [
        baseEvent("73", "signed_in", recorded[0]!, priya, priya.id),
        baseEvent("72", "signed_in", recorded[1]!, daniel, daniel.id),
        baseEvent("71", "signed_in", recorded[2]!, marco, marco.id),
        baseEvent("70", "signed_in", recorded[3]!, priya, priya.id),
      ],
      nextBefore: null,
    },
  }));

  await page.goto("/");
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  const days = activity.getByRole("list");
  await expect(days).toHaveCount(3);
  await expect(days.nth(0)).toHaveAccessibleName("Today");
  await expect(days.nth(1)).toHaveAccessibleName("Yesterday");
  await expect(days.nth(0).getByRole("listitem")).toHaveCount(2);
  await expect(days.nth(0).getByRole("listitem").nth(0)).toContainText("Priya Shah signed in");
  await expect(days.nth(0).getByRole("listitem").nth(1)).toContainText("Daniel Okafor signed in");
  await expect(days.nth(1).getByRole("listitem")).toHaveCount(1);
  await expect(days.nth(1)).toContainText("Marco Alvarez signed in");
  await expect(days.nth(2).getByRole("listitem")).toHaveCount(1);
  await expect(days.nth(2)).toContainText("Priya Shah signed in");
  // Each event keeps its own moment, as a time element.
  for (const [index, at] of recorded.entries()) {
    await expect(activity.locator(`time[datetime="${at}"]`), `event ${index}`).toHaveCount(1);
  }
});

test("shows one Retry banner when Recent activity fails, and keeps earlier items on refresh failure", async ({ page }) => {
  await routeHomeBase(page, operator);
  let activityFails = true;
  let activityReads = 0;
  await page.route("**/api/workspace/activity*", (route) => {
    activityReads += 1;
    if (activityFails) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: { access: operator, events: sixEvents.slice(0, 5), nextBefore: null } });
  });

  await page.goto("/");

  // The section shares the page-level error banner and its one Retry; it draws no alert of its own.
  const failure = page.getByRole("alert").filter({ hasText: /recent activity/ });
  await expect(failure).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  await expect(activity.getByRole("alert")).toHaveCount(0);
  await expect(activity.getByText("Not available", { exact: true })).toBeVisible();

  activityFails = false;
  const readsBeforeRetry = activityReads;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(failure).toHaveCount(0);
  await expect(activity.getByRole("listitem")).toHaveCount(5);
  expect(activityReads - readsBeforeRetry).toBe(1);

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

test("loads Home queue and recent activity as skeletons with no bare spinners", async ({ page }) => {
  await routeHomeBase(page, operator);

  let releaseWork!: () => void;
  const workGate = new Promise<void>((resolve) => { releaseWork = resolve; });
  let releaseActivity!: () => void;
  const activityGate = new Promise<void>((resolve) => { releaseActivity = resolve; });

  await page.route("**/api/my-work*", async (route) => {
    await workGate;
    return route.fulfill({ json: myWork });
  });
  await page.route("**/api/workspace/activity*", async (route) => {
    await activityGate;
    return route.fulfill({ json: { access: operator, events: sixEvents.slice(0, 5), nextBefore: null } });
  });

  try {
    await page.goto("/");

    // Initial loading states use skeletons, never bare Spinner progressbars.
    await expect(page.getByRole("status", { name: "Loading your work" })).toHaveCount(1);
    await expect(page.getByRole("status", { name: "Loading recent activity" })).toHaveCount(1);
    await expect(page.getByRole("progressbar").filter({ visible: true })).toHaveCount(0);

    releaseWork();
    releaseActivity();

    const queue = page.getByRole("region", { name: "Needs attention", exact: true });
    await queue.getByRole("button", { name: /^Waiting\b/ }).click();
    await expect(queue.getByRole("link", { name: sampleCheck.title, exact: true })).toBeVisible();
    await expect(page.getByRole("region", { name: "Recent activity", exact: true }).getByRole("listitem")).toHaveCount(5);
  } finally {
    releaseWork();
    releaseActivity();
  }
});

test("shows an empty state in Recent activity when no workspace events exist yet", async ({ page }) => {
  await routeHomeBase(page, operator);
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: [], nextBefore: null },
  }));

  await page.goto("/");
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  await expect(activity.getByText("No recent activity yet.", { exact: true })).toBeVisible();
  await expect(activity.getByRole("link", { name: "View all", exact: true })).toHaveAttribute("href", "/settings/activity");
  await expect(activity.getByRole("alert")).toHaveCount(0);
});

const auditRegisterOwner: WorkspaceAccess = {
  ...operator,
  memberId: "sam-admin",
  presets: ["administrator", "control_owner"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "contribution", reach: "own_controls" },
  ],
};

const programManager: WorkspaceAccess = {
  ...operator,
  memberId: "mia-manager",
  presets: ["administrator", "compliance_manager"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "own_controls" },
  ],
};

const auditEvents = [
  {
    ...baseEvent("82", "internal_audit_created", "2026-12-03T09:12:00Z", priya, priya.id),
    auditItemId: "11",
    internalAuditTitle: "Q4 internal audit",
  },
  {
    ...baseEvent("81", "management_review_created", "2026-12-03T09:11:00Z", priya, priya.id),
    auditItemId: "12",
    managementReviewTitle: "Annual management review",
  },
  {
    ...baseEvent("80", "control_created", "2026-12-03T09:10:00Z", priya, priya.id),
    controlId: "701",
    controlRevision: 1,
    controlTitle: "Production change approval",
  },
];

test("names internal audits and management reviews as plain text for an operator who cannot open those registers, and links them for one who can", async ({ page }) => {
  await routeHomeBase(page, auditRegisterOwner);
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: auditRegisterOwner, events: auditEvents, nextBefore: null },
  }));

  await page.goto("/");
  let rows = page.getByRole("region", { name: "Recent activity", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("Q4 internal audit");
  await expect(rows.nth(0).getByRole("link")).toHaveCount(0);
  await expect(rows.nth(1)).toContainText("Annual management review");
  await expect(rows.nth(1).getByRole("link")).toHaveCount(0);
  // A record this member can open stays a link.
  await expect(rows.nth(2).getByRole("link", { name: "Production change approval, revision 1", exact: true }))
    .toHaveAttribute("href", "/controls/701");

  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHomeBase(page, programManager);
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: programManager, events: auditEvents, nextBefore: null },
  }));
  await page.goto("/");
  rows = page.getByRole("region", { name: "Recent activity", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0).getByRole("link", { name: "Q4 internal audit", exact: true }))
    .toHaveAttribute("href", "/audits/internal?section=audits&audit=11");
  await expect(rows.nth(1).getByRole("link", { name: "Annual management review", exact: true }))
    .toHaveAttribute("href", "/audits/internal?section=reviews&review=12");
});

test("never prints a raw member ID in Recent activity when the server names no member", async ({ page }) => {
  await routeHomeBase(page, operator);
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: {
      access: operator,
      events: [
        baseEvent("92", "signed_in", "2026-12-03T09:05:00Z", null, "raw-member-9"),
        {
          ...baseEvent("91", "a_future_event_kind", "2026-12-03T09:00:00Z", priya, priya.id),
          checkId: sampleCheck.id,
          checkTitle: sampleCheck.title,
        },
      ],
      nextBefore: null,
    },
  }));

  await page.goto("/");
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  const rows = activity.getByRole("listitem");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText(/^Unknown member signed in/);
  await expect(activity).not.toContainText("raw-member-9");

  // Unrecognised event kinds render once with no repeated verb.
  await expect(rows.nth(1)).toContainText(`Priya Shah recorded activity for ${sampleCheck.title}`);
  await expect(rows.nth(1)).not.toContainText(/recorded recorded/i);
});

test("withdraws Recent activity without a banner when the read ends in a 404 or another member's scope", async ({ page }) => {
  const answers = [
    ["a 404", (route: Route) => route.fulfill({ status: 404, json: { error: "not_found" } })],
    [
      "an answer for another member's scope",
      (route: Route) => route.fulfill({
        json: { access: { ...operator, memberId: "someone-else" }, events: sixEvents, nextBefore: null },
      }),
    ],
  ] as const;

  await routeHomeBase(page, operator);
  for (const [index, [, answer]] of answers.entries()) {
    await page.unroute("**/api/workspace/activity*");
    await page.route("**/api/workspace/activity*", answer);
    if (index === 0) {
      await page.goto("/");
    } else {
      await page.reload();
    }
    await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
    await expect(page.getByRole("region", { name: "Recent activity", exact: true })).toHaveCount(0);
    await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
    await expect(page.getByRole("status").filter({ hasText: /could not be refreshed/ })).toHaveCount(0);
  }
});

function workOf(count: number, access: WorkspaceAccess): MyWork {
  const items: WorkItem[] = Array.from({ length: count }, (_, index) => ({
    kind: "failed_check",
    primaryAction: "open_check",
    id: `chk-${index}`,
    parentId: null,
    revision: null,
    checkId: `chk-${index}`,
    evidenceRevisionDigest: null,
    title: `Failed check ${index}`,
    detail: "example/payments",
    dueOn: "2026-12-01",
    waitingSince: null,
    count: 1,
  }));
  return { ...myWork, access, groups: { ...myWork.groups, overdue: group(items), waiting: emptyGroup } };
}

/** Opens Home as `access` with the queue held, reads how many skeleton rows it reserves, then lets the queue load. */
async function queueSkeletonRows(context: BrowserContext, access: WorkspaceAccess, queueRows: number) {
  const page = await context.newPage();
  await routeHomeBase(page, access);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/my-work*", async (route) => {
    await gate;
    return route.fulfill({ json: workOf(queueRows, access) });
  });
  await page.goto("/");
  const skeleton = page.locator('[aria-busy="true"][aria-label="Loading your work"]');
  await expect(skeleton).toBeVisible();
  const rows = await skeleton.locator(":scope > :not([role=status])").count();
  release();
  await expect(page.getByRole("link", { name: "Failed check 0", exact: true })).toBeVisible();
  await page.close();
  return rows;
}

test("reserves the queue's last height per member, falls back for a damaged value and keeps members apart", async ({ context }) => {
  const daniel = { ...operator, memberId: "daniel-okafor" };
  const fresh = await queueSkeletonRows(context, operator, 2);
  const remembered = await queueSkeletonRows(context, operator, 2);
  expect(remembered).toBeLessThan(fresh);

  // Another member on the same browser starts from the default, not from Priya's height.
  expect(await queueSkeletonRows(context, daniel, 1)).toBe(fresh);

  // A damaged stored value is ignored, not read as its leading digits.
  const page = await context.newPage();
  await page.goto("/");
  await page.evaluate(() => {
    for (const key of Object.keys(window.localStorage)) {
      if (key.startsWith("open-compliance.home-queue-rows:")) window.localStorage.setItem(key, "2abc");
    }
  });
  await page.close();
  expect(await queueSkeletonRows(context, operator, 2)).toBe(fresh);
});

/** Opens Home as `access` with Recent activity held, reads how many skeleton rows it reserves, then lets it load. */
async function activitySkeletonRows(context: BrowserContext, access: WorkspaceAccess, loadedEvents: number) {
  const page = await context.newPage();
  await routeHomeBase(page, access);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/workspace/activity*", async (route) => {
    await gate;
    return route.fulfill({ json: { access, events: sixEvents.slice(0, loadedEvents), nextBefore: null } });
  });
  await page.goto("/");
  const skeleton = page.getByRole("list", { name: "Loading recent activity", exact: true });
  await expect(skeleton).toBeVisible();
  const rows = await skeleton.getByRole("listitem").count();
  release();
  await expect(page.getByRole("region", { name: "Recent activity", exact: true }).getByRole("listitem")).toHaveCount(loadedEvents);
  await page.close();
  return rows;
}

test("reserves as many Recent activity rows as the member last saw, falls back for a damaged value and keeps members apart", async ({ context }) => {
  const daniel = { ...operator, memberId: "daniel-okafor" };
  // With nothing remembered, five rows are reserved.
  expect(await activitySkeletonRows(context, operator, 2)).toBe(5);
  expect(await activitySkeletonRows(context, operator, 2)).toBe(2);
  expect(await activitySkeletonRows(context, daniel, 4)).toBe(5);
  expect(await activitySkeletonRows(context, daniel, 4)).toBe(4);

  const page = await context.newPage();
  await page.goto("/");
  await page.evaluate(() => {
    for (const key of Object.keys(window.localStorage)) {
      if (key.startsWith("open-compliance.home-recent-activity-rows:")) window.localStorage.setItem(key, "2abc");
    }
  });
  await page.close();
  expect(await activitySkeletonRows(context, operator, 2)).toBe(5);
});

test("shows a skeleton for the framework counts while the packs are read", async ({ page }) => {
  await routeHomeBase(page, operator);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/framework-packs", async (route) => {
    await gate;
    return route.fulfill({ json: { access: operator, packs: [] } });
  });

  try {
    await page.goto("/");
    const coverage = page.getByRole("region", { name: "Coverage", exact: true });
    await expect(coverage.getByRole("status", { name: "Loading active frameworks" })).toHaveCount(1);
    await expect(coverage.getByText("No active framework")).toHaveCount(0);
  } finally {
    release();
  }
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  await expect(coverage.getByText("No active framework")).toBeVisible();
  await expect(coverage.getByRole("status", { name: "Loading active frameworks" })).toHaveCount(0);
});

function activePacks(count: number) {
  return Array.from({ length: count }, (_, index) => ({
    origin: "shipped",
    framework: `framework-${index}`,
    edition: "2022",
    name: `Framework ${index}`,
    requirementCount: 10,
    mappedRequirementCount: 5,
    active: true,
    activation: null,
    recorded: null,
    licenceNote: "",
    sourceNote: "",
    readiness: { met: 5, applicable: 10, percent: 50, dueSoon: 0, notMet: 5, notApplicable: 0 },
  }));
}

/** Opens Home as `access` with the framework counts held, reads how many skeleton rows Coverage reserves, then lets them load. */
async function frameworkSkeletonRows(context: BrowserContext, access: WorkspaceAccess, activeFrameworks: number) {
  const page = await context.newPage();
  await routeHomeBase(page, access);
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  await page.route("**/api/framework-packs", async (route) => {
    await gate;
    return route.fulfill({ json: { access, packs: activePacks(activeFrameworks) } });
  });
  await page.goto("/");
  const coverage = page.getByRole("region", { name: "Coverage", exact: true });
  const skeleton = coverage.locator('[aria-busy="true"][aria-label="Loading active frameworks"]');
  await expect(skeleton).toBeVisible();
  const rows = await skeleton.locator(":scope > :not([role=status])").count();
  release();
  if (activeFrameworks === 0) {
    await expect(coverage.getByText("No active framework")).toBeVisible();
  } else {
    await expect(coverage.getByRole("group", { name: "Readiness", exact: true }).getByRole("link")).toHaveCount(activeFrameworks);
  }
  await page.close();
  return rows;
}

test("reserves as many framework rows as the member last saw, falls back for a damaged value and keeps members apart", async ({ context }) => {
  const daniel = { ...operator, memberId: "daniel-okafor" };
  // With nothing remembered, one row is reserved.
  expect(await frameworkSkeletonRows(context, operator, 3)).toBe(1);
  expect(await frameworkSkeletonRows(context, operator, 3)).toBe(3);
  expect(await frameworkSkeletonRows(context, daniel, 2)).toBe(1);
  expect(await frameworkSkeletonRows(context, daniel, 2)).toBe(2);
  // A device that saw no active framework reserves the empty state's one line.
  const dana = { ...operator, memberId: "dana-reyes" };
  expect(await frameworkSkeletonRows(context, dana, 0)).toBe(1);
  expect(await frameworkSkeletonRows(context, dana, 0)).toBe(1);

  // A damaged stored value is ignored, not read as its leading digits.
  const page = await context.newPage();
  await page.goto("/");
  await page.evaluate(() => {
    for (const key of Object.keys(window.localStorage)) {
      if (key.startsWith("open-compliance.home-framework-rows:")) window.localStorage.setItem(key, "2abc");
    }
  });
  await page.close();
  expect(await frameworkSkeletonRows(context, operator, 3)).toBe(1);
});

test("a compliance manager's GitHub coverage and GitHub schedule share Home's one banner and one Retry", async ({ page }) => {
  // A member who cannot open the GitHub page keeps both GitHub regions on Home; whoever can opens them there.
  const manager: WorkspaceAccess = {
    ...operator,
    presets: ["compliance_manager"],
    capabilities: [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
      { capability: "approval", reach: "workspace" },
      { capability: "test_settings", reach: "workspace" },
    ],
  };
  await routeHomeBase(page, manager);
  let down = true;
  const reads = { coverage: 0, schedule: 0 };
  await page.route("**/api/connectors/github/coverage", (route) => {
    reads.coverage += 1;
    return down
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({
        json: {
          workspaceId: manager.workspaceId, memberId: manager.memberId, configured: false, repository: null,
          scopeStatus: "not_configured", lastVerifiedAt: null, asOf: "2026-12-03T09:00:00Z", coverage: null,
          cadence: null, freshness: "unknown",
        },
      });
  });
  await page.route("**/api/connectors/github/schedule*", (route) => {
    reads.schedule += 1;
    return down
      ? route.fulfill({ status: 503, json: { error: "unavailable" } })
      : route.fulfill({
        json: {
          workspaceId: manager.workspaceId, memberId: manager.memberId, configured: false,
          requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null,
        },
      });
  });
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: manager, events: sixEvents.slice(0, 5), nextBefore: null },
  }));

  await page.goto("/");
  const banner = page.getByRole("alert").filter({ hasText: /\S/ });
  await expect(banner).toHaveCount(1);
  await expect(banner).toContainText("the recorded GitHub coverage");
  await expect(banner).toContainText("the GitHub schedule");
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  for (const name of ["Recorded GitHub coverage", "GitHub schedule"]) {
    const section = page.getByRole("region", { name, exact: true });
    await expect(section.getByRole("alert")).toHaveCount(0);
    await expect(section.getByText("Not available", { exact: true })).toBeVisible();
  }

  down = false;
  const before = { ...reads };
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);
  expect(reads.coverage - before.coverage).toBe(1);
  expect(reads.schedule - before.schedule).toBe(1);
});

test("labels an initial example sign-in as signed in and a subsequent example role switch as switched example role", async ({ page }) => {
  await routeHomeBase(page, operator);
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: {
      access: operator,
      events: [
        {
          ...baseEvent("93", "example_role_switched", "2026-12-03T09:05:00Z", priya, priya.id),
          previousMemberId: null,
          previousMember: null,
        },
        {
          ...baseEvent("92", "example_role_switched", "2026-12-03T09:00:00Z", daniel, daniel.id),
          previousMemberId: priya.id,
          previousMember: priya,
        },
      ],
      nextBefore: null,
    },
  }));

  await page.goto("/");
  const rows = page.getByRole("region", { name: "Recent activity", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("Priya Shah signed in");
  await expect(rows.nth(0)).not.toContainText("switched example role");
  await expect(rows.nth(1)).toContainText("Daniel Okafor switched example role");
});

test("groups consecutive audit requests by actor and engagement before limiting the feed", async ({ page }) => {
  await page.clock.setFixedTime(new Date("2026-12-03T09:30:00Z"));
  await routeHomeBase(page, operator);
  const requests = ["14", "13", "12", "11"].map((auditItemId, index) => ({
    ...baseEvent(String(64 - index), "audit_request_answer_prepared", "2026-12-03T09:28:00Z", priya, priya.id),
    auditEngagementId: "review-1",
    auditEngagementTitle: "SOC 2 change approval review",
    auditItemId,
  }));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events: [...requests, ...sixEvents], nextBefore: null },
  }));
  await page.goto("/");
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  const rows = activity.getByRole("listitem");
  await expect(rows).toHaveCount(5);
  const first = rows.first();
  await expect(first).toContainText("Priya Shah updated 4 audit requests");
  await expect(first).toContainText("2 minutes ago");
  await expect(first.locator("time")).toHaveAttribute("datetime", "2026-12-03T09:28:00Z");
  const link = first.getByRole("link", { name: "SOC 2 change approval review" });
  await expect(link).toHaveAttribute("href", "/audits/engagements?engagement=review-1");
  await link.focus();
  await expect(link).toBeFocused();
  await expect(rows.last()).toContainText("Marco Alvarez");
  // ListRow extends into the region gutters. Its content must fit the row and the viewport.
  expect(await rows.evaluateAll((items) => items.every((item) => {
    const bounds = item.getBoundingClientRect();
    return item.scrollWidth <= item.clientWidth && bounds.left >= 0 && bounds.right <= window.innerWidth;
  }))).toBe(true);
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);
});

test("keeps separate runs for different actors, record IDs and UTC days", async ({ page }) => {
  await routeHomeBase(page, operator);
  const request = (id: string, member = priya, engagement = "review-1", day = "03") => ({
    ...baseEvent(id, "audit_request_answer_prepared", `2026-12-${day}T09:28:00Z`, member, member.id),
    auditEngagementId: engagement,
    auditEngagementTitle: "Change approval review",
    auditItemId: "11",
  });
  const events = [
    request("66"), request("65"),
    request("64", daniel), request("63"), request("62", priya, "review-2"), request("61", priya, "review-2", "02"),
  ];
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events, nextBefore: null },
  }));
  await page.goto("/");
  const activity = page.getByRole("region", { name: "Recent activity", exact: true });
  const rows = activity.getByRole("listitem");
  await expect(rows).toHaveCount(5);
  await expect(rows.first()).toContainText("Priya Shah updated one audit request twice");
  await expect(rows.nth(1)).toContainText("Daniel Okafor");
  await expect(rows.nth(2)).toContainText("Priya Shah");
  await expect(activity.getByRole("list")).toHaveCount(2);
});

test("keeps distinct policy actions separate and identifies a departed actor before each action", async ({ page }) => {
  await routeHomeBase(page, operator);
  const former = person(priya.id, priya.displayName, false);
  const policy = { policyId: "42", policyTitle: "Access control policy" };
  const events = [
    { ...baseEvent("93", "policy_revision_published", "2026-12-03T09:20:00Z", former, former.id), ...policy, policyRevision: 4 },
    { ...baseEvent("92", "policy_revision_reviewed", "2026-12-03T09:15:00Z", former, former.id), ...policy, policyRevision: 4 },
    { ...baseEvent("91", "policy_revision_recorded", "2026-12-03T09:10:00Z", former, former.id), ...policy, policyRevision: 3 },
  ];
  await page.route("**/api/workspace/activity*", (route) => route.fulfill({
    json: { access: operator, events, nextBefore: null },
  }));
  await page.goto("/");
  const rows = page.getByRole("region", { name: "Recent activity", exact: true }).getByRole("listitem");
  await expect(rows).toHaveCount(3);
  for (const [index, action] of ["published", "reviewed", "recorded a draft of"].entries()) {
    const row = rows.nth(index);
    await expect(row).toContainText(`Priya Shah (left the workspace) ${action}`);
    await expect(row).not.toContainText("Left the workspace");
    await expect(row.getByRole("link")).toHaveAttribute("href", "/policies/42");
    await expect(row.locator("time")).toHaveAttribute("datetime", events[index]!.recordedAt);
  }
});
