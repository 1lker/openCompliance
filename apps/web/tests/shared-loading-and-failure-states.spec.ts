import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { memberRow, mockOperatorWorld, northwindWorld, operator } from "./support/auditTeamMocks";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type PolicySummary = components["schemas"]["PolicySummary"];
type Assignment = components["schemas"]["PolicyAcknowledgementAssignment"];

const participant: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marco-alvarez",
  role: "participant",
};

const ilker = person(operator.memberId, "Ilker Yoru");
const marco = person(participant.memberId, "Marco Alvarez");
const digest = `sha256:${"a".repeat(64)}`;

function publishedPolicy(id: string, title: string): PolicySummary {
  return {
    id,
    title,
    currentRevision: 1,
    currentState: "in_force",
    latestPublishedRevision: 1,
    lastPublishedAt: "2026-11-02T09:12:21Z",
    createdAt: "2026-11-02T08:31:12Z",
    createdByMemberId: operator.memberId,
    createdBy: ilker,
    ownerMemberId: operator.memberId,
    owner: ilker,
    reviewIntervalMonths: 12,
    inForceRevision: 1,
    effectiveFrom: "2026-11-02",
    nextReviewOn: "2027-11-02",
    reviewDue: false,
    retiredAt: null,
  };
}

function assignedPolicy(id: string, policyId: string, title: string): Assignment {
  return {
    id,
    policyId,
    revision: 1,
    title,
    publishedAt: "2026-12-02T18:00:00Z",
    recipientMemberId: participant.memberId,
    recipient: marco,
    assignedAt: "2026-12-03T02:00:00Z",
    active: true,
    acknowledgedAt: null,
    dueOn: "2026-12-17",
    revisionDigest: digest,
    roundNumber: 1,
    state: "pending",
  };
}

test("EvidenceAccess recovers via PageFailure Retry after sign-in options fail", async ({ page }) => {
  let authAttempts = 0;

  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => {
    authAttempts += 1;
    if (authAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({ json: { oidc: false } });
  });

  await page.goto("/", { waitUntil: "domcontentloaded" });
  const main = page.getByRole("main");

  const alert = main.getByRole("alert").filter({ hasText: /Could not load sign-in options/i });
  await expect(alert).toBeVisible();
  const retry = main.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();

  await retry.click();
  await expect(alert).toHaveCount(0);
  await expect(main.getByLabel("Access code")).toBeVisible();
  expect(authAttempts).toBe(2);
});

test("InviteReviewerDrawer recovers via Retry after reviewer load fails", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);

  let memberAttempts = 0;

  await page.route("**/api/members*", (route) => {
    memberAttempts += 1;
    if (memberAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        signInMethod: "accessCode",
        nextAfter: null,
        members: [
          memberRow(operator.memberId, "Ilker Yoru", "ilker@northwind.example", "operator"),
          memberRow("daniel-okafor", "Daniel Okafor", "daniel.okafor@halden.example", "reviewer"),
        ],
      },
    });
  });

  await page.goto("/?view=engagements&engagement=eng-1&section=team");
  await page.locator("#engagement-detail").getByRole("button", { name: "Invite reviewer" }).click();

  const drawer = page.getByRole("dialog", { name: "Invite reviewer" });
  await expect(drawer).toBeVisible();

  const drawerAlert = drawer.getByRole("alert").filter({ hasText: /Reviewers could not be loaded/i });
  await expect(drawerAlert).toBeVisible();
  const retry = drawer.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();

  await retry.click();
  await expect(drawerAlert).toHaveCount(0);
  await expect(drawer.getByRole("radio", { name: "Existing reviewer" })).toBeVisible();
  await drawer.getByRole("combobox", { name: /Reviewer/ }).click();
  await expect(page.getByRole("option", { name: /Daniel Okafor/ })).toBeVisible();
  expect(memberAttempts).toBe(2);
});

test("PolicyRosterPicker hides competing Load older on page failure and retries only the failed cursor", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);

  const requestedBeforeCursors: Array<string | null> = [];
  let olderAttempts = 0;

  const pageOnePolicy = publishedPolicy("50", "Access control policy");
  const pageTwoPolicy = publishedPolicy("49", "Change management policy");

  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    requestedBeforeCursors.push(before);
    if (before === null) {
      return route.fulfill({
        json: { access: operator, policies: [pageOnePolicy], nextBefore: "50" },
      });
    }
    olderAttempts += 1;
    if (olderAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: { access: operator, policies: [pageTwoPolicy], nextBefore: null },
    });
  });

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement" }).click();

  const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("button", { name: "Browse policy versions and rosters" }).click();

  const loadOlder = drawer.getByRole("button", { name: "Load older policies" });
  await expect(loadOlder).toBeVisible();
  await loadOlder.click();

  const drawerAlert = drawer.getByRole("alert").filter({ hasText: /Could not load published policies/i });
  await expect(drawerAlert).toBeVisible();
  const retry = drawer.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  // Competing Load older button hides while the failure banner offers Retry.
  await expect(drawer.getByRole("button", { name: "Load older policies" })).toHaveCount(0);

  await retry.click();
  await expect(drawerAlert).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Load older policies" })).toHaveCount(0);

  await drawer.getByRole("combobox", { name: /^Policy/ }).click();
  await expect(page.getByRole("option", { name: pageOnePolicy.title, exact: true })).toBeVisible();
  await expect(page.getByRole("option", { name: pageTwoPolicy.title, exact: true })).toBeVisible();
  expect(requestedBeforeCursors).toEqual([null, "50", "50"]);
});

test("AssignedPolicies hides duplicate Retry on older-page failure and recovers via PageFailure Retry", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: participant }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  const firstItem = assignedPolicy("37", "50", "Production custody policy");
  const secondItem = assignedPolicy("36", "49", "Incident response policy");
  let olderAttempts = 0;

  await page.route(/\/api\/policy-acknowledgements(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === null) {
      return route.fulfill({
        json: { access: participant, assignments: [firstItem], nextBefore: "37" },
      });
    }
    olderAttempts += 1;
    if (olderAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: { access: participant, assignments: [secondItem], nextBefore: null },
    });
  });

  await page.goto("/assigned-policies");
  const main = page.getByRole("main");
  await expect(main.getByRole("button", { name: firstItem.title, exact: true })).toBeVisible();

  const loadOlder = main.getByRole("button", { name: "Load older assignments" });
  await expect(loadOlder).toBeVisible();
  await loadOlder.click();

  const alert = main.getByRole("alert").filter({ hasText: /Could not load older assignments/i });
  await expect(alert).toBeVisible();
  const retry = main.getByRole("button", { name: "Retry" });
  // Exactly one Retry button exists (inside PageFailure); no duplicate Retry or Load older button below.
  await expect(retry).toHaveCount(1);
  await expect(retry).toBeVisible();
  await expect(main.getByRole("button", { name: "Load older assignments" })).toHaveCount(0);
  await expect(main.getByRole("button", { name: firstItem.title, exact: true })).toBeVisible();

  await retry.click();
  await expect(alert).toHaveCount(0);
  await expect(main.getByRole("button", { name: firstItem.title, exact: true })).toBeVisible();
  await expect(main.getByRole("button", { name: secondItem.title, exact: true })).toBeVisible();
  expect(olderAttempts).toBe(2);
});

test("OverviewRemediationSection renders PageFailure with Retry on scheduled-runs load failure and recovers on Retry", async ({ page }) => {
  let failSchedule = true;
  let scheduleReadsAfterFlip = 0;

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      access: operator,
      total: 1,
      passed: 0,
      failed: 1,
      insufficientEvidence: 0,
      tenantCount: 0,
      repositoryCount: 1,
      latestCheckedAt: "2026-12-07T14:05:00Z",
      recentChecks: [
        {
          id: "check-45",
          title: "Service change approval",
          repository: "northwind/billing-api",
          checkedAt: "2026-12-07T14:05:00Z",
          status: "failed",
        },
      ],
    },
  }));
  await page.route(/\/api\/remediations\/github(?:\?|$)/, (route) => route.fulfill({
    json: {
      workspaceId: operator.workspaceId,
      memberId: operator.memberId,
      tasks: [],
      nextBefore: null,
    },
  }));
  await page.route(/\/api\/connectors\/github\/schedule(?:\?|$)/, (route) => {
    if (failSchedule) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    scheduleReadsAfterFlip += 1;
    return route.fulfill({
      json: {
        configured: true,
        requiresScopeRefresh: false,
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        nextBefore: null,
        runs: [
          {
            id: "run-902",
            dueAt: "2026-12-07T14:00:00Z",
            observedAt: "2026-12-07T14:05:00Z",
            windowFrom: "2026-12-06T14:00:00Z",
            windowUntil: "2026-12-07T14:00:00Z",
            ruleVersion: "github.change-approval@1",
            complete: true,
            result: "failed",
            reason: null,
            sourceScope: { installationId: "inst-1", repositoryId: "repo-1" },
            checkIds: ["check-45"],
            checks: [
              {
                id: "check-45",
                title: "Service change approval",
                repository: "northwind/billing-api",
                checkedAt: "2026-12-07T14:05:00Z",
                status: "failed",
              },
            ],
          },
        ],
      },
    });
  });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: memberPage(operator, [[operator.memberId, "Ilker Yoru"]]),
  }));

  await page.goto("/");
  const region = page.getByRole("region", { name: "GitHub remediations" });
  await expect(region).toBeVisible();
  await region.getByRole("button", { name: "Assign failed run" }).click();

  const alert = region.getByRole("alert").filter({ hasText: /Could not load scheduled runs/i });
  await expect(alert).toBeVisible();
  const retry = region.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();

  failSchedule = false;
  await retry.click();

  await expect(alert).toHaveCount(0);
  await expect(region.getByRole("form", { name: "Assign failed scheduled run" })).toBeVisible();
  expect(scheduleReadsAfterFlip).toBeGreaterThanOrEqual(1);
});

test("OverviewAssignPanel shows one PageFailure refresh banner without stacking when refreshing cached runs fails, and Retry recovers", async ({ page }) => {
  let failSchedule = false;
  let remediationReads = 0;
  let scheduleReads = 0;

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({
    json: {
      access: operator,
      total: 1,
      passed: 0,
      failed: 1,
      insufficientEvidence: 0,
      tenantCount: 0,
      repositoryCount: 1,
      latestCheckedAt: "2026-12-07T14:05:00Z",
      recentChecks: [
        {
          id: "check-45",
          title: "Service change approval",
          repository: "northwind/billing-api",
          checkedAt: "2026-12-07T14:05:00Z",
          status: "failed",
        },
      ],
    },
  }));
  await page.route(/\/api\/remediations\/github(?:\?|$)/, (route) => {
    remediationReads += 1;
    return route.fulfill({
      json: {
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        tasks: [],
        nextBefore: null,
      },
    });
  });
  await page.route(/\/api\/connectors\/github\/schedule(?:\?|$)/, (route) => {
    scheduleReads += 1;
    if (failSchedule) {
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    }
    return route.fulfill({
      json: {
        configured: true,
        requiresScopeRefresh: false,
        workspaceId: operator.workspaceId,
        memberId: operator.memberId,
        nextBefore: null,
        runs: [
          {
            id: "run-902",
            dueAt: "2026-12-07T14:00:00Z",
            observedAt: "2026-12-07T14:05:00Z",
            windowFrom: "2026-12-06T14:00:00Z",
            windowUntil: "2026-12-07T14:00:00Z",
            ruleVersion: "github.change-approval@1",
            complete: true,
            result: "failed",
            reason: null,
            sourceScope: { installationId: "inst-1", repositoryId: "repo-1" },
            checkIds: ["check-45"],
            checks: [
              {
                id: "check-45",
                title: "Service change approval",
                repository: "northwind/billing-api",
                checkedAt: "2026-12-07T14:05:00Z",
                status: "failed",
              },
            ],
          },
        ],
      },
    });
  });
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: memberPage(operator, [[operator.memberId, "Ilker Yoru"]]),
  }));

  await page.goto("/");
  const region = page.getByRole("region", { name: "GitHub remediations" });
  await region.getByRole("button", { name: "Assign failed run" }).click();
  await expect(region.getByRole("form", { name: "Assign failed scheduled run" })).toBeVisible();

  // Fail a refresh while cached assignable failures exist: only ONE failure banner appears, with Retry.
  failSchedule = true;
  await region.getByRole("button", { name: "Refresh", exact: true }).click();
  await expect(region.getByRole("alert")).toHaveCount(1);
  await expect(region.locator(".astryx-banner")).toHaveCount(1);
  await expect(region.getByRole("alert")).toContainText(/Scheduled run list not refreshed/i);
  await expect(region.getByRole("form", { name: "Assign failed scheduled run" })).toBeVisible();
  const retry = region.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toHaveCount(1);

  const remediationReadsBeforeRetry = remediationReads;
  const scheduleReadsBeforeRetry = scheduleReads;
  failSchedule = false;
  await retry.click();

  await expect(region.getByRole("alert")).toHaveCount(0);
  await expect(region.locator(".astryx-banner")).toHaveCount(0);
  expect(scheduleReads).toBe(scheduleReadsBeforeRetry + 1);
  expect(remediationReads).toBe(remediationReadsBeforeRetry);
});

test("ProcessingActivityLinksPicker renders PageFailure kind denied when linked register choices are out of scope", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/processing-activities(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      summary: {
        totalActive: 0,
        controllerCount: 0,
        processorCount: 0,
        withoutLegalBasis: 0,
        withoutRetention: 0,
        overdueReview: 0,
        dueSoonReview: 0,
        neverReviewed: 0,
        dpiaRequiredPending: 0,
        dpiaCompleted: 0,
        allActiveReviewedWithinInterval: false,
      },
      activities: [],
      nextBefore: null,
    },
  }));
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: memberPage(operator, [[operator.memberId, "Ilker Yoru"]]),
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, controls: [], nextBefore: null },
  }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, entries: [], nextBefore: null },
  }));
  // Vendors returns 404 (scope failure), driving ProcessorVendorsPicker into outOfScope -> PageFailure kind="denied".
  await page.route(/\/api\/vendors(?:\?|$)/, (route) => route.fulfill({
    status: 404,
    json: { error: "not_found" },
  }));

  await page.goto("/processing-activities");
  await expect(page.getByRole("heading", { name: "Privacy", level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "New processing activity", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "New processing activity" });
  await expect(drawer).toBeVisible();

  const statusNotice = drawer.getByRole("status").filter({ hasText: /The vendors cannot be read/i });
  await expect(statusNotice).toBeVisible();
  await expect(statusNotice).toContainText(/Reload the page/i);
  await expect(statusNotice.getByRole("button")).toHaveCount(0);
});

test("InternalAuditsSection renders PageFailure kind denied with administrator access guidance when unavailable", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/governance/cadence", (route) => route.fulfill({
    json: {
      access: operator,
      cadence: {
        internalAudit: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
        managementReview: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
        effectivenessCheckDays: null,
        dueSoonDays: 30,
        asOf: "2026-12-06",
        updatedAt: null,
        updatedBy: null,
      },
    },
  }));
  await page.route(/\/api\/internal-audits(?:\?|$)/, (route) => route.fulfill({
    status: 404,
    json: { error: "not_found" },
  }));

  await page.goto("/internal-audits");
  const alert = page.getByRole("main").getByRole("alert").filter({ hasText: /Internal audits are not available/i });
  await expect(alert).toBeVisible();
  await expect(alert).toContainText(/Ask an administrator of this workspace for access/i);
});

test("RetireScopeDialog shows PageFailure with Retry on open-work load failure, retries only open work, and keeps typed date and reason", async ({ page }) => {
  let openWorkAttempts = 0;
  let detailReads = 0;
  let revisionReads = 0;
  let listReads = 0;
  let retireWrites = 0;

  const entry = {
    id: "22",
    kind: "environment",
    name: "EU production",
    description: "Production region handling customer workloads.",
    status: "active",
    inScopeFrom: "2026-01-01",
    retiredOn: null,
    latestPeriodId: "7",
    linkedControls: 2,
    linkedRisks: 1,
    revision: 1,
    createdAt: "2026-01-01T08:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: ilker,
    revisedAt: "2026-01-01T08:00:00Z",
    revisedByMemberId: operator.memberId,
    revisedBy: ilker,
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => {
    listReads += 1;
    return route.fulfill({ json: { access: operator, entries: [entry], nextBefore: null } });
  });
  await page.route("**/api/program/scope/22", (route) => {
    detailReads += 1;
    return route.fulfill({
      json: {
        access: operator,
        entry,
        periods: [
          {
            id: "7",
            inScopeFrom: "2026-01-01",
            enteredAt: "2026-01-01T08:00:00Z",
            enteredByMemberId: operator.memberId,
            entryReason: null,
            retiredOn: null,
            retiredAt: null,
            retiredByMemberId: null,
            retirementReason: null,
          },
        ],
      },
    });
  });
  await page.route("**/api/program/scope/22/revisions", (route) => {
    revisionReads += 1;
    return route.fulfill({
      json: {
        access: operator,
        revisions: [
          {
            revision: 1,
            name: entry.name,
            description: entry.description,
            revisedAt: entry.createdAt,
            revisedByMemberId: operator.memberId,
          },
        ],
        nextBefore: null,
      },
    });
  });
  await page.route("**/api/program/scope/22/open-work", (route) => {
    openWorkAttempts += 1;
    if (openWorkAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        openEvidenceRequests: 1,
        evidenceRequests: [
          {
            id: "5",
            controlId: "12",
            controlTitle: "Approve production releases",
            assigneeMemberId: operator.memberId,
            prompt: "Send the deployment approvals.",
            dueOn: "2026-12-20",
          },
        ],
      },
    });
  });
  await page.route("**/api/program/scope/22/retirement", (route) => {
    retireWrites += 1;
    return route.fulfill({ status: 201, json: { access: operator, entry } });
  });

  await page.goto("/program-scope");
  await page.getByRole("table", { name: "Scope entries" }).getByRole("link", { name: entry.name }).click();
  const peek = page.getByRole("dialog", { name: entry.name });
  await expect(peek).toBeVisible();
  await peek.getByRole("button", { name: `More actions for ${entry.name}` }).click();
  await page.getByRole("menuitem", { name: /Retire entry/ }).click();

  const dialog = page.getByRole("dialog", { name: `Retire ${entry.name}?` });
  await expect(dialog).toBeVisible();

  const openWorkAlert = dialog.getByRole("alert").filter({ hasText: /Could not load open evidence requests/i });
  await expect(openWorkAlert).toBeVisible();
  const retry = dialog.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();

  // Type a retirement date and reason before retrying open work.
  const dateField = dialog.getByLabel(/First day out of scope/);
  const reasonField = dialog.getByRole("textbox", { name: /^Reason/ });
  await dateField.fill("2027-01-15");
  await reasonField.fill("Decommissioned legacy EU region.");

  const listReadsBefore = listReads;
  const detailReadsBefore = detailReads;
  const revisionReadsBefore = revisionReads;

  await retry.click();

  await expect(openWorkAlert).toHaveCount(0);
  await expect(dialog.getByRole("list", { name: "Open evidence requests" })).toContainText("Approve production releases");
  // Retry re-read ONLY open work and kept the typed values without submitting retirement.
  expect(openWorkAttempts).toBe(2);
  expect(listReads).toBe(listReadsBefore);
  expect(detailReads).toBe(detailReadsBefore);
  expect(revisionReads).toBe(revisionReadsBefore);
  expect(retireWrites).toBe(0);
  await expect(dateField).toHaveValue("15 Jan 2027");
  await expect(reasonField).toHaveValue("Decommissioned legacy EU region.");
});
