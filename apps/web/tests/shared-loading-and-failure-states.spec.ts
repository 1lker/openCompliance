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

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void;
  const promise = new Promise<void>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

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

test("EvidenceAccess shows a skeleton while sign-in options load and recovers via PageFailure Retry", async ({ page }) => {
  const authRequested = deferred();
  const authRelease = deferred();
  let authAttempts = 0;

  await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", async (route) => {
    authAttempts += 1;
    if (authAttempts === 1) {
      authRequested.resolve();
      await authRelease.promise;
      return route.fulfill({ status: 500, json: { error: "internal_error" } }).catch(() => undefined);
    }
    return route.fulfill({ json: { oidc: false } });
  });

  try {
    await page.goto("/", { waitUntil: "domcontentloaded" });
    await authRequested.promise;

    const main = page.getByRole("main");
    await expect(main.getByRole("status", { name: "Loading sign-in options" })).toBeAttached();
    await expect(main.locator('[aria-busy="true"]').first()).toBeVisible();
    await expect(main.getByRole("progressbar")).toHaveCount(0);

    authRelease.resolve();

    const alert = main.getByRole("alert").filter({ hasText: /Could not load sign-in options/i });
    await expect(alert).toBeVisible();
    const retry = main.getByRole("button", { name: "Retry" });
    await expect(retry).toBeVisible();

    await retry.click();
    await expect(alert).toHaveCount(0);
    await expect(main.getByLabel("Access code")).toBeVisible();
    expect(authAttempts).toBe(2);
  } finally {
    authRelease.resolve();
  }
});

test("InviteReviewerDrawer shows a skeleton while loading reviewers and recovers via Retry", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);

  const membersRequested = deferred();
  const membersRelease = deferred();
  let memberAttempts = 0;

  await page.route("**/api/members*", async (route) => {
    memberAttempts += 1;
    if (memberAttempts === 1) {
      membersRequested.resolve();
      await membersRelease.promise;
      return route.fulfill({ status: 500, json: { error: "internal_error" } }).catch(() => undefined);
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

  try {
    await page.goto("/?view=engagements&engagement=eng-1");
    await page.locator("#engagement-detail").getByRole("button", { name: "Invite reviewer" }).click();

    const drawer = page.getByRole("dialog", { name: "Invite reviewer" });
    await expect(drawer).toBeVisible();
    await membersRequested.promise;

    await expect(drawer.getByRole("status", { name: "Loading reviewers" })).toBeAttached();
    await expect(drawer.locator('[aria-busy="true"]').first()).toBeVisible();
    await expect(drawer.getByRole("progressbar")).toHaveCount(0);

    membersRelease.resolve();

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
  } finally {
    membersRelease.resolve();
  }
});

test("PolicyRosterPicker loads with a skeleton, hides competing Load older on page failure, and retries only the failed cursor", async ({ page }) => {
  const world = northwindWorld();
  await mockOperatorWorld(page, world);

  const firstRequested = deferred();
  const firstRelease = deferred();
  const requestedBeforeCursors: Array<string | null> = [];
  let olderAttempts = 0;

  const pageOnePolicy = publishedPolicy("50", "Access control policy");
  const pageTwoPolicy = publishedPolicy("49", "Change management policy");

  await page.route(/\/api\/program\/policies(?:\?|$)/, async (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    requestedBeforeCursors.push(before);
    if (before === null) {
      firstRequested.resolve();
      await firstRelease.promise;
      return route.fulfill({
        json: { access: operator, policies: [pageOnePolicy], nextBefore: "50" },
      }).catch(() => undefined);
    }
    olderAttempts += 1;
    if (olderAttempts === 1) {
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: { access: operator, policies: [pageTwoPolicy], nextBefore: null },
    });
  });

  try {
    await page.goto("/?view=engagements");
    await page.getByRole("button", { name: "New engagement" }).click();

    const drawer = page.getByRole("dialog", { name: "Create audit engagement" });
    await expect(drawer).toBeVisible();
    await drawer.getByRole("button", { name: "Browse policy versions and rosters" }).click();
    await firstRequested.promise;

    await expect(drawer.getByRole("status", { name: "Loading published policies" })).toBeAttached();
    await expect(drawer.locator('[aria-busy="true"]').first()).toBeVisible();
    await expect(drawer.getByRole("progressbar")).toHaveCount(0);

    firstRelease.resolve();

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
  } finally {
    firstRelease.resolve();
  }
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
