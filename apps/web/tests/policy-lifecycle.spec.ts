import { createHash } from "node:crypto";
import { expect, test, type Locator } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup } from "../src/my-work/transport";
import type {
  PolicyDistributionOverview,
  PolicyDistributionRoundDetail,
} from "../src/policy-acknowledgements/transport";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";
import { notifications } from "./support/toast";
import {
  defaultPolicyHistoryDates,
  effectiveDateForServer,
  validatePolicyDecisionDates,
} from "../src/policies/dateHelpers";

type Schemas = components["schemas"];
type Policy = Schemas["PolicySummary"];
type Revision = Schemas["PolicyRevision"];
type Assignment = Schemas["PolicyAcknowledgementAssignment"];

const WORKSPACE_ID = "northwind";
const admin: WorkspaceAccess = { workspaceId: WORKSPACE_ID, memberId: "marcus-lee", role: "operator" };
const assignee: WorkspaceAccess = { workspaceId: WORKSPACE_ID, memberId: "priya-shah", role: "operator" };

const POLICY_ID = "49";
const POLICY_TITLE = "Deployment access policy";
const POLICY_CONTENT = "Production changes require independent approval and annual policy review.";
const REVISION_DIGEST = `sha256:${createHash("sha256")
  .update("oc-policy-acknowledgement-v1\0")
  .update(`[${JSON.stringify(WORKSPACE_ID)},${POLICY_ID},1,${JSON.stringify(POLICY_TITLE)},${JSON.stringify(POLICY_CONTENT)}]`)
  .digest("hex")}`;

const emptyWorkGroup: WorkGroup = { total: 0, items: [], nextCursor: null };

function baseRevision(): Revision {
  return {
    policyId: POLICY_ID,
    revision: 1,
    title: POLICY_TITLE,
    state: "in_force",
    change: null,
    content: POLICY_CONTENT,
    createdAt: "2026-01-10T08:00:00Z",
    createdByMemberId: "dana-okafor",
    createdBy: person("dana-okafor", "Dana Okafor"),
    submission: {
      submittedAt: "2026-01-10T08:15:00Z",
      submittedByMemberId: "dana-okafor",
      submittedBy: person("dana-okafor", "Dana Okafor"),
    },
    review: {
      decision: "approved",
      reason: "Approved for production operations.",
      reviewedAt: "2026-01-10T09:00:00Z",
      reviewedByMemberId: admin.memberId,
      reviewedBy: person(admin.memberId, "Marcus Lee"),
      singleOperator: false,
    },
    publication: {
      publishedAt: "2026-01-10T09:00:00Z",
      publishedByMemberId: admin.memberId,
      publishedBy: person(admin.memberId, "Marcus Lee"),
      effectiveFrom: "2026-01-10",
      nextReviewOn: null,
      supersedesRevision: null,
      approvalRecorded: true,
    },
  };
}

function basePolicy(): Policy {
  return {
    id: POLICY_ID,
    title: POLICY_TITLE,
    currentRevision: 1,
    currentState: "in_force",
    latestPublishedRevision: 1,
    lastPublishedAt: "2026-01-10T09:00:00Z",
    createdAt: "2026-01-10T08:00:00Z",
    createdByMemberId: "dana-okafor",
    createdBy: person("dana-okafor", "Dana Okafor"),
    ownerMemberId: "dana-okafor",
    owner: person("dana-okafor", "Dana Okafor"),
    reviewIntervalMonths: null,
    inForceRevision: 1,
    effectiveFrom: "2026-01-10",
    nextReviewOn: null,
    reviewDue: false,
    retiredAt: null,
  };
}

test("changing review interval and marking an in-force policy reviewed persist across reload without clobbering owner", async ({ page }) => {
  let policy = basePolicy();
  const revision = baseRevision();
  const governanceBodies: Array<Record<string, unknown>> = [];
  const reviewBodies: Array<Record<string, unknown>> = [];

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: admin }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({
      json: memberPage(admin, [
        ["marcus-lee", "Marcus Lee"],
        ["dana-okafor", "Dana Okafor"],
        ["priya-shah", "Priya Shah"],
      ]),
    }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
    route.fulfill({
      json: {
        access: admin,
        policy,
        currentRevision: revision,
        lastPublishedRevision: revision,
        inForceRevision: revision,
      },
    }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/controls(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: admin, links: [], nextBefore: null } }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/revisions/\\d+/acknowledgements`), (route) =>
    route.fulfill({ json: { access: admin, assignments: [], nextBefore: null } }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution(?:\\?|$)`), (route) =>
    route.fulfill({
      json: {
        access: admin,
        policyId: POLICY_ID,
        inForceRevision: 1,
        settings: { dueDays: 14, renewalIntervalMonths: null, updatedAt: null, updatedByMemberId: null, updatedBy: null },
        audienceRules: { groups: [], people: [] },
        rounds: [],
        nextBefore: null,
        latestOpenRoundId: null,
        latestOpenCounts: null,
        renewalDueOn: null,
        legacyAssignmentsCount: 0,
        legacyAcknowledgedCount: 0,
      } satisfies PolicyDistributionOverview,
    }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/governance`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    governanceBodies.push(body);
    const months = (body.reviewIntervalMonths ?? null) as number | null;
    policy = {
      ...policy,
      reviewIntervalMonths: months,
      nextReviewOn: months === 6 ? "2026-07-10" : null,
      reviewDue: false,
    };
    return route.fulfill({ status: 200, json: { access: admin, policy } });
  });
  await page.route(`**/api/program/policies/${POLICY_ID}/periodic-reviews`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    reviewBodies.push(body);
    policy = {
      ...policy,
      nextReviewOn: "2027-06-12",
      reviewDue: false,
    };
    return route.fulfill({ status: 201, json: { access: admin, policy } });
  });

  await page.goto(`/policies/${POLICY_ID}`);
  await expect(page.getByRole("heading", { name: POLICY_TITLE, level: 1 })).toBeVisible();
  const facts = page.getByRole("region", { name: "Policy facts" });
  await expect(facts).toContainText("Dana Okafor");
  await expect(facts).toContainText("No review date");

  // Open the header MoreMenu and assert both governance actions are offered (fails cleanly on main without waiting for a timeout).
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  const menu = page.getByRole("menu");
  await expect(menu).toBeVisible();
  const menuLabels = await menu.getByRole("menuitem").allTextContents();
  expect(menuLabels).toContain("Change review interval");
  expect(menuLabels).toContain("Mark reviewed");

  // 1. Change review interval to 6 months via the single-field dialog.
  await menu.getByRole("menuitem", { name: "Change review interval", exact: true }).click();
  const intervalDialog = page.getByRole("dialog", { name: "Change review interval" });
  await expect(intervalDialog).toBeVisible();
  await intervalDialog.getByRole("spinbutton", { name: /^Review interval/ }).fill("6");
  await intervalDialog.getByRole("button", { name: "Save interval", exact: true }).click();
  await expect(intervalDialog).toBeHidden();

  expect(governanceBodies).toHaveLength(1);
  expect(governanceBodies[0]).toMatchObject({ reviewIntervalMonths: 6 });
  expect(governanceBodies[0]).not.toHaveProperty("ownerMemberId");
  await expect(facts).toContainText("10 Jul 2026");
  await expect(facts).toContainText("every 6 months");
  await expect(facts).toContainText("Dana Okafor");
  await expect(facts).not.toContainText("No review date");
  // The revision in force takes its effective date and next review from the facts strip only.
  await expect(page.getByRole("region", { name: "Sign-off" }).getByRole("term")
    .filter({ hasText: /^(Effective from|Next review)$/ })).toHaveCount(0);

  // 2. Record a periodic review; the server computes the next review date from the interval.
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Mark reviewed", exact: true }).click();
  const reviewDialog = page.getByRole("dialog", { name: "Mark policy reviewed" });
  await expect(reviewDialog).toBeVisible();
  await reviewDialog.getByRole("textbox", { name: /^Review note/ }).fill("Confirmed deployment approval rules remain current.");
  await reviewDialog.getByRole("button", { name: "Mark reviewed", exact: true }).click();
  await expect(reviewDialog).toBeHidden();

  expect(reviewBodies).toHaveLength(1);
  expect(reviewBodies[0]).toMatchObject({
    expectedRevision: 1,
    note: "Confirmed deployment approval rules remain current.",
  });
  expect(reviewBodies[0]).not.toHaveProperty("nextReviewOn");
  await expect(facts).toContainText("12 Jun 2027");
  await expect(facts).toContainText("every 6 months");
  await expect(facts).not.toContainText("No review date");

  // 3. Reload the page and verify both the review interval and computed Next review date persist.
  await page.reload();
  await expect(page.getByRole("heading", { name: POLICY_TITLE, level: 1 })).toBeVisible();
  await expect(facts).toContainText("12 Jun 2027");
  await expect(facts).toContainText("every 6 months");
  await expect(facts).toContainText("Dana Okafor");
});

test("assigning an operator to an in-force policy lets the operator acknowledge from My work via /assigned-policies and updates the admin round", async ({ page }) => {
  let activeActor: WorkspaceAccess = admin;
  const policy = basePolicy();
  const revision = baseRevision();
  const assignmentId = "77";
  const roundId = "801";
  let issued = false;
  let acknowledgedAt: string | null = null;
  const issuedPayloads: Array<Record<string, unknown>> = [];
  const ackPayloads: Array<Record<string, unknown>> = [];

  const priyaDirectory = {
    id: "501",
    memberId: assignee.memberId,
    memberRole: "operator" as const,
    externalRef: null,
    displayName: "Priya Shah",
    email: "priya@northwind.example",
    department: "Security",
    active: true,
    joinedOn: "2025-01-10",
    leftOn: null,
    leftAt: null,
    groups: [],
    activeWorkspaceExclusion: null,
  };

  function currentAssignment(): Assignment {
    return {
      id: assignmentId,
      policyId: POLICY_ID,
      revision: 1,
      title: POLICY_TITLE,
      publishedAt: revision.publication!.publishedAt,
      recipientMemberId: assignee.memberId,
      recipient: person(assignee.memberId, "Priya Shah"),
      assignedAt: "2026-12-12T08:00:00Z",
      active: true,
      acknowledgedAt,
      dueOn: "2026-12-26",
      revisionDigest: REVISION_DIGEST,
      roundNumber: 1,
      state: acknowledgedAt ? "acknowledged" : "pending",
    };
  }

  function currentRoundDetail(): PolicyDistributionRoundDetail {
    const counts = acknowledgedAt
      ? { total: 1, requiredTotal: 1, acknowledged: 1, pending: 0, overdue: 0, excluded: 0, notRequired: 0 }
      : { total: 1, requiredTotal: 1, acknowledged: 0, pending: 1, overdue: 0, excluded: 0, notRequired: 0 };
    return {
      access: admin,
      policyId: POLICY_ID,
      policyTitle: POLICY_TITLE,
      round: {
        id: roundId,
        policyId: POLICY_ID,
        revision: 1,
        roundNumber: 1,
        trigger: "initial",
        revisionDigest: REVISION_DIGEST,
        dueDays: 14,
        dueOn: "2026-12-26",
        nextRenewalOn: null,
        issuedAt: "2026-12-12T08:00:00Z",
        issuedByMemberId: admin.memberId,
        issuedBy: person(admin.memberId, "Marcus Lee"),
        closedAt: null,
        renewalDue: false,
        counts,
      },
      counts,
      recipients: [
        {
          id: "901",
          personId: priyaDirectory.id,
          memberId: assignee.memberId,
          displayName: priyaDirectory.displayName,
          email: priyaDirectory.email,
          sourceKind: "direct",
          sourceGroupId: null,
          sourceGroupName: null,
          addedAt: "2026-12-12T08:00:00Z",
          addedReason: "initial_snapshot",
          dueOn: "2026-12-26",
          assignmentId,
          state: acknowledgedAt ? "acknowledged" : "pending",
          acknowledgedAt,
          acknowledgedRevisionDigest: acknowledgedAt ? REVISION_DIGEST : null,
          closedReason: null,
          closedAt: null,
          lastRemindedAt: null,
          reminderCount: 0,
        },
      ],
      nextBefore: null,
      snapshotHistory: [],
      nextHistoryBefore: null,
      snapshotHistoryTotal: 0,
    };
  }

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: activeActor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
    route.fulfill({
      json: {
        access: activeActor,
        policy,
        currentRevision: revision,
        lastPublishedRevision: revision,
        inForceRevision: revision,
      },
    }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/controls(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: activeActor, links: [], nextBefore: null } }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/revisions/\\d+/acknowledgements`), (route) =>
    route.fulfill({ json: { access: activeActor, assignments: issued ? [currentAssignment()] : [], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: activeActor, groups: [], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policy-audience\/people(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: activeActor, people: [priyaDirectory], nextBefore: null } }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution(?:\\?|$)`), (route) => {
    const detail = issued ? currentRoundDetail() : null;
    return route.fulfill({
      json: {
        access: activeActor,
        policyId: POLICY_ID,
        inForceRevision: 1,
        settings: { dueDays: 14, renewalIntervalMonths: null, updatedAt: null, updatedByMemberId: null, updatedBy: null },
        audienceRules: { groups: [], people: [] },
        rounds: detail ? [detail.round] : [],
        nextBefore: null,
        latestOpenRoundId: detail ? detail.round.id : null,
        latestOpenCounts: detail ? detail.counts : null,
        renewalDueOn: null,
        legacyAssignmentsCount: 0,
        legacyAcknowledgedCount: 0,
      } satisfies PolicyDistributionOverview,
    });
  });
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/${roundId}(?:\\?|$)`), (route) =>
    route.fulfill({ json: currentRoundDetail() }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    issuedPayloads.push(body);
    issued = true;
    return route.fulfill({ status: 201, json: currentRoundDetail() });
  });
  await page.route(/\/api\/my-work(?:\?|$)/, (route) => {
    const items = activeActor.memberId === assignee.memberId && issued && !acknowledgedAt
      ? [{
        kind: "policy_acknowledgement" as const,
        id: assignmentId,
        parentId: POLICY_ID,
        revision: 1,
        title: POLICY_TITLE,
        dueOn: "2026-12-26",
        waitingSince: null,
        primaryAction: "acknowledge_policy" as const,
        detail: "Revision 1",
        count: 1,
        checkId: null,
        evidenceRevisionDigest: null,
      }]
      : [];
    const payload: MyWork = {
      access: activeActor,
      asOf: "2026-12-12T09:00:00Z",
      dueSoonDays: 14,
      scope: "mine",
      asked: ["policy_acknowledgement"],
      groups: {
        overdue: emptyWorkGroup,
        dueToday: emptyWorkGroup,
        dueSoon: { total: items.length, items, nextCursor: null },
        upcoming: emptyWorkGroup,
        waiting: emptyWorkGroup,
        noDate: emptyWorkGroup,
      },
    };
    return route.fulfill({ json: payload });
  });
  await page.route(/\/api\/policy-acknowledgements(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: activeActor,
        assignments: activeActor.memberId === assignee.memberId && issued ? [currentAssignment()] : [],
        nextBefore: null,
      },
    }),
  );
  await page.route(`**/api/policy-acknowledgements/${assignmentId}`, (route) =>
    route.fulfill({
      json: {
        access: activeActor,
        assignment: currentAssignment(),
        policy: {
          policyId: POLICY_ID,
          revision: 1,
          title: POLICY_TITLE,
          content: POLICY_CONTENT,
          publishedAt: revision.publication!.publishedAt,
          revisionDigest: REVISION_DIGEST,
          effectiveFrom: "2026-01-10",
          dueOn: "2026-12-26",
          agreementStatement: "I have read and understood this policy.",
        },
      },
    }),
  );
  await page.route(`**/api/policy-acknowledgements/${assignmentId}/acknowledge`, (route) => {
    ackPayloads.push(route.request().postDataJSON() as Record<string, unknown>);
    acknowledgedAt = "2026-12-12T09:15:00Z";
    return route.fulfill({
      status: 201,
      json: { access: activeActor, assignment: currentAssignment() },
    });
  });

  // 1. Admin assigns the operator (Priya Shah) to the in-force policy.
  await page.goto(`/policies/${POLICY_ID}?tab=acknowledgements`);
  await expect(page.getByRole("heading", { name: POLICY_TITLE, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
  const assignDrawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(assignDrawer).toBeVisible();
  await assignDrawer.getByRole("button", { name: /^People/ }).click();
  await page.getByRole("option", { name: /Priya Shah/ }).click();
  await page.keyboard.press("Escape");
  await assignDrawer.getByRole("button", { name: "Assign policy", exact: true }).click();
  await expect(assignDrawer).toBeHidden();
  expect(issuedPayloads).toHaveLength(1);
  expect(issuedPayloads[0]).toMatchObject({ personIds: [priyaDirectory.id] });

  // 2. Switch to the assigned operator: My work routes directly to /assigned-policies?assignment=77.
  activeActor = assignee;
  await page.goto("/my-work");
  const ackRow = page.getByRole("listitem").filter({ hasText: POLICY_TITLE });
  await expect(ackRow).toBeVisible();
  const ackLink = ackRow.getByRole("link").first();
  await expect(ackLink).toHaveAttribute("href", `/assigned-policies?assignment=${assignmentId}`);
  await ackLink.click();

  // 3. Operator opens /assigned-policies (never "View unavailable") and acknowledges the revision.
  await expect(page).toHaveURL(new RegExp(`/assigned-policies\\?assignment=${assignmentId}$`));
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Assigned policies");
  const detail = page.getByRole("region", { name: "Assigned policy revision", exact: true });
  await expect(detail).toContainText(POLICY_CONTENT);
  await detail.getByRole("button", { name: "Acknowledge revision", exact: true }).click();
  await expect(notifications(page).getByText("Policy revision acknowledged.", { exact: true })).toBeVisible();
  expect(ackPayloads).toHaveLength(1);
  expect(ackPayloads[0]).toMatchObject({ memberId: assignee.memberId, revisionDigest: REVISION_DIGEST });

  // 4. Admin returns to the policy's Acknowledgements tab and sees Priya Shah as Acknowledged.
  activeActor = admin;
  await page.goto(`/policies/${POLICY_ID}?tab=acknowledgements`);
  const recipientsTable = page.getByRole("table", { name: "Policy acknowledgement recipients" });
  await expect(recipientsTable.getByRole("row").filter({ hasText: "Priya Shah" })).toContainText("Acknowledged");
});

test("west-of-UTC PolicyHistory lookup and PolicyReviewForm date validation handle timezone and midnight boundaries", async ({ browser, baseURL, viewport }) => {
  // Pure helper boundary assertions (UTC clock reference: 2026-12-12T04:00:00Z).
  const refInstant = new Date("2026-12-12T04:00:00Z");
  expect(defaultPolicyHistoryDates("2026-12-12", refInstant)).toEqual({
    asOfDate: "2026-12-12",
    fromDate: "2026-12-12",
    toDate: "2026-12-12",
  });
  expect(defaultPolicyHistoryDates("2026-12-15", refInstant)).toEqual({
    asOfDate: "2026-12-15",
    fromDate: "2026-12-15",
    toDate: "2026-12-15",
  });
  expect(effectiveDateForServer("2027-01-10", refInstant)).toBe("2027-01-10");
  expect(validatePolicyDecisionDates("2026-01-01", undefined, refInstant).effectiveFromError).toBeTruthy();

  // Browser context in America/Los_Angeles (UTC-8): 2026-12-12T04:00:00Z is 2026-12-11 20:00 local time.
  const context = await browser.newContext({ baseURL, viewport, timezoneId: "America/Los_Angeles" });
  const page = await context.newPage();
  try {
    await page.clock.install({ time: new Date("2026-12-12T04:00:00Z") });
    const policyToday: Policy = {
      ...basePolicy(),
      effectiveFrom: "2026-12-12",
      nextReviewOn: null,
    };
    const rev1Today: Revision = {
      ...baseRevision(),
      publication: { ...baseRevision().publication!, effectiveFrom: "2026-12-12" },
    };
    let currentDraft: Revision = {
      ...baseRevision(),
      revision: 2,
      state: "draft",
      change: { class: "minor", reason: "Fix typo" },
      createdByMemberId: "dana-okafor",
      createdBy: person("dana-okafor", "Dana Okafor"),
      submission: null,
      review: null,
      publication: null,
    };
    const timelineQueries: string[] = [];
    const reviewSubmissions: Array<Record<string, unknown>> = [];
    const editSubmissions: Array<Record<string, unknown>> = [];

    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: admin }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
      route.fulfill({
        json: {
          access: admin,
          policy: { ...policyToday, currentRevision: 2, currentState: "draft" },
          currentRevision: currentDraft,
          lastPublishedRevision: rev1Today,
          inForceRevision: rev1Today,
        },
      }),
    );
    await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/revisions(?:\\?|$)`), (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as Record<string, unknown>;
        editSubmissions.push(body);
        currentDraft = { ...currentDraft, change: { class: "material", reason: null } };
        return route.fulfill({
          status: 200,
          json: {
            access: admin,
            revision: currentDraft,
          },
        });
      }
      return route.fulfill({ json: { access: admin, revisions: [currentDraft, rev1Today], nextBefore: null } });
    });
    await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/timeline(?:\\?|$)`), (route) => {
      const url = new URL(route.request().url());
      timelineQueries.push(url.search);
      return route.fulfill({
        json: {
          access: admin,
          policyId: POLICY_ID,
          query: {
            asOf: url.searchParams.get("asOf"),
            from: url.searchParams.get("from"),
            to: url.searchParams.get("to"),
          },
          inForceRevisions: [1],
          versions: [
            {
              revision: 1,
              title: POLICY_TITLE,
              state: "in_force",
              change: null,
              createdAt: rev1Today.createdAt,
              effectiveFrom: "2026-12-12",
              supersededOn: null,
              inForceForQuery: true,
              approval: null,
              revisionDigest: REVISION_DIGEST,
            },
          ],
        },
      });
    });
    await page.route(`**/api/program/policies/${POLICY_ID}/revisions/2/review`, (route) => {
      reviewSubmissions.push(route.request().postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 201, json: { access: admin, revision: { ...currentDraft, state: "in_force" } } });
    });

    // 1. PolicyHistory On date & In period default to UTC 2026-12-12 with no start > end error west of UTC.
    await page.goto(`/policies/${POLICY_ID}?tab=history`);
    await page.getByRole("radio", { name: "On date" }).click();
    await expect.poll(() => timelineQueries.some((qs) => qs.includes("asOf=2026-12-12"))).toBe(true);
    await expect(page.getByText("1 version in force on 12 Dec 2026")).toBeVisible();

    await page.getByRole("radio", { name: "In period" }).click();
    await expect(page.getByText("Start date must be on or before the end date.")).toHaveCount(0);
    await expect.poll(() => timelineQueries.some((qs) => qs.includes("from=2026-12-12") && qs.includes("to=2026-12-12"))).toBe(true);

    // 2. PolicyDraftForm switching from Minor (with reason) to Material clears changeReason on submit (586-9).
    await page.getByRole("button", { name: "More policy actions", exact: true }).click();
    await page.getByRole("menuitem", { name: "Edit draft", exact: true }).click();
    const editDrawer = page.getByRole("dialog", { name: "Edit draft" });
    await editDrawer.getByRole("radio", { name: /^Material/ }).check();
    await editDrawer.getByRole("button", { name: "Save draft", exact: true }).click();
    await expect(editDrawer).toBeHidden();
    expect(editSubmissions).toHaveLength(1);
    expect(editSubmissions[0]).toMatchObject({ changeClass: "material", changeReason: null });

    // 3. PolicyReviewForm west of UTC: local today (11 Dec) + local tomorrow (12 Dec) caught client-side; past local midnight caught too.
    await page.getByRole("button", { name: "More policy actions", exact: true }).click();
    await page.getByRole("menuitem", { name: "Review revision", exact: true }).click();
    const reviewDrawer = page.getByRole("dialog", { name: "Review revision" });
    await reviewDrawer.getByRole("radio", { name: /^Approve/ }).check();
    await reviewDrawer.getByLabel("Review reason").fill("Approved west of UTC.");
    await reviewDrawer.getByLabel("Next review").fill("12 Dec 2026");
    await reviewDrawer.getByLabel("Next review").press("Enter");
    await reviewDrawer.getByRole("button", { name: "Record review", exact: true }).click();
    await expect(reviewDrawer.getByText("Choose a next review date after the effective date.").first()).toBeVisible();
    expect(reviewSubmissions).toHaveLength(0);

    // Advance past local midnight (2026-12-12 00:05 LA = 2026-12-12T08:05:00Z): stale default Effective from (11 Dec) is refused client-side.
    await page.clock.setSystemTime(new Date("2026-12-12T08:05:00Z"));
    await reviewDrawer.getByLabel("Next review").fill("20 Dec 2026");
    await reviewDrawer.getByLabel("Next review").press("Enter");
    await reviewDrawer.getByRole("button", { name: "Record review", exact: true }).click();
    await expect(reviewDrawer.getByText("Choose today or a later date.").first()).toBeVisible();
    expect(reviewSubmissions).toHaveLength(0);
  } finally {
    await context.close();
  }
});

test("PolicyControls linked control peek forwards ControlScopeError through onAccessChange", async ({ page }) => {
  let sessionReads = 0;
  let switchedWorkspace = false;
  const otherWorkspaceAccess: WorkspaceAccess = { ...admin, workspaceId: "ws-other-workspace" };
  const marcus = person(admin.memberId, "Marcus Lee");
  const linkedControl = {
    id: "88",
    policy: {
      policyId: POLICY_ID,
      title: POLICY_TITLE,
      state: "in_force",
      currentRevision: 1,
      inForceRevision: 1,
      nextReviewOn: "2027-07-10",
      reviewDue: false,
    },
    controlId: "901",
    controlTitle: "Access review control",
    policyRevision: 1,
    controlRevision: 1,
    linkedAt: "2026-01-10T09:00:00Z",
    linkedByMemberId: admin.memberId,
    linkedBy: marcus,
    unlinkedAt: null,
    unlinkedByMemberId: null,
    unlinkedBy: null,
    requirements: [],
    current: true,
  };
  const policyRecord = basePolicy();
  const rev1 = baseRevision();

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: switchedWorkspace ? otherWorkspaceAccess : admin });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(`**/api/program/policies/${POLICY_ID}`, (route) => {
    if (switchedWorkspace) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    return route.fulfill({
      json: {
        access: admin,
        policy: policyRecord,
        currentRevision: rev1,
        lastPublishedRevision: rev1,
        inForceRevision: rev1,
      },
    });
  });
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/controls(?:\\?|$)`), (route) =>
    route.fulfill({ json: { access: admin, links: [linkedControl], nextBefore: null } }),
  );
  // Return a different workspaceId to trigger ControlScopeError inside ControlPeekById.
  await page.route("**/api/controls/901/revisions*", (route) =>
    route.fulfill({
      json: {
        access: otherWorkspaceAccess,
        revisions: [],
        nextBefore: null,
      },
    }),
  );

  await page.goto(`/policies/${POLICY_ID}?tab=controls`);
  await expect(page.getByRole("link", { name: "Access review control", exact: true })).toBeVisible();
  const sessionReadsBeforeClick = sessionReads;
  switchedWorkspace = true;
  await page.getByRole("link", { name: "Access review control", exact: true }).click();
  // Scope error is forwarded to onAccessChange: session revalidates and withdraws the old workspace's policy record.
  await expect.poll(() => sessionReads).toBeGreaterThan(sessionReadsBeforeClick);
  await expect(page.getByRole("heading", { name: "Policy not found" })).toBeVisible();
});

test("a second operator can reschedule a scheduled publication while initial publication still requires the current member", async ({ page }) => {
  const scheduledAt = "2026-12-10T09:00:00Z";
  let scheduledRevision: Revision = {
    ...baseRevision(),
    state: "approved",
    publication: {
      publishedAt: scheduledAt,
      publishedByMemberId: admin.memberId,
      publishedBy: person(admin.memberId, "Marcus Lee"),
      effectiveFrom: "2027-02-01",
      nextReviewOn: null,
      supersedesRevision: null,
      approvalRecorded: true,
    },
  };
  const scheduledPolicy: Policy = {
    ...basePolicy(),
    currentState: "approved",
    latestPublishedRevision: 1,
    lastPublishedAt: scheduledAt,
    inForceRevision: null,
    effectiveFrom: null,
  };

  const firstPublishPolicyId = "50";
  const firstPublishTitle = "Incident escalation policy";
  let firstPublishRevision: Revision = {
    ...baseRevision(),
    policyId: firstPublishPolicyId,
    title: firstPublishTitle,
    state: "approved",
    publication: null,
  };
  let firstPublishPolicy: Policy = {
    ...basePolicy(),
    id: firstPublishPolicyId,
    title: firstPublishTitle,
    currentState: "approved",
    latestPublishedRevision: null,
    lastPublishedAt: null,
    inForceRevision: null,
    effectiveFrom: null,
  };
  let firstPublishAttempts = 0;
  const rescheduleBodies: Array<Record<string, unknown>> = [];

  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: assignee }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
    route.fulfill({
      json: {
        access: assignee,
        policy: scheduledPolicy,
        currentRevision: scheduledRevision,
        lastPublishedRevision: scheduledRevision,
        inForceRevision: null,
      },
    }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/revisions/1/publish`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    rescheduleBodies.push(body);
    scheduledRevision = {
      ...scheduledRevision,
      publication: {
        ...scheduledRevision.publication!,
        effectiveFrom: String(body.effectiveFrom),
        publishedByMemberId: admin.memberId,
        publishedBy: person(admin.memberId, "Marcus Lee"),
        publishedAt: scheduledAt,
      },
    };
    return route.fulfill({
      status: 200,
      json: { access: assignee, revision: scheduledRevision },
    });
  });

  await page.route(`**/api/program/policies/${firstPublishPolicyId}`, (route) =>
    route.fulfill({
      json: {
        access: assignee,
        policy: firstPublishPolicy,
        currentRevision: firstPublishRevision,
        lastPublishedRevision: firstPublishRevision.publication ? firstPublishRevision : null,
        inForceRevision: firstPublishRevision.state === "in_force" ? firstPublishRevision : null,
      },
    }),
  );
  await page.route(`**/api/program/policies/${firstPublishPolicyId}/revisions/1/publish`, (route) => {
    firstPublishAttempts += 1;
    const publisher = firstPublishAttempts === 1 ? admin : assignee;
    const publishedAt = "2026-12-12T10:00:00Z";
    const published: Revision = {
      ...firstPublishRevision,
      state: "in_force",
      publication: {
        publishedAt,
        publishedByMemberId: publisher.memberId,
        publishedBy: person(publisher.memberId, publisher.memberId === admin.memberId ? "Marcus Lee" : "Priya Shah"),
        effectiveFrom: "2026-12-12",
        nextReviewOn: null,
        supersedesRevision: null,
        approvalRecorded: true,
      },
    };
    if (firstPublishAttempts > 1) {
      firstPublishRevision = published;
      firstPublishPolicy = {
        ...firstPublishPolicy,
        currentState: "in_force",
        latestPublishedRevision: 1,
        lastPublishedAt: publishedAt,
        inForceRevision: 1,
        effectiveFrom: "2026-12-12",
      };
    }
    return route.fulfill({
      status: 201,
      json: { access: assignee, revision: published },
    });
  });

  // 1. Operator B (Priya Shah) changes the effective date of a publication Operator A (Marcus Lee) scheduled.
  await page.goto(`/policies/${POLICY_ID}`);
  await expect(page.getByRole("heading", { name: POLICY_TITLE, level: 1 })).toBeVisible();
  const currentRevisionSection = page.getByRole("region", { name: "Current revision" });
  await expect(factValue(currentRevisionSection, "Effective from")).toContainText("1 Feb 2027");
  await expect(factValue(currentRevisionSection, "Scheduled")).toContainText("Marcus Lee");

  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Change effective date", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Change effective date" });
  await expect(dialog).toBeVisible();
  const effectiveInput = dialog.getByLabel("Effective from", { exact: true });
  await effectiveInput.fill("2027-01-20");
  await effectiveInput.press("Tab");
  await expect(effectiveInput).toHaveValue("20 Jan 2027");
  await dialog.getByRole("button", { name: "Save effective date", exact: true }).click();

  await expect.poll(() => rescheduleBodies.length).toBe(1);
  expect(rescheduleBodies[0]).toMatchObject({ memberId: assignee.memberId, effectiveFrom: "2027-01-20" });
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  expect(await page.getByRole("heading", { level: 1 }).textContent()).toBe(POLICY_TITLE);
  await expect(page.getByRole("heading", { name: "Policy not found" })).toHaveCount(0);
  await expect(factValue(currentRevisionSection, "Effective from")).toContainText("20 Jan 2027");
  await expect(factValue(currentRevisionSection, "Scheduled")).toContainText("Marcus Lee");

  // 2. A first publication still expects the current member back: a mismatched publisher is rejected.
  await page.goto(`/policies/${firstPublishPolicyId}`);
  await expect(page.getByRole("heading", { name: firstPublishTitle, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Schedule revision", exact: true }).click();
  const firstConfirm = page.getByRole("alertdialog", { name: /^Put revision \d+ in force\?$/ });
  await firstConfirm.getByRole("button", { name: "Put in force", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Policy not found" })).toBeVisible();

  // When the server returns the current member as publisher, first publication succeeds normally.
  await page.goto(`/policies/${firstPublishPolicyId}`);
  await expect(page.getByRole("heading", { name: firstPublishTitle, level: 1 })).toBeVisible();
  await page.getByRole("button", { name: "Schedule revision", exact: true }).click();
  const secondConfirm = page.getByRole("alertdialog", { name: /^Put revision \d+ in force\?$/ });
  await secondConfirm.getByRole("button", { name: "Put in force", exact: true }).click();
  await expect(secondConfirm).toBeHidden();
  await expect(page.getByRole("heading", { name: firstPublishTitle, level: 1 })).toBeVisible();
  await expect(factValue(page.getByRole("region", { name: "Current revision" }), "Scheduled")).toContainText("Priya Shah");
});

/** The value of the fact labelled `label` inside `scope`. */
function factValue(scope: Locator, label: string) {
  return scope.getByRole("term").filter({ hasText: new RegExp(`^${label}$`) }).locator("+ dd");
}

/** The text inside `locator` is fully shown: no line sticks out of a clipping ancestor or the viewport. */
async function expectTextShown(locator: Locator) {
  await expect(locator).toBeVisible();
  const clipped = await locator.evaluate((root) => {
    const view = root.ownerDocument.defaultView!;
    const found = new Set<string>();
    const walker = root.ownerDocument.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const text = node.textContent?.trim();
      if (!text) continue;
      const range = root.ownerDocument.createRange();
      range.selectNodeContents(node);
      const lines = [...range.getClientRects()].filter((line) => line.width > 0);
      if (lines.some((line) => line.right > view.innerWidth + 1)) found.add(text);
      for (let el = node.parentElement; el; el = el.parentElement) {
        const style = view.getComputedStyle(el);
        if (style.overflowX === "visible") continue;
        const box = el.getBoundingClientRect();
        if (lines.some((line) => line.left < box.left - 1 || line.right > box.right + 1)) found.add(text);
        if (style.textOverflow === "ellipsis" && el.scrollWidth > el.clientWidth + 1) found.add(text);
      }
    }
    return [...found];
  });
  expect(clipped).toEqual([]);
}

test(
  "History and Controls rows wrap a long name and every date at a narrow width instead of cutting them off",
  { tag: "@narrow" },
  async ({ page }) => {
    const longName = "Alexandria Montgomery-Featherstonehaugh de la Cruz Villanueva";
    const author = person("dana-okafor", longName);
    const policyRecord = basePolicy();
    const rev1 = baseRevision();
    const approval: Schemas["PolicyApprovalRecord"] = {
      approvalRecorded: true,
      decision: "approved",
      publishedAt: "2026-01-10T09:00:00Z",
      publishedBy: author,
      publishedByMemberId: author.id,
      reason: "Approved for production operations.",
      reviewedAt: "2026-01-10T09:00:00Z",
      reviewedBy: author,
      reviewedByMemberId: author.id,
      singleOperator: false,
    };
    const link = {
      id: "88",
      policy: {
        policyId: POLICY_ID,
        title: POLICY_TITLE,
        state: "in_force",
        currentRevision: 1,
        inForceRevision: 1,
        nextReviewOn: null,
        reviewDue: false,
      },
      controlId: "901",
      controlTitle: "Access review control",
      policyRevision: 1,
      controlRevision: 1,
      linkedAt: "2026-01-10T09:00:00Z",
      linkedByMemberId: author.id,
      linkedBy: author,
      unlinkedAt: null,
      unlinkedByMemberId: null,
      unlinkedBy: null,
      requirements: [],
      current: true,
    };
    const endedLink = {
      ...link,
      id: "89",
      controlId: "902",
      controlTitle: "Vendor review control",
      unlinkedAt: "2026-03-14T09:00:00Z",
      unlinkedByMemberId: author.id,
      unlinkedBy: author,
      current: false,
    };

    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/session", (route) => route.fulfill({ json: admin }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
      route.fulfill({
        json: {
          access: admin,
          policy: policyRecord,
          currentRevision: rev1,
          lastPublishedRevision: rev1,
          inForceRevision: rev1,
        },
      }),
    );
    await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/revisions(?:\\?|$)`), (route) =>
      route.fulfill({ json: { access: admin, revisions: [rev1], nextBefore: null } }),
    );
    await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/timeline(?:\\?|$)`), (route) =>
      route.fulfill({
        json: {
          access: admin,
          policyId: POLICY_ID,
          query: { asOf: null, from: "2026-01-10", to: "2027-03-14" },
          inForceRevisions: [1, 2],
          versions: [
            {
              revision: 1,
              title: POLICY_TITLE,
              state: "superseded",
              change: { class: "minor", reason: "Fix typo" },
              createdAt: rev1.createdAt,
              effectiveFrom: "2026-01-10",
              supersededOn: "2027-03-14",
              inForceForQuery: true,
              approval,
              revisionDigest: REVISION_DIGEST,
            },
            {
              revision: 2,
              title: POLICY_TITLE,
              state: "in_force",
              change: { class: "material", reason: null },
              createdAt: rev1.createdAt,
              effectiveFrom: "2027-03-14",
              supersededOn: null,
              inForceForQuery: true,
              approval,
              revisionDigest: REVISION_DIGEST,
            },
          ],
        },
      }),
    );
    await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/controls(?:\\?|$)`), (route) =>
      route.fulfill({ json: { access: admin, links: [link, endedLink], nextBefore: null } }),
    );

    await page.goto(`/policies/${POLICY_ID}?tab=history`);
    await page.getByRole("radio", { name: "In period" }).click();
    const versions = page.getByRole("list", { name: "Policy versions in force" });
    const superseded = versions.getByRole("listitem").filter({ hasText: "Superseded 14 Mar 2027" });
    await expectTextShown(superseded.getByText("Superseded 14 Mar 2027"));
    await expectTextShown(superseded.getByText(longName));

    await page.goto(`/policies/${POLICY_ID}?tab=controls`);
    const linked = page.getByRole("list", { name: "Linked controls" }).getByRole("listitem");
    await expectTextShown(linked.getByText(/^Linked 10 Jan 2026 by /));
    await expectTextShown(linked.getByText(longName));
    const earlier = page.getByRole("list", { name: "Earlier links" }).getByRole("listitem");
    await expectTextShown(earlier.getByText(/^Unlinked 14 Mar 2026 by /));
    await expectTextShown(earlier.getByText(longName));
  },
);
