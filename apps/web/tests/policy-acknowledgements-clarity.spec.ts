import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  PolicyDistributionOverview,
  PolicyDistributionRoundDetail,
} from "../src/policy-acknowledgements/transport";
import { person } from "./support/people";

type Schemas = components["schemas"];
type Policy = Schemas["PolicySummary"];
type Revision = Schemas["PolicyRevision"];
type Assignment = Schemas["PolicyAcknowledgementAssignment"];
type AudienceGroup = Schemas["PolicyAudienceGroup"];
type DirectoryPerson = Schemas["PolicyDirectoryPerson"];
type RoundSummary = Schemas["PolicyDistributionRoundSummary"];
type RoundRecipient = Schemas["PolicyDistributionRecipient"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const POLICY_ID = "49";
const POLICY_TITLE = "Change approval policy";
const POLICY_CONTENT = "Production changes must be reviewed and approved before release.";

const revDigest = `sha256:${createHash("sha256")
  .update("oc-policy-acknowledgement-v1\0")
  .update(
    `[${JSON.stringify(operator.workspaceId)},${POLICY_ID},1,${JSON.stringify(POLICY_TITLE)},${JSON.stringify(POLICY_CONTENT)}]`,
  )
  .digest("hex")}`;

const inForceRevision: Revision = {
  policyId: POLICY_ID,
  revision: 1,
  title: POLICY_TITLE,
  content: POLICY_CONTENT,
  createdAt: "2026-11-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  state: "in_force",
  change: null,
  submission: {
    submittedAt: "2026-11-01T08:30:00Z",
    submittedByMemberId: operator.memberId,
    submittedBy: person(operator.memberId, "Priya Shah"),
  },
  review: {
    decision: "approved",
    reason: "Approved for distribution.",
    reviewedAt: "2026-11-01T09:00:00Z",
    reviewedByMemberId: "marcus-lee",
    reviewedBy: person("marcus-lee", "Marcus Lee"),
    singleOperator: false,
  },
  publication: {
    publishedAt: "2026-11-01T09:00:00Z",
    publishedByMemberId: "marcus-lee",
    publishedBy: person("marcus-lee", "Marcus Lee"),
    effectiveFrom: "2026-11-01",
    nextReviewOn: null,
    supersedesRevision: null,
    approvalRecorded: true,
  },
};

const policySummary: Policy = {
  id: POLICY_ID,
  title: POLICY_TITLE,
  currentRevision: 1,
  currentState: "in_force",
  latestPublishedRevision: 1,
  lastPublishedAt: inForceRevision.publication!.publishedAt,
  createdAt: "2026-11-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  ownerMemberId: operator.memberId,
  owner: person(operator.memberId, "Priya Shah"),
  reviewIntervalMonths: null,
  inForceRevision: 1,
  effectiveFrom: "2026-11-01",
  nextReviewOn: null,
  reviewDue: false,
  retiredAt: null,
};

const engineeringGroup: AudienceGroup = {
  id: "301",
  name: "Engineering",
  description: "Platform and product engineers",
  createdAt: "2026-01-10T09:00:00Z",
  createdByMemberId: operator.memberId,
  memberCount: 1,
  members: [
    {
      personId: "501",
      memberId: "marco-alvarez",
      displayName: "Marco Alvarez",
      email: "marco@northwind.example",
      active: true,
      addedAt: "2026-01-10T09:00:00Z",
    },
  ],
};

const directoryPeople: DirectoryPerson[] = [
  {
    id: "501",
    memberId: "marco-alvarez",
    memberRole: "participant",
    externalRef: "hr-501",
    displayName: "Marco Alvarez",
    email: "marco@northwind.example",
    department: "Engineering",
    active: true,
    joinedOn: "2025-03-01",
    leftOn: null,
    leftAt: null,
    groups: [{ id: engineeringGroup.id, name: engineeringGroup.name }],
    activeWorkspaceExclusion: null,
  },
];

const directAssignment: Assignment = {
  id: "37",
  policyId: POLICY_ID,
  revision: 1,
  title: POLICY_TITLE,
  publishedAt: inForceRevision.publication!.publishedAt,
  recipientMemberId: "marco-alvarez",
  recipient: person("marco-alvarez", "Marco Alvarez"),
  assignedAt: "2026-11-01T09:05:00Z",
  active: true,
  acknowledgedAt: null,
  dueOn: null,
  revisionDigest: revDigest,
  roundNumber: null,
  state: "pending",
};

const roundRecipient: RoundRecipient = {
  id: "901",
  personId: "501",
  memberId: "marco-alvarez",
  displayName: "Marco Alvarez",
  email: "marco@northwind.example",
  sourceKind: "group",
  sourceGroupId: engineeringGroup.id,
  sourceGroupName: engineeringGroup.name,
  addedAt: "2026-11-01T09:05:00Z",
  addedReason: "initial_snapshot",
  dueOn: "2026-11-15",
  assignmentId: "37",
  state: "pending",
  acknowledgedAt: null,
  acknowledgedRevisionDigest: null,
  closedReason: null,
  closedAt: null,
  lastRemindedAt: null,
  reminderCount: 0,
};

const roundSummary: RoundSummary = {
  id: "801",
  policyId: POLICY_ID,
  revision: 1,
  roundNumber: 1,
  trigger: "initial",
  revisionDigest: revDigest,
  dueDays: 14,
  dueOn: "2026-11-15",
  nextRenewalOn: null,
  renewalDue: false,
  issuedAt: "2026-11-01T09:05:00Z",
  issuedByMemberId: operator.memberId,
  issuedBy: person(operator.memberId, "Priya Shah"),
  closedAt: null,
  counts: {
    total: 1,
    requiredTotal: 1,
    acknowledged: 0,
    pending: 1,
    overdue: 0,
    excluded: 0,
    notRequired: 0,
  },
};

const roundDetail: PolicyDistributionRoundDetail = {
  access: operator,
  policyId: POLICY_ID,
  policyTitle: POLICY_TITLE,
  round: roundSummary,
  counts: roundSummary.counts,
  recipients: [roundRecipient],
  nextBefore: null,
  snapshotHistory: [],
  nextHistoryBefore: null,
  snapshotHistoryTotal: 0,
};

async function routePolicyBase(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        policy: policySummary,
        currentRevision: inForceRevision,
        lastPublishedRevision: inForceRevision,
        inForceRevision,
      },
    }),
  );
  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, groups: [engineeringGroup], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policy-audience\/people(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, people: directoryPeople, nextBefore: null } }),
  );
}

test("Assign drawer cannot be submitted with neither groups nor people, and submits with either one", async ({
  page,
}) => {
  await routePolicyBase(page);

  const createPayloads: Array<Record<string, unknown>> = [];
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        policyId: POLICY_ID,
        inForceRevision: 1,
        settings: {
          dueDays: 14,
          renewalIntervalMonths: null,
          updatedAt: null,
          updatedByMemberId: null,
          updatedBy: null,
        },
        audienceRules: { groups: [], people: [] },
        rounds: [],
        nextBefore: null,
        latestOpenRoundId: null,
        latestOpenCounts: null,
        renewalDueOn: null,
        legacyAssignmentsCount: 1,
        legacyAcknowledgedCount: 0,
      } satisfies PolicyDistributionOverview,
    }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/revisions/1/acknowledgements*`, (route) =>
    route.fulfill({ json: { access: operator, assignments: [directAssignment], nextBefore: null } }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds`, (route) => {
    if (route.request().method() === "POST") {
      createPayloads.push(route.request().postDataJSON() as Record<string, unknown>);
      return route.fulfill({ status: 201, json: roundDetail });
    }
    return route.fallback();
  });
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds/${roundSummary.id}*`, (route) =>
    route.fulfill({ json: roundDetail }),
  );

  await page.goto(`/policies/${POLICY_ID}?tab=acknowledgements`);
  const ackRegion = page.getByRole("region", { name: "Distribution", exact: true });
  await expect(ackRegion).toContainText("Marco Alvarez");
  // The direct assignments are named and counted once, by the selector that chooses them.
  await expect(ackRegion.getByRole("combobox", { name: "Distribution round", exact: true })).toHaveText(
    /Direct assignments \(1\)/,
  );
  await expect(ackRegion.getByText("1 direct assignment", { exact: true })).toHaveCount(0);
  await expect(ackRegion.getByLabel("Direct acknowledgement summary")).not.toContainText("Direct assignments");

  // Open drawer with empty audience and valid due window: neither audience field is marked optional and submit is disabled.
  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(drawer).toBeVisible();

  const groupsField = drawer.getByLabel("Audience groups", { exact: true });
  const peopleField = drawer.getByLabel("People", { exact: true });
  await expect(groupsField).toHaveCount(1);
  await expect(peopleField).toHaveCount(1);
  await expect(groupsField).toBeEnabled();

  const submitButton = drawer.getByRole("button", { name: "Assign policy", exact: true });
  await expect(submitButton).toBeDisabled();

  // Group alone enables submit and sends groupIds with empty personIds.
  await groupsField.click();
  await page.getByRole("option", { name: /Engineering/ }).click();
  await page.keyboard.press("Escape");
  await expect(submitButton).toBeEnabled();
  await submitButton.click();
  await expect(drawer).toHaveCount(0);

  expect(createPayloads).toHaveLength(1);
  expect(createPayloads[0]).toMatchObject({
    groupIds: [engineeringGroup.id],
    personIds: [],
  });

  // Reopen drawer: person alone enables submit and sends personIds with empty groupIds.
  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
  await expect(drawer).toBeVisible();
  await expect(peopleField).toBeEnabled();
  await expect(submitButton).toBeDisabled();

  await peopleField.click();
  await page.getByRole("option", { name: /Marco Alvarez/ }).click();
  await page.keyboard.press("Escape");
  await expect(submitButton).toBeEnabled();
  await submitButton.click();
  await expect(drawer).toHaveCount(0);

  expect(createPayloads).toHaveLength(2);
  expect(createPayloads[1]).toMatchObject({
    groupIds: [],
    personIds: ["501"],
  });
});
