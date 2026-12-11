import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  PolicyDistributionOverview,
  PolicyDistributionRoundDetail,
} from "../src/policy-acknowledgements/transport";
import { person } from "./support/people";
import { notifications } from "./support/toast";

type Schemas = components["schemas"];
type Assignment = Schemas["PolicyAcknowledgementAssignment"];
type Policy = Schemas["PolicySummary"];
type Revision = Schemas["PolicyRevision"];
type AudienceGroup = Schemas["PolicyAudienceGroup"];
type DirectoryPerson = Schemas["PolicyDirectoryPerson"];
type RoundSummary = Schemas["PolicyDistributionRoundSummary"];
type RoundRecipient = Schemas["PolicyDistributionRecipient"];
type RoundDetail = PolicyDistributionRoundDetail;
type DistributionOverview = PolicyDistributionOverview;

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};

const POLICY_ID = "49";
const POLICY_TITLE = "Acceptable use policy";
const POLICY_CONTENT =
  "Employees and contractors must protect workspace credentials and report lost devices within 24 hours.";

const revDigest = `sha256:${createHash("sha256")
  .update("oc-policy-acknowledgement-v1\0")
  .update(
    `[${JSON.stringify(operator.workspaceId)},${POLICY_ID},2,${JSON.stringify(POLICY_TITLE)},${JSON.stringify(POLICY_CONTENT)}]`,
  )
  .digest("hex")}`;

const inForceRevision: Revision = {
  policyId: POLICY_ID,
  revision: 2,
  title: POLICY_TITLE,
  content: POLICY_CONTENT,
  createdAt: "2026-11-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  state: "in_force",
  change: { class: "material", reason: "Updated device reporting timeline." },
  submission: {
    submittedAt: "2026-11-01T08:30:00Z",
    submittedByMemberId: operator.memberId,
    submittedBy: person(operator.memberId, "Priya Shah"),
  },
  review: {
    decision: "approved",
    reason: "Approved for company-wide distribution.",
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
    nextReviewOn: "2027-11-01",
    supersedesRevision: 1,
    approvalRecorded: true,
  },
};

const policySummary: Policy = {
  id: POLICY_ID,
  title: POLICY_TITLE,
  currentRevision: 2,
  currentState: "in_force",
  latestPublishedRevision: 2,
  lastPublishedAt: inForceRevision.publication!.publishedAt,
  createdAt: "2026-01-15T09:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  ownerMemberId: operator.memberId,
  owner: person(operator.memberId, "Priya Shah"),
  reviewIntervalMonths: 12,
  inForceRevision: 2,
  effectiveFrom: "2026-11-01",
  nextReviewOn: "2027-11-01",
  reviewDue: false,
  retiredAt: null,
};

const engineeringGroup: AudienceGroup = {
  id: "301",
  name: "Engineering",
  description: "Platform and product engineers",
  createdAt: "2026-01-10T09:00:00Z",
  createdByMemberId: operator.memberId,
  memberCount: 2,
  members: [
    {
      personId: "501",
      memberId: "marco-alvarez",
      displayName: "Marco Alvarez",
      email: "marco@northwind.example",
      active: true,
      addedAt: "2026-01-10T09:00:00Z",
    },
    {
      personId: "502",
      memberId: "elena-rostova",
      displayName: "Elena Rostova",
      email: "elena@northwind.example",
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
  {
    id: "502",
    memberId: "elena-rostova",
    memberRole: "participant",
    externalRef: "hr-502",
    displayName: "Elena Rostova",
    email: "elena@northwind.example",
    department: "Engineering",
    active: true,
    joinedOn: "2025-04-01",
    leftOn: null,
    leftAt: null,
    groups: [{ id: engineeringGroup.id, name: engineeringGroup.name }],
    activeWorkspaceExclusion: null,
  },
  {
    id: "503",
    memberId: null,
    memberRole: null,
    externalRef: "hr-503",
    displayName: "Samira Khan",
    email: "samira@northwind.example",
    department: "Finance",
    active: true,
    joinedOn: "2025-05-01",
    leftOn: null,
    leftAt: null,
    groups: [],
    activeWorkspaceExclusion: null,
  },
  {
    id: "504",
    memberId: "nadia-patel",
    memberRole: "participant",
    externalRef: "hr-504",
    displayName: "Nadia Patel",
    email: "nadia@northwind.example",
    department: "Legal",
    active: true,
    joinedOn: "2025-06-01",
    leftOn: null,
    leftAt: null,
    groups: [],
    activeWorkspaceExclusion: null,
  },
];

function makeRound1Recipients(): RoundRecipient[] {
  return [
    {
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
      state: "acknowledged",
      acknowledgedAt: "2026-11-04T14:20:00Z",
      acknowledgedRevisionDigest: revDigest,
      closedReason: null,
      closedAt: null,
      lastRemindedAt: null,
      reminderCount: 0,
    },
    {
      id: "902",
      personId: "502",
      memberId: "elena-rostova",
      displayName: "Elena Rostova",
      email: "elena@northwind.example",
      sourceKind: "group",
      sourceGroupId: engineeringGroup.id,
      sourceGroupName: engineeringGroup.name,
      addedAt: "2026-11-01T09:05:00Z",
      addedReason: "initial_snapshot",
      dueOn: "2026-11-15",
      assignmentId: "38",
      state: "overdue",
      acknowledgedAt: null,
      acknowledgedRevisionDigest: null,
      closedReason: null,
      closedAt: null,
      lastRemindedAt: null,
      reminderCount: 0,
    },
    {
      id: "903",
      personId: "503",
      memberId: null,
      displayName: "Samira Khan",
      email: "samira@northwind.example",
      sourceKind: "direct",
      sourceGroupId: null,
      sourceGroupName: null,
      addedAt: "2026-11-01T09:05:00Z",
      addedReason: "initial_snapshot",
      dueOn: "2026-11-15",
      assignmentId: null,
      state: "pending",
      acknowledgedAt: null,
      acknowledgedRevisionDigest: null,
      closedReason: null,
      closedAt: null,
      lastRemindedAt: null,
      reminderCount: 0,
    },
  ];
}

function countsFor(recipients: readonly RoundRecipient[]) {
  const acknowledged = recipients.filter((r) => r.state === "acknowledged").length;
  const pending = recipients.filter((r) => r.state === "pending").length;
  const overdue = recipients.filter((r) => r.state === "overdue").length;
  const excluded = recipients.filter((r) => r.state === "excluded").length;
  const notRequired = recipients.filter((r) => r.state === "not_required").length;
  return {
    total: recipients.length,
    requiredTotal: acknowledged + pending + overdue,
    acknowledged,
    pending,
    overdue,
    excluded,
    notRequired,
  };
}

function makeRoundSummary(
  id: string,
  roundNumber: number,
  recipients: readonly RoundRecipient[],
  trigger: RoundSummary["trigger"] = "initial",
): RoundSummary {
  return {
    id,
    policyId: POLICY_ID,
    revision: 2,
    roundNumber,
    trigger,
    revisionDigest: revDigest,
    dueDays: 14,
    dueOn: "2026-11-15",
    nextRenewalOn: "2027-11-01",
    renewalDue: false,
    issuedAt: "2026-11-01T09:05:00Z",
    issuedByMemberId: operator.memberId,
    issuedBy: person(operator.memberId, "Priya Shah"),
    closedAt: null,
    counts: countsFor(recipients),
  };
}

async function routePolicyBase(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [policySummary], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, required: [], nextAfter: null } }),
  );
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

test("operator sees acknowledgements immediately, distributes to a group and multiple people in one submit, and deep-links to overdue status", async ({
  page,
}) => {
  await routePolicyBase(page);

  const round1Recipients = makeRound1Recipients();
  const round1Summary = makeRoundSummary("801", 1, round1Recipients, "initial");
  const round1Events: Schemas["PolicyDistributionEvent"][] = [
    {
      id: "701",
      roundId: "801",
      recipientId: null,
      kind: "round_issued",
      detail: "Issued round 1 to Engineering and Samira Khan",
      actorMemberId: operator.memberId,
      actor: person(operator.memberId, "Priya Shah"),
      recordedAt: "2026-11-01T09:05:00Z",
    },
  ];

  let rounds: RoundSummary[] = [round1Summary];
  const roundDetails = new Map<string, RoundDetail>([
    [
      "801",
      {
        access: operator,
        policyId: POLICY_ID,
        policyTitle: POLICY_TITLE,
        round: round1Summary,
        counts: round1Summary.counts,
        recipients: round1Recipients,
        nextBefore: null,
        snapshotHistory: round1Events,
        nextHistoryBefore: null,
        snapshotHistoryTotal: round1Events.length,
      },
    ],
  ]);

  const roundQueries: string[] = [];
  const createRequests: Schemas["CreatePolicyDistributionRound"][] = [];

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) => {
    const overview: DistributionOverview = {
      access: operator,
      policyId: POLICY_ID,
      inForceRevision: 2,
      settings: {
        dueDays: 14,
        renewalIntervalMonths: 12,
        updatedAt: "2026-11-01T09:05:00Z",
        updatedByMemberId: operator.memberId,
        updatedBy: person(operator.memberId, "Priya Shah"),
      },
      audienceRules: { groups: [], people: [] },
      rounds,
      nextBefore: null,
      latestOpenRoundId: rounds[0]?.id ?? null,
      latestOpenCounts: rounds[0]?.counts ?? null,
      renewalDueOn: rounds[0]?.renewalDue ? "2026-12-01" : null,
      legacyAssignmentsCount: 0,
      legacyAcknowledgedCount: 0,
    };
    return route.fulfill({ json: overview });
  });

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds`, (route) => {
    const body = route.request().postDataJSON() as Schemas["CreatePolicyDistributionRound"];
    createRequests.push(body);
    if (body.trigger === "renewal") {
      const round3Recipients: RoundRecipient[] = [
        {
          ...round1Recipients[0]!,
          id: "951",
          state: "pending",
          acknowledgedAt: null,
          acknowledgedRevisionDigest: null,
          dueOn: "2026-12-22",
        },
        {
          id: "952",
          personId: "504",
          memberId: "nadia-patel",
          displayName: "Nadia Patel",
          email: "nadia@northwind.example",
          sourceKind: "direct",
          sourceGroupId: null,
          sourceGroupName: null,
          addedAt: "2026-12-08T10:00:00Z",
          addedReason: "initial_snapshot",
          dueOn: "2026-12-22",
          assignmentId: "99",
          state: "pending",
          acknowledgedAt: null,
          acknowledgedRevisionDigest: null,
          closedReason: null,
          closedAt: null,
          lastRemindedAt: null,
          reminderCount: 0,
        },
      ];
      const round3Summary = makeRoundSummary("803", 3, round3Recipients, "renewal");
      const detail: RoundDetail = {
        access: operator,
        policyId: POLICY_ID,
        policyTitle: POLICY_TITLE,
        round: round3Summary,
        counts: round3Summary.counts,
        recipients: round3Recipients,
        nextBefore: null,
        snapshotHistory: [],
        nextHistoryBefore: null,
        snapshotHistoryTotal: 0,
      };
      rounds = [round3Summary, ...rounds];
      roundDetails.set("803", detail);
      return route.fulfill({ status: 201, json: detail });
    }
    const round2Recipients: RoundRecipient[] = [
      ...round1Recipients.map((recipient, idx) => ({
        ...recipient,
        id: `92${idx + 1}`,
        state: "pending" as const,
        acknowledgedAt: null,
        acknowledgedRevisionDigest: null,
        dueOn: "2026-12-17",
      })),
      {
        id: "924",
        personId: "504",
        memberId: "nadia-patel",
        displayName: "Nadia Patel",
        email: "nadia@northwind.example",
        sourceKind: "direct",
        sourceGroupId: null,
        sourceGroupName: null,
        addedAt: "2026-12-03T10:00:00Z",
        addedReason: "initial_snapshot",
        dueOn: "2026-12-17",
        assignmentId: "44",
        state: "pending",
        acknowledgedAt: null,
        acknowledgedRevisionDigest: null,
        closedReason: null,
        closedAt: null,
        lastRemindedAt: null,
        reminderCount: 0,
      },
    ];
    const round2Summary: RoundSummary = {
      ...makeRoundSummary("802", 2, round2Recipients, "reissue"),
      renewalDue: true,
      nextRenewalOn: "2026-12-01",
    };
    const detail: RoundDetail = {
      access: operator,
      policyId: POLICY_ID,
      policyTitle: POLICY_TITLE,
      round: round2Summary,
      counts: round2Summary.counts,
      recipients: round2Recipients,
      nextBefore: null,
      snapshotHistory: [
        {
          id: "702",
          roundId: "802",
          recipientId: null,
          kind: "round_issued",
          detail: "Reissued round 2 to Engineering, Samira Khan, and Nadia Patel",
          actorMemberId: operator.memberId,
          actor: person(operator.memberId, "Priya Shah"),
          recordedAt: "2026-12-03T10:00:00Z",
        },
      ],
      nextHistoryBefore: null,
      snapshotHistoryTotal: 1,
    };
    rounds = [round2Summary, round1Summary];
    roundDetails.set("802", detail);
    return route.fulfill({ status: 201, json: detail });
  });

  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/(\\d+)(?:\\?|$)`),
    (route) => {
      const url = new URL(route.request().url());
      roundQueries.push(`${url.pathname}${url.search}`);
      const roundId = url.pathname.split("/").at(-1)!;
      const status = url.searchParams.get("status");
      const base = roundDetails.get(roundId)!;
      const filtered = status
        ? base.recipients.filter((recipient) => recipient.state === status)
        : base.recipients;
      return route.fulfill({ json: { ...base, recipients: filtered } });
    },
  );

  await page.goto(`/policies?policy=${POLICY_ID}`);
  await page.getByRole("button", { name: "Acknowledgements", exact: true }).click();

  const ackRegion = page.getByRole("region", { name: "Acknowledgements", exact: true });
  await expect(ackRegion.getByRole("button", { name: "View acknowledgements" })).toHaveCount(0);
  const summaryFacts = ackRegion.getByLabel("Round acknowledgement summary");
  await expect(summaryFacts).toContainText("1 of 3");
  await expect(summaryFacts).toContainText("Overdue");
  await expect(summaryFacts).toContainText("1 recipient");

  const recipientsTable = ackRegion.getByRole("table", {
    name: "Policy acknowledgement recipients",
  });
  await expect(recipientsTable).toContainText("Marco Alvarez");
  await expect(recipientsTable).toContainText("Elena Rostova");
  await expect(recipientsTable).toContainText("Samira Khan");
  await expect(
    page.getByRole("table", { name: "Round history" }),
  ).toContainText("Issued round 1");

  await page.getByRole("button", { name: "Assign", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(drawer).toBeVisible();

  await drawer.getByRole("button", { name: /^Audience groups/ }).click();
  await page.getByRole("option", { name: /Engineering/ }).click();
  await page.keyboard.press("Escape");

  await drawer.getByRole("button", { name: /^People/ }).click();
  await page.getByRole("option", { name: /Samira Khan/ }).click();
  await page.getByRole("option", { name: /Nadia Patel/ }).click();
  await page.keyboard.press("Escape");

  await drawer.getByRole("button", { name: "Assign policy", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await expect(notifications(page).getByText("Round 2 issued to 4 people.", { exact: true })).toBeVisible();

  expect(createRequests).toHaveLength(1);
  expect(createRequests[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    trigger: "reissue",
    groupIds: [engineeringGroup.id],
    personIds: expect.arrayContaining(["503", "504"]),
    dueDays: 14,
    dueOn: null,
    renewalIntervalMonths: 12,
    saveAsPolicyDefaults: true,
  });
  expect(createRequests[0]!.personIds).toHaveLength(2);
  await expect(recipientsTable).toContainText("Nadia Patel");

  // Merged renewal-round check: starting a renewal round after assign stays on the newly issued round after overview refresh.
  await ackRegion.getByRole("status").getByRole("button", { name: "Start renewal round", exact: true }).click();
  const renewalDialog = page.getByRole("alertdialog", { name: `Start renewal round for ${POLICY_TITLE}?` });
  await renewalDialog.getByRole("button", { name: "Start renewal round", exact: true }).click();
  await expect(summaryFacts).toContainText("Round 3");
  await expect(recipientsTable).toContainText("Nadia Patel");
  expect(createRequests[1]).toMatchObject({ trigger: "renewal" });

  await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements&status=overdue`);
  await expect.poll(() =>
    roundQueries.some((q) => q.includes("/distribution/rounds/") && q.includes("status=overdue")),
  ).toBe(true);

  // Merged exact-published-revision & legacy-history check (from policy-acknowledgements.spec.ts):
  // when a newer draft exists, operators retain revoked direct assignments and assign the in-force revision with idempotent retry.
  await page.unrouteAll({ behavior: "wait" });
  const draftRevision: Revision = {
    ...inForceRevision,
    revision: 3,
    state: "draft",
    content: "A newer draft revision that is not assigned to participants.",
    publication: null,
    review: null,
  };
  const draftPolicy: Policy = {
    ...policySummary,
    currentRevision: 3,
    currentState: "draft",
    latestPublishedRevision: inForceRevision.revision,
    inForceRevision: inForceRevision.revision,
  };
  const legacyRevoked: Assignment = {
    id: "35",
    policyId: POLICY_ID,
    revision: inForceRevision.revision,
    title: POLICY_TITLE,
    publishedAt: inForceRevision.publication!.publishedAt,
    recipientMemberId: "previous-staff",
    recipient: person("previous-staff", "Lena Fischer", false),
    assignedAt: "2026-12-03T02:00:00Z",
    active: false,
    acknowledgedAt: "2026-12-03T02:10:11.123456Z",
    dueOn: "2026-12-17",
    revisionDigest: revDigest,
    roundNumber: 1,
    state: "acknowledged",
  };
  const initialRoundRecipients: RoundRecipient[] = [
    {
      ...round1Recipients[0]!,
      id: "961",
      sourceKind: "direct",
      sourceGroupId: null,
      sourceGroupName: null,
      state: "pending",
      acknowledgedAt: null,
      acknowledgedRevisionDigest: null,
      dueOn: "2026-12-17",
      assignmentId: "38",
    },
  ];
  const initialRoundSummary = makeRoundSummary("811", 1, initialRoundRecipients, "initial");
  const initialRoundDetail: RoundDetail = {
    access: operator,
    policyId: POLICY_ID,
    policyTitle: POLICY_TITLE,
    round: initialRoundSummary,
    counts: initialRoundSummary.counts,
    recipients: initialRoundRecipients,
    nextBefore: null,
    snapshotHistory: [
      {
        id: "971",
        roundId: initialRoundSummary.id,
        recipientId: null,
        kind: "round_issued",
        detail: "Issued round 1 for revision 2",
        actorMemberId: operator.memberId,
        actor: person(operator.memberId, "Priya Shah"),
        recordedAt: "2026-12-03T02:00:00Z",
      },
    ],
    nextHistoryBefore: null,
    snapshotHistoryTotal: 1,
  };
  let initialIssued = false;
  let legacyReads = 0;
  let distributionReads = 0;
  const initialWrites: Schemas["CreatePolicyDistributionRound"][] = [];

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [draftPolicy], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, required: [], nextAfter: null } }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        policy: draftPolicy,
        currentRevision: draftRevision,
        lastPublishedRevision: inForceRevision,
        inForceRevision,
      },
    }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/comparison\\?`), (route) =>
    route.fulfill({
      json: {
        access: operator,
        from: inForceRevision,
        to: draftRevision,
        changes: [
          { kind: "removed", text: inForceRevision.content },
          { kind: "added", text: draftRevision.content },
        ],
      },
    }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) => {
    distributionReads += 1;
    const overview: DistributionOverview = {
      access: operator,
      policyId: POLICY_ID,
      inForceRevision: inForceRevision.revision,
      settings: { dueDays: 14, renewalIntervalMonths: null, updatedAt: null, updatedByMemberId: null, updatedBy: null },
      audienceRules: { groups: [], people: [] },
      rounds: initialIssued ? [initialRoundSummary] : [],
      nextBefore: null,
      latestOpenRoundId: initialIssued ? initialRoundSummary.id : null,
      latestOpenCounts: initialIssued ? initialRoundSummary.counts : null,
      renewalDueOn: null,
      legacyAssignmentsCount: 1,
      legacyAcknowledgedCount: 1,
    };
    return route.fulfill({ json: overview });
  });
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds`, (route) => {
    initialWrites.push(route.request().postDataJSON() as Schemas["CreatePolicyDistributionRound"]);
    if (initialWrites.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    initialIssued = true;
    return route.fulfill({ status: 201, json: initialRoundDetail });
  });
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds/${initialRoundSummary.id}*`, (route) =>
    route.fulfill({ json: initialRoundDetail }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/revisions/2/acknowledgements`, (route) => {
    legacyReads += 1;
    expect(route.request().method()).toBe("GET");
    return route.fulfill({ json: { access: operator, assignments: [legacyRevoked], nextBefore: null } });
  });
  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, groups: [], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policy-audience\/people(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, people: [directoryPeople[0]!], nextBefore: null } }),
  );

  await page.goto("/?view=policies");
  await page.getByRole("table", { name: "Policies" }).getByRole("button", { name: POLICY_TITLE, exact: true }).click();
  const current = page.getByRole("region", { name: "Current revision", exact: true });
  await expect(current).toContainText("Revision 3");
  expect(legacyReads + distributionReads).toBe(0);

  await page.getByRole("button", { name: "Acknowledgements", exact: true }).click();
  const legacyTable = ackRegion.getByRole("table", { name: "Direct policy acknowledgement assignments" });
  await expect(legacyTable).toContainText("Lena Fischer");
  await expect(legacyTable).toContainText("Acknowledged");
  expect(legacyReads).toBe(1);

  await page.getByRole("button", { name: "Assign", exact: true }).click();
  const draftAssignDrawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(draftAssignDrawer).toBeVisible();
  await draftAssignDrawer.getByRole("button", { name: /^People/ }).click();
  await page.getByRole("option", { name: /Marco Alvarez/ }).click();
  await page.keyboard.press("Escape");
  const assignSubmit = draftAssignDrawer.getByRole("button", { name: "Assign policy", exact: true });
  await assignSubmit.click();
  await expect(draftAssignDrawer.getByRole("alert").filter({ hasText: "Could not distribute this policy revision. Try again." })).toBeVisible();
  await assignSubmit.click();
  await expect(draftAssignDrawer).toHaveCount(0);
  await expect(notifications(page).getByText("Round 1 issued to 1 person.", { exact: true })).toBeVisible();
  await expect(recipientsTable).toContainText("Marco Alvarez");
  await expect(recipientsTable).toContainText("Pending");
  expect(initialWrites).toHaveLength(2);
  expect(initialWrites[1]).toEqual(initialWrites[0]);
  expect(initialWrites[1]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    trigger: "initial",
    groupIds: [],
    personIds: ["501"],
  });
});

test("operator reassigns a recipient, sends reminders, excludes with reason, and exports CSV and JSON", async ({
  page,
}) => {
  await routePolicyBase(page);

  let recipients = makeRound1Recipients();
  const events: Schemas["PolicyDistributionEvent"][] = [
    {
      id: "701",
      roundId: "801",
      recipientId: null,
      kind: "round_issued",
      detail: "Issued round 1",
      actorMemberId: operator.memberId,
      actor: person(operator.memberId, "Priya Shah"),
      recordedAt: "2026-11-01T09:05:00Z",
    },
  ];

  const currentDetail = (): RoundDetail => {
    const summary = makeRoundSummary("801", 1, recipients, "initial");
    return {
      access: operator,
      policyId: POLICY_ID,
      policyTitle: POLICY_TITLE,
      round: summary,
      counts: summary.counts,
      recipients,
      nextBefore: null,
      snapshotHistory: events,
      nextHistoryBefore: null,
      snapshotHistoryTotal: events.length,
    };
  };

  const reassignPayloads: Schemas["ReassignPolicyRecipient"][] = [];
  const remindPayloads: Schemas["RemindPolicyRoundRequest"][] = [];
  const exclusionPayloads: Schemas["CreatePolicyDirectoryExclusion"][] = [];
  const exportFormats: string[] = [];

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) => {
    const summary = makeRoundSummary("801", 1, recipients, "initial");
    return route.fulfill({
      json: {
        access: operator,
        policyId: POLICY_ID,
        inForceRevision: 2,
        settings: {
          dueDays: 14,
          renewalIntervalMonths: null,
          updatedAt: null,
          updatedByMemberId: null,
          updatedBy: null,
        },
        audienceRules: { groups: [], people: [] },
        rounds: [summary],
        nextBefore: null,
        latestOpenRoundId: summary.id,
        latestOpenCounts: summary.counts,
        renewalDueOn: null,
        legacyAssignmentsCount: 0,
        legacyAcknowledgedCount: 0,
      },
    });
  });

  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/801(?:\\?|$)`),
    (route) => route.fulfill({ json: currentDetail() }),
  );

  let failReassignConflictOnce = true;
  await page.route(
    `**/api/program/policies/${POLICY_ID}/distribution/rounds/801/recipients/902/reassign`,
    (route) => {
      const body = route.request().postDataJSON() as Schemas["ReassignPolicyRecipient"];
      reassignPayloads.push(body);
      if (failReassignConflictOnce) {
        failReassignConflictOnce = false;
        return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
      }
      recipients = [
        recipients[0]!,
        {
          ...recipients[1]!,
          state: "not_required",
          closedReason: body.reason ?? "Reassigned",
          closedAt: "2026-12-03T11:00:00Z",
        },
        recipients[2]!,
        {
          id: "904",
          personId: "504",
          memberId: "nadia-patel",
          displayName: "Nadia Patel",
          email: "nadia@northwind.example",
          sourceKind: "direct",
          sourceGroupId: null,
          sourceGroupName: null,
          addedAt: "2026-12-03T11:00:00Z",
          addedReason: "reassignment",
          dueOn: body.dueOn ?? "2026-12-24",
          assignmentId: "45",
          state: "pending",
          acknowledgedAt: null,
          acknowledgedRevisionDigest: null,
          closedReason: null,
          closedAt: null,
          lastRemindedAt: null,
          reminderCount: 0,
        },
      ];
      return route.fulfill({ json: currentDetail() });
    },
  );

  await page.route(
    `**/api/program/policies/${POLICY_ID}/distribution/rounds/801/remind`,
    (route) => {
      remindPayloads.push(route.request().postDataJSON() as Schemas["RemindPolicyRoundRequest"]);
      return route.fulfill({
        json: {
          access: operator,
          remindedCount: 2,
          alreadyRemindedTodayCount: 0,
          suppressedCount: 0,
          skippedClosedCount: 0,
        },
      });
    },
  );

  await page.route("**/api/program/policy-audience/exclusions", (route) => {
    const body = route.request().postDataJSON() as Schemas["CreatePolicyDirectoryExclusion"];
    exclusionPayloads.push(body);
    recipients = recipients.map((recipient) =>
      recipient.personId === body.personId
        ? {
            ...recipient,
            state: "excluded",
            closedReason: body.reason,
            closedAt: "2026-12-03T11:15:00Z",
          }
        : recipient,
    );
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        affectedRecipientsCount: 1,
        exclusion: {
          id: "601",
          personId: body.personId,
          memberId: null,
          personDisplayName: "Samira Khan",
          personEmail: "samira@northwind.example",
          policyId: POLICY_ID,
          policyTitle: POLICY_TITLE,
          reason: body.reason,
          active: true,
          excludedAt: "2026-12-03T11:15:00Z",
          excludedByMemberId: operator.memberId,
          excludedBy: person(operator.memberId, "Priya Shah"),
          endedAt: null,
          endedByMemberId: null,
          endedBy: null,
        },
      },
    });
  });

  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/801/export\\?`),
    (route) => {
      const format = new URL(route.request().url()).searchParams.get("format") ?? "csv";
      exportFormats.push(format);
      return route.fulfill({
        status: 200,
        headers: {
          "content-type": format === "csv" ? "text/csv; charset=utf-8" : "application/json",
          "content-disposition": `attachment; filename="policy-49-round-1.${format}"`,
        },
        body: format === "csv" ? "person,state\nMarco Alvarez,acknowledged\n" : JSON.stringify({ round: 1 }),
      });
    },
  );

  await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements`);
  const recipientsTable = page.getByRole("table", { name: "Policy acknowledgement recipients" });
  await expect(recipientsTable).toContainText("Elena Rostova");

  await recipientsTable.getByRole("button", { name: "Actions for Elena Rostova" }).click();
  await page.getByRole("menuitem", { name: "Reassign / change due date" }).click();
  const reassignDialog = page.getByRole("dialog", { name: "Reassign or change due date" });
  await expect(reassignDialog).toBeVisible();
  await reassignDialog.getByLabel("Due date (UTC)").fill("2026-12-24");
  await reassignDialog.getByLabel("Due date (UTC)").press("Enter");
  await reassignDialog.getByRole("button", { name: /^Reassign to another person/ }).click();
  await page.getByRole("option", { name: /Nadia Patel/ }).click();
  await reassignDialog.getByLabel("Reason").fill("Role transfer to legal");
  await reassignDialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(reassignDialog.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await reassignDialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(reassignDialog).toHaveCount(0);

  expect(reassignPayloads).toHaveLength(2);
  expect(reassignPayloads[1]!.requestId).not.toBe(reassignPayloads[0]!.requestId);
  expect(reassignPayloads[1]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    dueOn: "2026-12-24",
    replacementPersonId: "504",
    reason: "Role transfer to legal",
  });
  await expect(recipientsTable).toContainText("Nadia Patel");

  await page.getByRole("button", { name: "Send reminders", exact: true }).click();
  await expect.poll(() => remindPayloads.length).toBe(1);
  expect(remindPayloads[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
  });

  await recipientsTable.getByRole("button", { name: "Actions for Samira Khan" }).click();
  await page.getByRole("menuitem", { name: "Exclude with reason" }).click();
  const excludeDialog = page.getByRole("dialog", { name: "Exclude Samira Khan?" });
  await expect(excludeDialog).toBeVisible();
  await excludeDialog.getByLabel("Exclusion reason").fill("External contractor outside scope");
  await excludeDialog.getByRole("button", { name: "Exclude person", exact: true }).click();
  await expect(excludeDialog).toHaveCount(0);

  expect(exclusionPayloads).toHaveLength(1);
  expect(exclusionPayloads[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    personId: "503",
    policyId: POLICY_ID,
    reason: "External contractor outside scope",
  });

  await page.getByRole("button", { name: "More acknowledgement actions" }).click();
  await page.getByRole("menuitem", { name: "Export CSV" }).click();
  await expect.poll(() => exportFormats).toEqual(["csv"]);

  await page.getByRole("button", { name: "More acknowledgement actions" }).click();
  await page.getByRole("menuitem", { name: "Export JSON" }).click();
  await expect.poll(() => exportFormats).toEqual(["csv", "json"]);
});
