import { createHash } from "node:crypto";
import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  PolicyDistributionOverview,
  PolicyDistributionRoundDetail,
} from "../src/policy-acknowledgements/transport";
import { person } from "./support/people";
import { refusedSave } from "./support/refusedSave";
import { notifications } from "./support/toast";

type Schemas = components["schemas"];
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
const participant: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "marco-alvarez",
  role: "participant",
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
      renewalDueOn: null,
      legacyAssignmentsCount: 0,
      legacyAcknowledgedCount: 0,
    };
    return route.fulfill({ json: overview });
  });

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds`, (route) => {
    const body = route.request().postDataJSON() as Schemas["CreatePolicyDistributionRound"];
    createRequests.push(body);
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
    const round2Summary = makeRoundSummary("802", 2, round2Recipients, "reissue");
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
  await page.getByRole("tab", { name: "Acknowledgements", exact: true }).click();

  const ackRegion = page.getByRole("region", { name: "Distribution", exact: true });
  await expect(ackRegion.getByRole("button", { name: "View acknowledgements" })).toHaveCount(0);
  const summaryFacts = ackRegion.getByLabel("Round acknowledgement summary");
  await expect(summaryFacts).toContainText("1 of 3");
  await expect(summaryFacts).toContainText("Overdue");
  await expect(summaryFacts).toContainText("1 recipient");
  // The round's number is read once, in the round selector under the summary.
  await expect(summaryFacts).not.toContainText("Round 1");
  await expect(ackRegion.getByRole("combobox", { name: "Distribution round", exact: true })).toContainText("Round 1");

  const recipientsTable = ackRegion.getByRole("table", {
    name: "Policy acknowledgement recipients",
  });
  await expect(recipientsTable).toContainText("Marco Alvarez");
  await expect(recipientsTable).toContainText("Elena Rostova");
  await expect(recipientsTable).toContainText("Samira Khan");
  await expect(
    page.getByRole("table", { name: "Round history" }),
  ).toContainText("Issued round 1");

  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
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

  await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements&status=overdue`);
  await expect.poll(() =>
    roundQueries.some((q) => q.includes("/distribution/rounds/") && q.includes("status=overdue")),
  ).toBe(true);
});

test("a refused Assign policy keeps the drawer with the chosen person, and the retry after signing in again saves it", async ({ page }) => {
  await routePolicyBase(page);
  const refusal = await refusedSave(page, operator);
  const round1Recipients = makeRound1Recipients();
  const round1 = makeRoundSummary("801", 1, round1Recipients, "initial");
  const round2Recipients = round1Recipients.map((recipient, idx) => ({ ...recipient, id: `92${idx + 1}` }));
  const round2 = makeRoundSummary("802", 2, round2Recipients, "reissue");
  const detail = (round: RoundSummary, recipients: RoundRecipient[]): RoundDetail => ({
    access: operator, policyId: POLICY_ID, policyTitle: POLICY_TITLE, round, counts: round.counts, recipients,
    nextBefore: null, snapshotHistory: [], nextHistoryBefore: null, snapshotHistoryTotal: 0,
  });
  let rounds: RoundSummary[] = [round1];
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) => route.fulfill({ json: {
    access: operator, policyId: POLICY_ID, inForceRevision: 2,
    settings: {
      dueDays: 14, renewalIntervalMonths: 12, updatedAt: "2026-11-01T09:05:00Z", updatedByMemberId: operator.memberId,
      updatedBy: person(operator.memberId, "Priya Shah"),
    },
    audienceRules: { groups: [], people: [] }, rounds, nextBefore: null, latestOpenRoundId: rounds[0]?.id ?? null,
    latestOpenCounts: rounds[0]?.counts ?? null, renewalDueOn: null, legacyAssignmentsCount: 0, legacyAcknowledgedCount: 0,
  } satisfies DistributionOverview }));
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds`, (route) => refusal.answer(route, () => {
    rounds = [round2, round1];
    return route.fulfill({ status: 201, json: detail(round2, round2Recipients) });
  }));
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/(\\d+)(?:\\?|$)`), (route) => {
    const roundId = new URL(route.request().url()).pathname.split("/").at(-1);
    return route.fulfill({ json: roundId === "802" ? detail(round2, round2Recipients) : detail(round1, round1Recipients) });
  });

  await page.goto(`/policies?policy=${POLICY_ID}`);
  await page.getByRole("tab", { name: "Acknowledgements", exact: true }).click();
  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Assign policy" });
  await drawer.getByRole("button", { name: /^People/ }).click();
  await page.getByRole("option", { name: /Nadia Patel/ }).click();
  await page.keyboard.press("Escape");
  await expect(drawer).toContainText("Nadia Patel");

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Assign policy", exact: true }).click(),
    expectKept: () => expect(drawer).toContainText("Nadia Patel"),
  });
  expect(refusal.bodies.at(-1)).toMatchObject({ personIds: ["504"] });
});

/** Routes the policy's distribution with round 1 open, as the reassign and directory journeys below need it. */
async function routeOpenRound(page: Page) {
  const round1Recipients = makeRound1Recipients();
  const round1 = makeRoundSummary("801", 1, round1Recipients, "initial");
  const detail: RoundDetail = {
    access: operator, policyId: POLICY_ID, policyTitle: POLICY_TITLE, round: round1, counts: round1.counts,
    recipients: round1Recipients, nextBefore: null, snapshotHistory: [], nextHistoryBefore: null, snapshotHistoryTotal: 0,
  };
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) => route.fulfill({ json: {
    access: operator, policyId: POLICY_ID, inForceRevision: 2,
    settings: { dueDays: 14, renewalIntervalMonths: null, updatedAt: null, updatedByMemberId: null, updatedBy: null },
    audienceRules: { groups: [], people: [] }, rounds: [round1], nextBefore: null, latestOpenRoundId: round1.id,
    latestOpenCounts: round1.counts, renewalDueOn: null, legacyAssignmentsCount: 0, legacyAcknowledgedCount: 0,
  } satisfies DistributionOverview }));
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/801(?:\\?|$)`), (route) =>
    route.fulfill({ json: detail }));
  return detail;
}

test("a refused reassignment keeps the drawer with the chosen person, and the retry after signing in again saves it", async ({ page }) => {
  await routePolicyBase(page);
  const refusal = await refusedSave(page, operator);
  const detail = await routeOpenRound(page);
  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds/801/recipients/902/reassign`, (route) =>
    refusal.answer(route, () => route.fulfill({ json: detail })));

  await page.goto(`/policies?policy=${POLICY_ID}`);
  await page.getByRole("tab", { name: "Acknowledgements", exact: true }).click();
  const recipientsTable = page.getByRole("table", { name: "Policy acknowledgement recipients" });
  await recipientsTable.getByRole("button", { name: "Actions for Elena Rostova", exact: true }).click();
  await page.getByRole("menuitem", { name: "Reassign / change due date" }).click();
  const drawer = page.getByRole("dialog", { name: "Reassign or change due date" });
  await drawer.getByRole("button", { name: /^Reassign to another person/ }).click();
  await page.getByRole("option", { name: /Nadia Patel/ }).click();
  await expect(drawer).toContainText("Nadia Patel");

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Save changes", exact: true }).click(),
    expectKept: () => expect(drawer).toContainText("Nadia Patel"),
  });
  expect(refusal.bodies.at(-1)).toMatchObject({ replacementPersonId: "504" });
});

test("a refused New audience group keeps what was typed, and closing it without a retry hands the refusal to the page", async ({ page }) => {
  await routePolicyBase(page);
  const refusal = await refusedSave(page, operator);
  await routeOpenRound(page);
  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) => route.request().method() === "POST"
    ? refusal.answer(route, () => route.fulfill({ status: 500, json: { error: "unexpected" } }))
    : route.fulfill({ json: { access: operator, groups: [engineeringGroup], nextBefore: null } }));

  await page.goto(`/policies?policy=${POLICY_ID}`);
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Audience directory & exclusions" }).click();
  await page.getByRole("dialog", { name: "Audience directory & exclusions" }).getByRole("button", { name: "New group", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "New audience group" });
  const name = drawer.getByLabel("Group name");
  await name.fill("Operations");

  await refusal.runClose({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Create group", exact: true }).click(),
    expectKept: () => expect(name).toHaveValue("Operations"),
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

test("policy distribution overlays restore keyboard focus to their invoking triggers on close", async ({ page }) => {
    await routePolicyBase(page);

    const recipients = makeRound1Recipients();
    const summary = makeRoundSummary("801", 1, recipients, "initial");
    const detail: RoundDetail = {
      access: operator,
      policyId: POLICY_ID,
      policyTitle: POLICY_TITLE,
      round: summary,
      counts: summary.counts,
      recipients,
      nextBefore: null,
      snapshotHistory: [],
      nextHistoryBefore: null,
      snapshotHistoryTotal: 0,
    };

    await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) =>
      route.fulfill({
        json: {
          access: operator,
          policyId: POLICY_ID,
          inForceRevision: 2,
          settings: {
            dueDays: 14,
            renewalIntervalMonths: 12,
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
      }),
    );
    await page.route(
      new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/801(?:\\?|$)`),
      (route) => route.fulfill({ json: detail }),
    );

    await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements`);
    const ackRegion = page.getByRole("region", { name: "Distribution", exact: true });
    const recipientsTable = ackRegion.getByRole("table", { name: "Policy acknowledgement recipients" });
    await expect(recipientsTable).toContainText("Elena Rostova");

    const assignButton = page.getByRole("button", { name: "Assign policy", exact: true });
    await assignButton.click();
    const assignDrawer = page.getByRole("dialog", { name: "Assign policy" });
    await expect(assignDrawer).toBeVisible();
    await expect(assignDrawer.getByRole("button", { name: /^People/ })).toBeEnabled();
    await page.keyboard.press("Escape");
    await expect(assignDrawer).toHaveCount(0);
    await expect(assignButton).toBeFocused();

    const morePolicyButton = page.getByRole("button", { name: "More policy actions", exact: true });
    await morePolicyButton.click();
    await page.getByRole("menuitem", { name: "Distribution settings" }).click();
    const settingsDialog = page.getByRole("dialog", { name: "Distribution settings" });
    await expect(settingsDialog).toBeVisible();
    await expect(settingsDialog.getByRole("button", { name: "Save settings", exact: true })).toBeEnabled();
    await page.keyboard.press("Escape");
    await expect(settingsDialog).toHaveCount(0);
    await expect(morePolicyButton).toBeFocused();

    const elenaActions = recipientsTable.getByRole("button", { name: "Actions for Elena Rostova", exact: true });
    await elenaActions.click();
    await page.getByRole("menuitem", { name: "Reassign / change due date" }).click();
    const reassignDialog = page.getByRole("dialog", { name: "Reassign or change due date" });
    await expect(reassignDialog).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(reassignDialog).toHaveCount(0);
    await expect(elenaActions).toBeFocused();

    const samiraActions = recipientsTable.getByRole("button", { name: "Actions for Samira Khan", exact: true });
    await samiraActions.click();
    await page.getByRole("menuitem", { name: "Exclude with reason" }).click();
    const excludeDialog = page.getByRole("dialog", { name: "Exclude Samira Khan?" });
    await expect(excludeDialog).toBeVisible();
    await excludeDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(excludeDialog).toHaveCount(0);
    await expect(samiraActions).toBeFocused();

    const renewalButton = ackRegion.getByRole("button", { name: "Start renewal round", exact: true });
    await renewalButton.click();
    const renewalDialog = page.getByRole("alertdialog", { name: `Start renewal round for ${POLICY_TITLE}?` });
    await expect(renewalDialog).toBeVisible();
    await renewalDialog.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(renewalDialog).toHaveCount(0);
    await expect(renewalButton).toBeFocused();

    const moreAckButton = ackRegion.getByRole("button", { name: "More acknowledgement actions", exact: true });
    await moreAckButton.click();
    await page.getByRole("menuitem", { name: "Add recipients to round" }).click();
    const addDialog = page.getByRole("dialog", { name: "Add recipients to round 1" });
    await expect(addDialog).toBeVisible();
    await expect(addDialog.getByRole("button", { name: /^People/ })).toBeEnabled();
    await page.keyboard.press("Escape");
    await expect(addDialog).toHaveCount(0);
    await expect(moreAckButton).toBeFocused();
});

test("policy library handles 404 and page-2 deep links and closes cleanly via browser back and sidebar navigation", async ({
  page,
}) => {
  const newerPolicy: Policy = {
    ...policySummary,
    id: "50",
    title: "Data retention policy",
  };
  const newerRevision: Revision = {
    ...inForceRevision,
    policyId: "50",
    title: "Data retention policy",
  };

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "50") {
      return route.fulfill({
        json: { access: operator, policies: [policySummary], nextBefore: null },
      });
    }
    return route.fulfill({
      json: { access: operator, policies: [newerPolicy], nextBefore: "50" },
    });
  });
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, required: [], nextAfter: null } }),
  );
  await page.route("**/api/program/policies/999999", (route) =>
    route.fulfill({ status: 404, json: { error: "not_found" } }),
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
  await page.route("**/api/program/policies/50", (route) =>
    route.fulfill({
      json: {
        access: operator,
        policy: newerPolicy,
        currentRevision: newerRevision,
        lastPublishedRevision: newerRevision,
        inForceRevision: newerRevision,
      },
    }),
  );

  // 404 deep-linked policy shows not-found state with a link back to the Policies register.
  await page.goto("/policies?policy=999999&tab=acknowledgements");
  await expect(page.getByRole("heading", { level: 2, name: "Policy not found", exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Policies unavailable" })).toHaveCount(0);
  const backLink = page.getByRole("link", { name: "Back to policies", exact: true });
  await expect(backLink).toHaveAttribute("href", "/policies");
  await backLink.click();
  await expect(page).toHaveURL(/\/policies$/);

  const registerTable = page.getByRole("table", { name: "Policies" });
  await expect(registerTable).toBeVisible();
  await expect(registerTable).toContainText("Data retention policy");
  await registerTable.getByRole("link", { name: "Data retention policy", exact: true }).click();
  await page.getByRole("dialog", { name: "Data retention policy" }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(/\/policies\/50$/);
  await expect(
    page.getByRole("heading", { level: 1, name: "Data retention policy", exact: true }),
  ).toBeVisible();

  await page.goBack();
  await expect(page).toHaveURL(/\/policies$/);
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();

  // Direct deep-link to a page-2 policy loads that record immediately.
  await page.goto(`/policies?policy=${POLICY_ID}`);
  await expect(page.getByRole("heading", { level: 1, name: POLICY_TITLE, exact: true })).toBeVisible();

  // Clicking Policies in sidebar navigation returns cleanly to the register instead of reopening.
  await page
    .getByRole("navigation", { name: "Workspace navigation", exact: true })
    .getByRole("link", { name: "Policies", exact: true })
    .click();
  await expect(page).toHaveURL(/\/policies$/);
  await expect(page.getByRole("heading", { level: 1, name: "Policies", exact: true })).toBeVisible();
});

test("starting a renewal round after assign stays on round 2 and switching to a failing round clears stale rows until retry", async ({
  page,
}) => {
  await routePolicyBase(page);

  const round1Recipients = makeRound1Recipients();
  const round1Summary: RoundSummary = {
    ...makeRoundSummary("801", 1, round1Recipients, "initial"),
    renewalDue: true,
    nextRenewalOn: "2026-12-01",
  };
  const round2Recipients: RoundRecipient[] = [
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
  const round2Summary = makeRoundSummary("802", 2, round2Recipients, "renewal");

  let rounds: RoundSummary[] = [];
  const roundDetails = new Map<string, RoundDetail>();
  let failRound1Once = false;
  const roundRequests: string[] = [];

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution`, (route) => {
    const overview: DistributionOverview = {
      access: operator,
      policyId: POLICY_ID,
      inForceRevision: 2,
      settings: {
        dueDays: 14,
        renewalIntervalMonths: 12,
        updatedAt: "2026-12-01T09:00:00Z",
        updatedByMemberId: operator.memberId,
        updatedBy: person(operator.memberId, "Priya Shah"),
      },
      audienceRules: {
        groups:
          rounds.length > 0
            ? [
                {
                  id: engineeringGroup.id,
                  name: engineeringGroup.name,
                  memberCount: engineeringGroup.memberCount,
                },
              ]
            : [],
        people: [],
      },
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
    if (body.trigger === "renewal") {
      const detail: RoundDetail = {
        access: operator,
        policyId: POLICY_ID,
        policyTitle: POLICY_TITLE,
        round: round2Summary,
        counts: round2Summary.counts,
        recipients: round2Recipients,
        nextBefore: null,
        snapshotHistory: [],
        nextHistoryBefore: null,
        snapshotHistoryTotal: 0,
      };
      rounds = [round2Summary, round1Summary];
      roundDetails.set("802", detail);
      return route.fulfill({ status: 201, json: detail });
    }
    const detail: RoundDetail = {
      access: operator,
      policyId: POLICY_ID,
      policyTitle: POLICY_TITLE,
      round: round1Summary,
      counts: round1Summary.counts,
      recipients: round1Recipients,
      nextBefore: null,
      snapshotHistory: [],
      nextHistoryBefore: null,
      snapshotHistoryTotal: 0,
    };
    rounds = [round1Summary];
    roundDetails.set("801", detail);
    return route.fulfill({ status: 201, json: detail });
  });

  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/(\\d+)(?:\\?|$)`),
    (route) => {
      const roundId = new URL(route.request().url()).pathname.split("/").at(-1)!;
      roundRequests.push(roundId);
      if (roundId === "801" && failRound1Once) {
        failRound1Once = false;
        return route.fulfill({ status: 500, json: { error: "internal_error" } });
      }
      return route.fulfill({ json: roundDetails.get(roundId)! });
    },
  );

  await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements`);
  await expect(page.getByRole("heading", { name: "No distribution rounds yet" })).toBeVisible();

  // Assign Round 1 via header button (sets preferredRoundId="801").
  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
  const assignDrawer = page.getByRole("dialog", { name: "Assign policy" });
  await assignDrawer.getByRole("button", { name: /^Audience groups/ }).click();
  await page.getByRole("option", { name: /Engineering/ }).click();
  await page.keyboard.press("Escape");
  await assignDrawer.getByRole("button", { name: "Assign policy", exact: true }).click();

  const ackRegion = page.getByRole("region", { name: "Distribution", exact: true });
  await expect(ackRegion.getByRole("combobox", { name: "Distribution round", exact: true })).toContainText("Round 1");

  // Trigger renewal round -> must stay on Round 2 after overview refresh (not snap back to Round 1).
  await ackRegion.getByRole("status").getByRole("button", { name: "Start renewal round", exact: true }).click();
  const renewalDialog = page.getByRole("alertdialog", { name: `Start renewal round for ${POLICY_TITLE}?` });
  await renewalDialog.getByRole("button", { name: "Start renewal round", exact: true }).click();
  await expect(ackRegion.getByRole("combobox", { name: "Distribution round", exact: true })).toContainText("Round 2");
  await expect(
    ackRegion.getByRole("table", { name: "Policy acknowledgement recipients" }),
  ).toContainText("Nadia Patel");

  // Switching to Round 1 when its read fails must hide stale Round 2 rows and retry Round 1 on click.
  failRound1Once = true;
  roundRequests.length = 0;
  await ackRegion.getByRole("combobox", { name: "Distribution round", exact: true }).click();
  await page.getByRole("option", { name: /Round 1/ }).click();
  await expect(ackRegion.getByRole("alert")).toContainText("Could not load recipients for this round");
  await expect(
    ackRegion.getByRole("table", { name: "Policy acknowledgement recipients" }),
  ).toHaveCount(0);

  await ackRegion.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(
    ackRegion.getByRole("table", { name: "Policy acknowledgement recipients" }),
  ).toContainText("Elena Rostova");
  expect(roundRequests).toEqual(["801", "801"]);
});

test("missing deep-linked assignment handles unavailable ID cleanly without infinite paging", async ({
  page,
}) => {
  const assignment2: Schemas["PolicyAcknowledgementAssignment"] = {
    id: "20",
    policyId: POLICY_ID,
    revision: 2,
    title: POLICY_TITLE,
    publishedAt: inForceRevision.publication!.publishedAt,
    recipientMemberId: participant.memberId,
    recipient: person(participant.memberId, "Marco Alvarez"),
    assignedAt: "2026-12-02T09:00:00Z",
    active: true,
    acknowledgedAt: null,
    dueOn: "2026-12-16",
    revisionDigest: revDigest,
    roundNumber: 1,
    state: "pending",
  };
  const assignment1: Schemas["PolicyAcknowledgementAssignment"] = {
    ...assignment2,
    id: "10",
    title: "Older assigned policy",
    assignedAt: "2026-11-01T09:00:00Z",
  };

  let listRequests = 0;
  await page.route("**/api/session", (route) => route.fulfill({ json: participant }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/policy-acknowledgements(?:\?|$)/, (route) => {
    listRequests += 1;
    const before = new URL(route.request().url()).searchParams.get("before");
    if (before === "20") {
      return route.fulfill({
        json: { access: participant, assignments: [assignment1], nextBefore: null },
      });
    }
    return route.fulfill({
      json: { access: participant, assignments: [assignment2], nextBefore: "20" },
    });
  });

  await page.goto("/assigned-policies?assignment=999");
  await expect(notifications(page).getByText("This assignment is unavailable.", { exact: true })).toBeVisible();
  await expect(page).toHaveURL(/\/assigned-policies$/);
  await expect(page.getByText(POLICY_TITLE)).toBeVisible();
  expect(listRequests).toBeLessThanOrEqual(2);
});

test("pages snapshot history with historyBefore cursors, loads older rounds, and accepts due windows beyond 365 days", async ({
  page,
}) => {
  await routePolicyBase(page);

  const recipients = makeRound1Recipients();
  const round2Summary = makeRoundSummary("802", 2, recipients, "reissue");
  const round1Summary = makeRoundSummary("801", 1, recipients, "initial");
  const page1Events: Schemas["PolicyDistributionEvent"][] = [
    {
      id: "703",
      roundId: "802",
      recipientId: null,
      kind: "recipient_reminded",
      detail: "Sent reminder to Elena Rostova",
      actorMemberId: operator.memberId,
      actor: person(operator.memberId, "Priya Shah"),
      recordedAt: "2026-12-03T11:00:00Z",
    },
    {
      id: "702",
      roundId: "802",
      recipientId: null,
      kind: "joiner_added",
      detail: "Added Samira Khan to round 2",
      actorMemberId: operator.memberId,
      actor: person(operator.memberId, "Priya Shah"),
      recordedAt: "2026-12-02T10:00:00Z",
    },
  ];
  const page2Events: Schemas["PolicyDistributionEvent"][] = [
    {
      id: "701",
      roundId: "802",
      recipientId: null,
      kind: "round_issued",
      detail: "Issued round 2 initial snapshot",
      actorMemberId: operator.memberId,
      actor: person(operator.memberId, "Priya Shah"),
      recordedAt: "2026-12-01T09:00:00Z",
    },
  ];

  const distributionCursors: Array<string | null> = [];
  const historyCursors: Array<string | null> = [];
  const settingsPayloads: Schemas["UpdatePolicyDistributionSettings"][] = [];

  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution(?:\\?|$)`), (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    distributionCursors.push(before);
    const overview: DistributionOverview = {
      access: operator,
      policyId: POLICY_ID,
      inForceRevision: 2,
      settings: {
        dueDays: 14,
        renewalIntervalMonths: 12,
        updatedAt: null,
        updatedByMemberId: null,
        updatedBy: null,
      },
      audienceRules: { groups: [], people: [] },
      rounds: before === "802" ? [round1Summary] : [round2Summary],
      nextBefore: before === "802" ? null : "802",
      latestOpenRoundId: round2Summary.id,
      latestOpenCounts: round2Summary.counts,
      renewalDueOn: null,
      legacyAssignmentsCount: 0,
      legacyAcknowledgedCount: 0,
    };
    return route.fulfill({ json: overview });
  });

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/settings`, (route) => {
    const body = route.request().postDataJSON() as Schemas["UpdatePolicyDistributionSettings"];
    settingsPayloads.push(body);
    const overview: DistributionOverview = {
      access: operator,
      policyId: POLICY_ID,
      inForceRevision: 2,
      settings: {
        dueDays: body.dueDays ?? null,
        renewalIntervalMonths: body.renewalIntervalMonths ?? null,
        updatedAt: "2026-12-04T09:00:00Z",
        updatedByMemberId: operator.memberId,
        updatedBy: person(operator.memberId, "Priya Shah"),
      },
      audienceRules: { groups: [], people: [] },
      rounds: [round2Summary],
      nextBefore: "802",
      latestOpenRoundId: round2Summary.id,
      latestOpenCounts: round2Summary.counts,
      renewalDueOn: null,
      legacyAssignmentsCount: 0,
      legacyAcknowledgedCount: 0,
    };
    return route.fulfill({ json: overview });
  });

  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/801(?:\\?|$)`),
    (route) => {
      const detail: RoundDetail = {
        access: operator,
        policyId: POLICY_ID,
        policyTitle: POLICY_TITLE,
        round: round1Summary,
        counts: round1Summary.counts,
        recipients,
        nextBefore: null,
        snapshotHistory: [
          {
            id: "700",
            roundId: "801",
            recipientId: null,
            kind: "round_issued",
            detail: "Issued round 1 initial snapshot",
            actorMemberId: operator.memberId,
            actor: person(operator.memberId, "Priya Shah"),
            recordedAt: "2026-11-01T09:05:00Z",
          },
        ],
        nextHistoryBefore: null,
        snapshotHistoryTotal: 1,
      };
      return route.fulfill({ json: detail });
    },
  );

  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/802(?:\\?|$)`),
    (route) => {
      const historyBefore = new URL(route.request().url()).searchParams.get("historyBefore");
      historyCursors.push(historyBefore);
      const detail: RoundDetail = {
        access: operator,
        policyId: POLICY_ID,
        policyTitle: POLICY_TITLE,
        round: round2Summary,
        counts: round2Summary.counts,
        recipients,
        nextBefore: null,
        snapshotHistory: historyBefore === "702" ? page2Events : page1Events,
        nextHistoryBefore: historyBefore === "702" ? null : "702",
        snapshotHistoryTotal: 3,
      };
      return route.fulfill({ json: detail });
    },
  );

  await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements`);
  const historyRegion = page.getByRole("region", { name: "Round history (3)", exact: true });
  await expect(historyRegion).toBeVisible();
  const historyTable = historyRegion.getByRole("table", { name: "Round history" });
  await expect(historyTable).toContainText("Sent reminder to Elena Rostova");
  await expect(historyTable).not.toContainText("Issued round 2 initial snapshot");

  const historyNav = historyRegion.getByRole("navigation", { name: "Round history pages" });
  await historyNav.getByRole("button", { name: "Go to next page" }).click();
  await expect(historyTable).toContainText("Issued round 2 initial snapshot");
  expect(historyCursors).toEqual([null, "702"]);

  await historyNav.getByRole("button", { name: "Go to previous page" }).click();
  await expect(historyTable).toContainText("Sent reminder to Elena Rostova");
  expect(historyCursors).toEqual([null, "702", null]);

  // Load older rounds using the overview `nextBefore` cursor and select page-2 Round 1.
  const ackRegion = page.getByRole("region", { name: "Distribution", exact: true });
  const loadOlderRoundsButton = ackRegion.getByRole("button", { name: "Load older rounds", exact: true });
  await expect(loadOlderRoundsButton).toBeVisible();
  await loadOlderRoundsButton.click();
  await expect(loadOlderRoundsButton).toHaveCount(0);
  expect(distributionCursors).toEqual([null, "802"]);
  await ackRegion.getByRole("combobox", { name: "Distribution round", exact: true }).click();
  const round1Option = page.getByRole("option", { name: /Round 1/ });
  await expect(round1Option).toBeVisible();
  await round1Option.click();
  await expect(ackRegion.getByRole("combobox", { name: "Distribution round", exact: true })).toContainText("Round 1");
  await expect(page.getByRole("table", { name: "Round history" })).toContainText(
    "Issued round 1 initial snapshot",
  );

  // Distribution settings accept due windows > 365 days and renewal intervals > 60 months,
  // and refreshing overview keeps page-2 Round 1 loaded and selected without re-showing Load older rounds.
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Distribution settings" }).click();
  const settingsDialog = page.getByRole("dialog", { name: "Distribution settings" });
  await expect(settingsDialog).toBeVisible();
  await expect(settingsDialog.getByLabel("Due window (days)")).toHaveValue("14");
  await settingsDialog.getByLabel("Due window (days)").fill("400");
  await settingsDialog.getByLabel("Periodic renewal interval (months)").fill("72");
  const saveSettingsButton = settingsDialog.getByRole("button", { name: "Save settings", exact: true });
  await expect(saveSettingsButton).toBeEnabled();
  await saveSettingsButton.click();
  await expect(settingsDialog).toHaveCount(0);
  expect(settingsPayloads).toHaveLength(1);
  expect(settingsPayloads[0]).toMatchObject({
    dueDays: 400,
    renewalIntervalMonths: 72,
  });
  await expect.poll(() => distributionCursors.length).toBeGreaterThanOrEqual(3);
  await expect(ackRegion.getByRole("combobox", { name: "Distribution round", exact: true })).toContainText("Round 1");
  await expect(page.getByRole("table", { name: "Round history" })).toContainText(
    "Issued round 1 initial snapshot",
  );
  await expect(loadOlderRoundsButton).toHaveCount(0);
});

test("pages a round's recipients and history by number and a page that fails keeps the rows read last above its own Retry", async ({
  page,
}) => {
  await routePolicyBase(page);

  const recipients = makeRound1Recipients();
  const round = makeRoundSummary("801", 1, recipients);
  const event = (id: string, detail: string): Schemas["PolicyDistributionEvent"] => ({
    id,
    roundId: round.id,
    recipientId: null,
    kind: "recipient_reminded",
    detail,
    actorMemberId: operator.memberId,
    actor: person(operator.memberId, "Priya Shah"),
    recordedAt: "2026-12-03T11:00:00Z",
  });

  const reads: Array<{ before: string | null; historyBefore: string | null; q: string | null }> = [];
  let failRecipientsOnce = true;
  let failHistoryOnce = true;

  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution(?:\\?|$)`), (route) => {
    const overview: DistributionOverview = {
      access: operator,
      policyId: POLICY_ID,
      inForceRevision: 2,
      settings: { dueDays: 14, renewalIntervalMonths: 12, updatedAt: null, updatedByMemberId: null, updatedBy: null },
      audienceRules: { groups: [], people: [] },
      rounds: [round],
      nextBefore: null,
      latestOpenRoundId: round.id,
      latestOpenCounts: round.counts,
      renewalDueOn: null,
      legacyAssignmentsCount: 0,
      legacyAcknowledgedCount: 0,
    };
    return route.fulfill({ json: overview });
  });
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/801(?:\\?|$)`), (route) => {
    const params = new URL(route.request().url()).searchParams;
    const before = params.get("before");
    const historyBefore = params.get("historyBefore");
    const q = params.get("q");
    reads.push({ before, historyBefore, q });
    if (before === "902" && failRecipientsOnce) {
      failRecipientsOnce = false;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    if (historyBefore === "701" && failHistoryOnce) {
      failHistoryOnce = false;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    const rows = q
      ? recipients.filter((recipient) => recipient.displayName.includes(q))
      : before === "902"
        ? recipients.slice(2)
        : recipients.slice(0, 2);
    const detail: RoundDetail = {
      access: operator,
      policyId: POLICY_ID,
      policyTitle: POLICY_TITLE,
      round,
      counts: round.counts,
      recipients: rows,
      nextBefore: !q && before === null ? "902" : null,
      snapshotHistory: historyBefore === "701" ? [event("700", "Added the first recipient")] : [event("702", "Sent reminder to Elena Rostova"), event("701", "Added Samira Khan")],
      nextHistoryBefore: historyBefore === null ? "701" : null,
      snapshotHistoryTotal: 3,
    };
    return route.fulfill({ json: detail });
  });

  await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements`);
  const region = page.getByRole("region", { name: "Distribution", exact: true });
  const table = region.getByRole("table", { name: "Policy acknowledgement recipients" });
  const recipientPages = region.getByRole("navigation", { name: "Recipient pages" });
  const next = recipientPages.getByRole("button", { name: "Go to next page" });
  const previous = recipientPages.getByRole("button", { name: "Go to previous page" });
  await expect(table).toContainText("Marco Alvarez");
  await expect(table).not.toContainText("Samira Khan");
  await expect(previous).toBeDisabled();

  // The page that fails keeps page 1 on screen and offers Retry in place of a toast.
  await next.click();
  const retry = region.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(table).toContainText("Marco Alvarez");
  await expect(table).not.toContainText("Samira Khan");
  await retry.click();
  await expect(table).toContainText("Samira Khan");
  await expect(table).not.toContainText("Marco Alvarez");
  await expect(retry).toHaveCount(0);
  await expect(next).toBeDisabled();

  await previous.click();
  await expect(table).toContainText("Marco Alvarez");
  await expect(table).not.toContainText("Samira Khan");
  expect(reads.map((read) => read.before)).toEqual([null, "902", "902", null]);

  // A changed search starts again on the first page, which has no pager when it holds the one page.
  await next.click();
  await expect(table).toContainText("Samira Khan");
  await region.getByLabel("Search recipients").fill("Elena");
  await expect(table).toContainText("Elena Rostova");
  await expect(table).not.toContainText("Samira Khan");
  await expect(recipientPages).toHaveCount(0);
  expect(reads.at(-1)).toMatchObject({ before: null, q: "Elena" });
  await region.getByLabel("Search recipients").fill("");
  await expect(table).toContainText("Marco Alvarez");

  // Round history fails and recovers the same way, and leaves the recipients where they are.
  const historyRegion = page.getByRole("region", { name: "Round history (3)", exact: true });
  const historyTable = historyRegion.getByRole("table", { name: "Round history" });
  const historyPages = historyRegion.getByRole("navigation", { name: "Round history pages" });
  await expect(historyTable).toContainText("Sent reminder to Elena Rostova");
  await historyPages.getByRole("button", { name: "Go to next page" }).click();
  const historyRetry = historyRegion.getByRole("button", { name: "Retry", exact: true });
  await expect(historyRetry).toBeVisible();
  await expect(historyTable).toContainText("Sent reminder to Elena Rostova");
  await expect(region.getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
  await historyRetry.click();
  await expect(historyTable).toContainText("Added the first recipient");
  await expect(historyRetry).toHaveCount(0);
  await historyPages.getByRole("button", { name: "Go to previous page" }).click();
  await expect(historyTable).toContainText("Sent reminder to Elena Rostova");
});

test("pages direct assignments by number and a page that fails keeps the rows read last above its own Retry", async ({
  page,
}) => {
  await routePolicyBase(page);

  const assignment = (id: string, name: string): Schemas["PolicyAcknowledgementAssignment"] => ({
    id,
    policyId: POLICY_ID,
    revision: 2,
    title: POLICY_TITLE,
    publishedAt: inForceRevision.publication!.publishedAt,
    recipientMemberId: id,
    recipient: person(id, name),
    assignedAt: "2026-12-02T09:00:00Z",
    active: true,
    acknowledgedAt: null,
    dueOn: "2026-12-16",
    revisionDigest: revDigest,
    roundNumber: null,
    state: "pending",
  });
  const first = [assignment("30", "Marco Alvarez"), assignment("20", "Elena Rostova")];
  const second = [assignment("10", "Samira Khan")];
  const reads: Array<string | null> = [];
  let failSecondOnce = true;

  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution(?:\\?|$)`), (route) => {
    const overview: DistributionOverview = {
      access: operator,
      policyId: POLICY_ID,
      inForceRevision: 2,
      settings: { dueDays: 14, renewalIntervalMonths: 12, updatedAt: null, updatedByMemberId: null, updatedBy: null },
      audienceRules: { groups: [], people: [] },
      rounds: [],
      nextBefore: null,
      latestOpenRoundId: null,
      latestOpenCounts: null,
      renewalDueOn: null,
      legacyAssignmentsCount: 3,
      legacyAcknowledgedCount: 0,
    };
    return route.fulfill({ json: overview });
  });
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/revisions/2/acknowledgements(?:\\?|$)`), (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    reads.push(before);
    if (before === "20" && failSecondOnce) {
      failSecondOnce = false;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    return route.fulfill({
      json: before === "20" ? { access: operator, assignments: second, nextBefore: null } : { access: operator, assignments: first, nextBefore: "20" },
    });
  });

  await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements`);
  const region = page.getByRole("region", { name: "Distribution", exact: true });
  const table = region.getByRole("table", { name: "Direct policy acknowledgement assignments" });
  const pages = region.getByRole("navigation", { name: "Direct assignment pages" });
  await expect(table).toContainText("Marco Alvarez");

  await pages.getByRole("button", { name: "Go to next page" }).click();
  const retry = region.getByRole("button", { name: "Retry", exact: true });
  await expect(retry).toBeVisible();
  await expect(table).toContainText("Marco Alvarez");
  await retry.click();
  await expect(table).toContainText("Samira Khan");
  await expect(table).not.toContainText("Marco Alvarez");
  await expect(retry).toHaveCount(0);

  await pages.getByRole("button", { name: "Go to previous page" }).click();
  await expect(table).toContainText("Marco Alvarez");
  expect(reads).toEqual([null, "20", "20", null]);
});

test("pages directory groups, people, and exclusions via cursors, searches people server-side, rotates 409 request IDs, and aborts in-flight submits on unmount", async ({
  page,
}) => {
  await routePolicyBase(page);

  const securityGroup: AudienceGroup = {
    id: "302",
    name: "Security",
    description: "Security operations",
    createdAt: "2026-01-05T09:00:00Z",
    createdByMemberId: operator.memberId,
    memberCount: 1,
    members: [
      {
        personId: "505",
        memberId: "omar-farooq",
        displayName: "Omar Farooq",
        email: "omar@northwind.example",
        active: true,
        addedAt: "2026-01-05T09:00:00Z",
      },
    ],
  };

  const omarPerson: DirectoryPerson = {
    id: "505",
    memberId: "omar-farooq",
    memberRole: "participant",
    externalRef: "hr-505",
    displayName: "Omar Farooq",
    email: "omar@northwind.example",
    department: "Security",
    active: true,
    joinedOn: "2025-07-01",
    leftOn: null,
    leftAt: null,
    groups: [{ id: securityGroup.id, name: securityGroup.name }],
    activeWorkspaceExclusion: null,
  };

  const page1People: DirectoryPerson[] = [directoryPeople[0]!, directoryPeople[1]!];
  const page2People: DirectoryPerson[] = [directoryPeople[2]!, directoryPeople[3]!, omarPerson];
  const allPeople: DirectoryPerson[] = [...page1People, ...page2People];

  const exclusion1: Schemas["PolicyDirectoryExclusion"] = {
    id: "601",
    personId: "503",
    memberId: null,
    personDisplayName: "Samira Khan",
    personEmail: "samira@northwind.example",
    policyId: POLICY_ID,
    policyTitle: POLICY_TITLE,
    reason: "External finance advisor",
    active: true,
    excludedAt: "2026-11-10T09:00:00Z",
    excludedByMemberId: operator.memberId,
    excludedBy: person(operator.memberId, "Priya Shah"),
    endedAt: null,
    endedByMemberId: null,
    endedBy: null,
  };
  const exclusion2: Schemas["PolicyDirectoryExclusion"] = {
    id: "602",
    personId: "504",
    memberId: "nadia-patel",
    personDisplayName: "Nadia Patel",
    personEmail: "nadia@northwind.example",
    policyId: null,
    policyTitle: null,
    reason: "On parental leave",
    active: true,
    excludedAt: "2026-11-05T09:00:00Z",
    excludedByMemberId: operator.memberId,
    excludedBy: person(operator.memberId, "Priya Shah"),
    endedAt: null,
    endedByMemberId: null,
    endedBy: null,
  };

  let recipients: RoundRecipient[] = makeRound1Recipients().map((recipient) =>
    recipient.personId === "503"
      ? {
          ...recipient,
          state: "not_required",
          closedReason: "Person left the workspace",
          closedAt: "2026-11-05T09:00:00Z",
        }
      : recipient,
  );
  const currentRoundDetail = (): RoundDetail => {
    const summary = makeRoundSummary("801", 1, recipients, "initial");
    return {
      access: operator,
      policyId: POLICY_ID,
      policyTitle: POLICY_TITLE,
      round: summary,
      counts: summary.counts,
      recipients,
      nextBefore: null,
      snapshotHistory: [],
      nextHistoryBefore: null,
      snapshotHistoryTotal: 0,
    };
  };

  const groupQueries: Array<string | null> = [];
  const peopleQueries: Array<{ q: string | null; before: string | null; active: string | null }> = [];
  const exclusionQueries: Array<string | null> = [];
  const createGroupRequestIds: string[] = [];
  const endExclusionRequestIds: string[] = [];
  const assignPayloads: Schemas["CreatePolicyDistributionRound"][] = [];
  const reassignPayloads: Schemas["ReassignPolicyRecipient"][] = [];
  const addRecipientsPayloads: Schemas["AddPolicyRoundRecipients"][] = [];
  let failCreateGroupConflictOnce = true;
  let failEndExclusionConflictOnce = true;
  let failDirPeopleSearchOnce = false;
  let failAssignPeopleSearchOnce = false;
  let holdAssignSubmit = false;
  let holdSettingsSubmit = false;
  let assignReleaseResolve: () => void = () => {};
  const assignSubmitGate = new Promise<void>((resolve) => {
    assignReleaseResolve = resolve;
  });
  let settingsReleaseResolve: () => void = () => {};
  const settingsSubmitGate = new Promise<void>((resolve) => {
    settingsReleaseResolve = resolve;
  });
  let assignPostArrived = false;
  let settingsPutArrived = false;

  await page.route(/\/api\/program\/policy-audience\/groups(?:\?|$)/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as Schemas["CreatePolicyAudienceGroup"];
      createGroupRequestIds.push(body.requestId);
      if (failCreateGroupConflictOnce) {
        failCreateGroupConflictOnce = false;
        return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
      }
      const created: AudienceGroup = {
        id: "303",
        name: body.name,
        description: body.description ?? null,
        createdAt: "2026-12-03T10:00:00Z",
        createdByMemberId: operator.memberId,
        memberCount: 0,
        members: [],
      };
      return route.fulfill({ status: 201, json: { access: operator, group: created } });
    }
    const before = new URL(route.request().url()).searchParams.get("before");
    groupQueries.push(before);
    if (before === "301") {
      return route.fulfill({ json: { access: operator, groups: [securityGroup], nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, groups: [engineeringGroup], nextBefore: "301" } });
  });

  await page.route(/\/api\/program\/policy-audience\/people(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    const q = url.searchParams.get("q");
    const before = url.searchParams.get("before");
    const active = url.searchParams.get("active");
    peopleQueries.push({ q, before, active });
    if (q === "Omar" && active === null && failDirPeopleSearchOnce) {
      failDirPeopleSearchOnce = false;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    if (q === "Omar" && active === "true" && failAssignPeopleSearchOnce) {
      failAssignPeopleSearchOnce = false;
      return route.fulfill({ status: 500, json: { error: "internal_error" } });
    }
    if (q) {
      const needle = q.toLowerCase();
      const matched = allPeople.filter(
        (item) =>
          item.displayName.toLowerCase().includes(needle) ||
          (item.email && item.email.toLowerCase().includes(needle)) ||
          (item.department && item.department.toLowerCase().includes(needle)),
      );
      return route.fulfill({ json: { access: operator, people: matched, nextBefore: null } });
    }
    if (before === "502") {
      return route.fulfill({ json: { access: operator, people: page2People, nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, people: page1People, nextBefore: "502" } });
  });

  await page.route(/\/api\/program\/policy-audience\/exclusions(?:\?|$)/, (route) => {
    const before = new URL(route.request().url()).searchParams.get("before");
    exclusionQueries.push(before);
    if (before === "601") {
      return route.fulfill({ json: { access: operator, exclusions: [exclusion2], nextBefore: null } });
    }
    return route.fulfill({ json: { access: operator, exclusions: [exclusion1], nextBefore: "601" } });
  });

  await page.route("**/api/program/policy-audience/exclusions/601/end", (route) => {
    const body = route.request().postDataJSON() as Schemas["EndPolicyDirectoryExclusion"];
    endExclusionRequestIds.push(body.requestId);
    if (failEndExclusionConflictOnce) {
      failEndExclusionConflictOnce = false;
      return route.fulfill({ status: 409, json: { error: "request_id_reused" } });
    }
    return route.fulfill({
      json: {
        access: operator,
        affectedRecipientsCount: 0,
        exclusion: { ...exclusion1, active: false, endedAt: "2026-12-03T10:30:00Z" },
      },
    });
  });

  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution(?:\\?|$)`), (route) => {
    const summary = makeRoundSummary("801", 1, recipients, "initial");
    return route.fulfill({
      json: {
        access: operator,
        policyId: POLICY_ID,
        inForceRevision: 2,
        settings: {
          dueDays: 14,
          renewalIntervalMonths: 12,
          updatedAt: null,
          updatedByMemberId: null,
          updatedBy: null,
        },
        audienceRules: {
          groups: [{ id: securityGroup.id, name: securityGroup.name, memberCount: securityGroup.memberCount }],
          people: [],
        },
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

  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/801(?:\\?|$)`), (route) =>
    route.fulfill({ json: currentRoundDetail() }),
  );

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/rounds`, async (route) => {
    const body = route.request().postDataJSON() as Schemas["CreatePolicyDistributionRound"];
    assignPayloads.push(body);
    if (holdAssignSubmit) {
      assignPostArrived = true;
      await assignSubmitGate;
    }
    try {
      await route.fulfill({ status: 201, json: currentRoundDetail() });
    } catch {
      // Request was aborted on unmount before fulfillment.
    }
  });

  await page.route(`**/api/program/policies/${POLICY_ID}/distribution/settings`, async (route) => {
    if (holdSettingsSubmit) {
      settingsPutArrived = true;
      await settingsSubmitGate;
    }
    const summary = makeRoundSummary("801", 1, recipients, "initial");
    try {
      await route.fulfill({
        json: {
          access: operator,
          policyId: POLICY_ID,
          inForceRevision: 2,
          settings: {
            dueDays: 14,
            renewalIntervalMonths: 12,
            updatedAt: "2026-12-03T11:00:00Z",
            updatedByMemberId: operator.memberId,
            updatedBy: person(operator.memberId, "Priya Shah"),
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
    } catch {
      // Request was aborted on unmount before fulfillment.
    }
  });

  await page.route(
    `**/api/program/policies/${POLICY_ID}/distribution/rounds/801/recipients/902/reassign`,
    (route) => {
      const body = route.request().postDataJSON() as Schemas["ReassignPolicyRecipient"];
      reassignPayloads.push(body);
      return route.fulfill({ json: currentRoundDetail() });
    },
  );

  await page.route(
    `**/api/program/policies/${POLICY_ID}/distribution/rounds/801/recipients`,
    (route) => {
      const body = route.request().postDataJSON() as Schemas["AddPolicyRoundRecipients"];
      addRecipientsPayloads.push(body);
      return route.fulfill({ json: currentRoundDetail() });
    },
  );

  // Start from /policies so browser Back cleanly unmounts PolicyRecord for abort checks later.
  await page.goto("/policies");
  await page.getByRole("table", { name: "Policies" }).getByRole("link", { name: POLICY_TITLE, exact: true }).click();
  await page.getByRole("dialog", { name: POLICY_TITLE }).getByRole("link", { name: "Open full record", exact: true }).click();
  await page.getByRole("tab", { name: "Acknowledgements", exact: true }).click();
  const ackRegion = page.getByRole("region", { name: "Distribution", exact: true });
  const recipientsTable = ackRegion.getByRole("table", { name: "Policy acknowledgement recipients" });
  await expect(recipientsTable).toContainText("Elena Rostova");

  // 1. AudienceDirectoryDrawer cursor pagination across all 3 tabs, server-side People ?q= search, and 409 request_id_reused rotation.
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Audience directory & exclusions" }).click();
  const dirDrawer = page.getByRole("dialog", { name: "Audience directory & exclusions" });
  await expect(dirDrawer).toBeVisible();
  await expect(dirDrawer).toContainText("Engineering");
  await expect(dirDrawer).not.toContainText("Security");

  await dirDrawer
    .getByRole("navigation", { name: "Audience group pages" })
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(dirDrawer).toContainText("Security");
  expect(groupQueries).toContain("301");

  // 409 request_id_reused rotates requestId on retry in New group sub-drawer.
  await dirDrawer.getByRole("button", { name: "New group", exact: true }).click();
  const newGroupDrawer = page.getByRole("dialog", { name: "New audience group" });
  await newGroupDrawer.getByLabel("Group name").fill("Operations");
  await newGroupDrawer.getByRole("button", { name: "Create group", exact: true }).click();
  await expect(newGroupDrawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await newGroupDrawer.getByRole("button", { name: "Create group", exact: true }).click();
  await expect(newGroupDrawer).toHaveCount(0);
  expect(createGroupRequestIds).toHaveLength(2);
  expect(createGroupRequestIds[1]).not.toBe(createGroupRequestIds[0]);

  // People tab pages via cursor and queries the server with ?q= without losing input focus.
  await dirDrawer.getByRole("button", { name: "People", exact: true }).click();
  await expect(dirDrawer).toContainText("Marco Alvarez");
  await expect(dirDrawer).not.toContainText("Omar Farooq");
  await dirDrawer
    .getByRole("navigation", { name: "Directory people pages" })
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(dirDrawer).toContainText("Omar Farooq");
  expect(peopleQueries.some((entry) => entry.before === "502")).toBe(true);

  peopleQueries.length = 0;
  failDirPeopleSearchOnce = true;
  const dirPeopleSearch = dirDrawer.getByRole("searchbox", { name: "Search people", exact: true });
  await dirPeopleSearch.fill("Omar");
  await expect(dirDrawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(dirPeopleSearch).toBeFocused();
  await dirDrawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(dirDrawer).toContainText("Omar Farooq");
  await expect(dirDrawer).not.toContainText("Marco Alvarez");
  const dirOmarQueries = peopleQueries.filter((entry) => entry.active === null && entry.q === "Omar");
  expect(dirOmarQueries).toHaveLength(2);
  expect(dirOmarQueries.every((entry) => entry.before === null)).toBe(true);

  // Exclusions tab pages via cursor and rotates requestId on 409 request_id_reused for End exclusion.
  await dirDrawer.getByRole("button", { name: "Exclusions", exact: true }).click();
  await expect(dirDrawer).toContainText("External finance advisor");
  await expect(dirDrawer).not.toContainText("On parental leave");
  await dirDrawer
    .getByRole("navigation", { name: "Directory exclusion pages" })
    .getByRole("button", { name: "Go to next page" })
    .click();
  await expect(dirDrawer).toContainText("On parental leave");
  expect(exclusionQueries).toContain("601");

  await dirDrawer
    .getByRole("navigation", { name: "Directory exclusion pages" })
    .getByRole("button", { name: "Go to previous page" })
    .click();
  await expect(dirDrawer).toContainText("External finance advisor");
  const endExclusionBtn = dirDrawer.getByRole("button", { name: "End exclusion", exact: true });
  await endExclusionBtn.click();
  await expect.poll(() => endExclusionRequestIds.length).toBe(1);
  await expect(endExclusionBtn).toBeEnabled();
  await endExclusionBtn.click();
  await expect.poll(() => endExclusionRequestIds.length).toBe(2);
  expect(endExclusionRequestIds[1]).not.toBe(endExclusionRequestIds[0]);
  await expect(notifications(page).getByText(/Ended exclusion/)).toBeVisible();

  await page.keyboard.press("Escape");
  await expect(dirDrawer).toHaveCount(0);

  // 2. PolicyAssignDrawer: seeded page-2 group never shows 0 people, loads page 2 groups, searches active people, preserves page-1 selection.
  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
  const assignDrawer = page.getByRole("dialog", { name: "Assign policy" });
  await expect(assignDrawer).toBeVisible();
  await expect(assignDrawer).toContainText("Group: Security");
  await expect(assignDrawer).not.toContainText("0 people");

  await assignDrawer.getByRole("button", { name: "Load more groups", exact: true }).click();
  await expect(assignDrawer.getByRole("button", { name: "Load more groups", exact: true })).toHaveCount(0);

  await assignDrawer.getByRole("button", { name: /^People/ }).click();
  await page.getByRole("option", { name: /Marco Alvarez/ }).click();
  await page.keyboard.press("Escape");

  await expect(assignDrawer.getByRole("button", { name: "Load more people", exact: true })).toBeVisible();
  peopleQueries.length = 0;
  failAssignPeopleSearchOnce = true;
  const assignPeopleSearch = assignDrawer.getByRole("searchbox", { name: /^Search directory people/ });
  await assignPeopleSearch.fill("Omar");
  await expect(assignDrawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(assignDrawer.getByRole("button", { name: "Load more people", exact: true })).toHaveCount(0);
  await expect(assignPeopleSearch).toBeFocused();
  await assignDrawer.getByRole("button", { name: "Retry", exact: true }).click();
  await expect.poll(
    () => peopleQueries.filter((entry) => entry.active === "true" && entry.q === "Omar").length,
  ).toBe(2);
  const assignOmarQueries = peopleQueries.filter((entry) => entry.active === "true" && entry.q === "Omar");
  expect(assignOmarQueries.every((entry) => entry.before === null)).toBe(true);
  await expect(assignDrawer.getByRole("alert").filter({ hasText: /\S/ })).toHaveCount(0);

  await assignDrawer.getByRole("button", { name: /^People/ }).click();
  await page.getByRole("option", { name: /Omar Farooq/ }).click();
  await page.keyboard.press("Escape");

  await assignDrawer.getByRole("button", { name: "Assign policy", exact: true }).click();
  await expect(assignDrawer).toHaveCount(0);
  expect(assignPayloads).toHaveLength(1);
  expect(assignPayloads[0]!.groupIds).toContain("302");
  expect(assignPayloads[0]!.personIds).toEqual(expect.arrayContaining(["501", "505"]));

  // 3. ReassignRecipientDialog reaches page-2 person via server ?q= search.
  await recipientsTable.getByRole("button", { name: "Actions for Elena Rostova", exact: true }).click();
  await page.getByRole("menuitem", { name: "Reassign / change due date" }).click();
  const reassignDialog = page.getByRole("dialog", { name: "Reassign or change due date" });
  await expect(reassignDialog).toBeVisible();
  peopleQueries.length = 0;
  const reassignSearch = reassignDialog.getByRole("searchbox", { name: /^Search directory people/ });
  await reassignSearch.fill("Omar");
  await expect.poll(() => peopleQueries.some((entry) => entry.active === "true" && entry.q === "Omar")).toBe(true);
  await expect(reassignSearch).toBeFocused();
  await reassignDialog.getByRole("button", { name: /^Reassign to another person/ }).click();
  await page.getByRole("option", { name: /Omar Farooq/ }).click();
  await reassignDialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(reassignDialog).toHaveCount(0);
  expect(reassignPayloads).toHaveLength(1);
  expect(reassignPayloads[0]!.replacementPersonId).toBe("505");

  // 4. Add recipients to round loads page-2 people via Load more people and allows re-enrolling not_required re-joiner Samira Khan.
  await ackRegion.getByRole("button", { name: "More acknowledgement actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Add recipients to round" }).click();
  const addDialog = page.getByRole("dialog", { name: "Add recipients to round 1" });
  await expect(addDialog).toBeVisible();
  await addDialog.getByRole("button", { name: "Load more people", exact: true }).click();
  await expect(addDialog.getByRole("button", { name: "Load more people", exact: true })).toHaveCount(0);
  await addDialog.getByRole("button", { name: /^People/ }).click();
  await expect(page.getByRole("option", { name: /Samira Khan/ })).toBeVisible();
  await page.getByRole("option", { name: /Omar Farooq/ }).click();
  await page.keyboard.press("Escape");
  await addDialog.getByRole("button", { name: "Add recipients", exact: true }).click();
  await expect(addDialog).toHaveCount(0);
  expect(addRecipientsPayloads).toHaveLength(1);
  expect(addRecipientsPayloads[0]!.personIds).toEqual(["505"]);

  // 5. Unmounting PolicyAssignDrawer and PolicyDistributionSettingsDialog while a submit is pending aborts without post-close toasts.
  const failedUrls: string[] = [];
  page.on("requestfailed", (request) => {
    failedUrls.push(request.url());
  });

  await page.goto("/policies");
  await page.getByRole("table", { name: "Policies" }).getByRole("link", { name: POLICY_TITLE, exact: true }).click();
  await page.getByRole("dialog", { name: POLICY_TITLE }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/policies/${POLICY_ID}$`));

  holdAssignSubmit = true;
  await page.getByRole("button", { name: "Assign policy", exact: true }).click();
  await expect(assignDrawer).toBeVisible();
  const assignSubmitBtn = assignDrawer.getByRole("button", { name: "Assign policy", exact: true });
  await expect(assignSubmitBtn).toBeEnabled();
  await assignSubmitBtn.click();
  await expect.poll(() => assignPostArrived).toBe(true);
  await page.goBack();
  await expect(page).toHaveURL(/\/policies$/);
  await expect.poll(() => failedUrls.some((url) => url.includes(`/policies/${POLICY_ID}/distribution/rounds`))).toBe(true);
  assignReleaseResolve();
  await expect(notifications(page).getByText(/Round \d+ issued/)).toHaveCount(0);

  holdSettingsSubmit = true;
  await page.getByRole("table", { name: "Policies" }).getByRole("link", { name: POLICY_TITLE, exact: true }).click();
  await page.getByRole("dialog", { name: POLICY_TITLE }).getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/policies/${POLICY_ID}$`));
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Distribution settings" }).click();
  const settingsDialog = page.getByRole("dialog", { name: "Distribution settings" });
  await expect(settingsDialog).toBeVisible();
  const saveSettingsBtn = settingsDialog.getByRole("button", { name: "Save settings", exact: true });
  await expect(saveSettingsBtn).toBeEnabled();
  await saveSettingsBtn.click();
  await expect.poll(() => settingsPutArrived).toBe(true);
  await page.goBack();
  await expect(page).toHaveURL(/\/policies$/);
  await expect.poll(() => failedUrls.some((url) => url.includes(`/policies/${POLICY_ID}/distribution/settings`))).toBe(true);
  settingsReleaseResolve();
  await expect(notifications(page).getByText("Distribution settings saved.", { exact: true })).toHaveCount(0);
});

test("directory sync surfaces skipped multi-HR conflicts and clears them on a clean resync", async ({ page }) => {
  await routePolicyBase(page);

  const recipients = makeRound1Recipients();
  const summary = makeRoundSummary("801", 1, recipients, "initial");
  const detail: RoundDetail = {
    access: operator,
    policyId: POLICY_ID,
    policyTitle: POLICY_TITLE,
    round: summary,
    counts: summary.counts,
    recipients,
    nextBefore: null,
    snapshotHistory: [],
    nextHistoryBefore: null,
    snapshotHistoryTotal: 0,
  };
  await page.route(/\/api\/program\/policy-audience\/exclusions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, exclusions: [], nextBefore: null } }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution(?:\\?|$)`), (route) =>
    route.fulfill({
      json: {
        access: operator,
        policyId: POLICY_ID,
        inForceRevision: 2,
        settings: {
          dueDays: 14,
          renewalIntervalMonths: 12,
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
    }),
  );
  await page.route(new RegExp(`/api/program/policies/${POLICY_ID}/distribution/rounds/801(?:\\?|$)`), (route) =>
    route.fulfill({ json: detail }),
  );

  let syncCall = 0;
  await page.route("**/api/program/policy-audience/people/sync", (route) => {
    syncCall += 1;
    if (syncCall === 1 || syncCall === 3) {
      return route.fulfill({
        json: {
          access: operator,
          addedCount: 1,
          updatedCount: 0,
          joinersPropagatedCount: 1,
          leaversClosedCount: 0,
          hrProvider: "bamboohr,deel",
          hrConflictCount: 1,
          hrConflicts: [
            {
              workEmail: "alex@northwind.example",
              kind: "conflicting_status",
              detail: "BambooHR reports active while Deel reports not started.",
            },
          ],
        } satisfies Schemas["PolicyDirectorySyncResponse"],
      });
    }
    return route.fulfill({
      json: {
        access: operator,
        addedCount: 0,
        updatedCount: 1,
        joinersPropagatedCount: 0,
        leaversClosedCount: 0,
        hrProvider: "bamboohr,deel",
        hrConflictCount: 0,
        hrConflicts: [],
      } satisfies Schemas["PolicyDirectorySyncResponse"],
    });
  });

  await page.goto(`/policies?policy=${POLICY_ID}&tab=acknowledgements`);
  const ackRegion = page.getByRole("region", { name: "Distribution", exact: true });
  await expect(ackRegion.getByRole("table", { name: "Policy acknowledgement recipients" })).toContainText(
    "Elena Rostova",
  );
  await page.getByRole("button", { name: "More policy actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Audience directory & exclusions" }).click();

  const dirDrawer = page.getByRole("dialog", { name: "Audience directory & exclusions" });
  await expect(dirDrawer).toBeVisible();
  await dirDrawer.getByRole("button", { name: /^People\b/ }).click();
  await dirDrawer.getByRole("button", { name: "Sync members & HR", exact: true }).click();

  await expect(
    notifications(page).getByText(
      "Synced directory: 1 added, 0 updated, 1 joiners propagated, 0 leavers closed. 1 HR conflict skipped.",
    ),
  ).toBeVisible();
  const conflictBanner = dirDrawer.getByRole("status").filter({ hasText: "alex@northwind.example" });
  await expect(conflictBanner).toBeVisible();
  await expect(conflictBanner).toContainText("BambooHR reports active while Deel reports not started.");

  // Resyncing cleanly clears the skipped-conflict banner and omits the conflict suffix.
  await dirDrawer.getByRole("button", { name: "Sync members & HR", exact: true }).click();
  await expect(
    notifications(page).getByText(
      "Synced directory: 0 added, 1 updated, 0 joiners propagated, 0 leavers closed.",
    ),
  ).toBeVisible();
  await expect(dirDrawer.getByText("alex@northwind.example")).toHaveCount(0);

  // Dismissing the skipped-conflict notice clears it without requiring another sync.
  await dirDrawer.getByRole("button", { name: "Sync members & HR", exact: true }).click();
  await expect(conflictBanner).toBeVisible();
  await conflictBanner.getByRole("button", { name: /^Dismiss/ }).click();
  await expect(dirDrawer.getByText("alex@northwind.example")).toHaveCount(0);
});
