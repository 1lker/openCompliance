import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { memberRow } from "./support/auditTeamMocks";
import { routeChecks } from "./support/checkRoutes";
import { chooseAuditType, routeContinuity, scopeRegisterEntry, socPack } from "./support/engagementAssurance";
import { routeEvidenceCandidates } from "./support/evidenceCandidates";
import { person } from "./support/people";
import { dismissToasts, expectToastsClearedByForm, notifications } from "./support/toast";

type Schemas = components["schemas"];
type Policy = Schemas["PolicySummary"];
type Revision = Schemas["PolicyRevision"];
type PolicyTimelineVersion = Schemas["PolicyTimelineVersion"];
type PolicyRosterResponse = Schemas["PolicyRosterResponse"];
type PolicyApprovalRecord = Schemas["PolicyApprovalRecord"];

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
};
const reviewer: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "daniel-okafor",
  role: "reviewer",
};

const POLICY_ID = "49";
const POLICY_TITLE = "Change management policy";
const DRAFT_POLICY_ID = "50";
const DRAFT_POLICY_TITLE = "Unapproved draft policy";
const ROSTER_ID = "901";

const digestV1 = `sha256:${"1".repeat(64)}`;
const digestV2 = `sha256:${"2".repeat(64)}`;
const digestDraft = `sha256:${"3".repeat(64)}`;
const rosterDigestV1 = `sha256:${"a".repeat(64)}`;
const rosterDigestV2 = `sha256:${"b".repeat(64)}`;

const approvalV1: PolicyApprovalRecord = {
  decision: "approved",
  reason: "Approved initial change management standard.",
  reviewedAt: "2026-01-01T09:00:00Z",
  reviewedByMemberId: "marcus-lee",
  reviewedBy: person("marcus-lee", "Marcus Lee"),
  singleOperator: false,
  publishedAt: "2026-01-01T09:00:00Z",
  publishedByMemberId: "marcus-lee",
  publishedBy: person("marcus-lee", "Marcus Lee"),
  approvalRecorded: true,
};

const approvalV2: PolicyApprovalRecord = {
  decision: "approved",
  reason: "Added emergency change post-review window.",
  reviewedAt: "2026-06-01T09:00:00Z",
  reviewedByMemberId: "marcus-lee",
  reviewedBy: person("marcus-lee", "Marcus Lee"),
  singleOperator: false,
  publishedAt: "2026-06-01T09:00:00Z",
  publishedByMemberId: "marcus-lee",
  publishedBy: person("marcus-lee", "Marcus Lee"),
  approvalRecorded: true,
};

const publishedPolicy: Policy = {
  id: POLICY_ID,
  title: POLICY_TITLE,
  currentRevision: 2,
  currentState: "in_force",
  latestPublishedRevision: 2,
  lastPublishedAt: "2026-06-01T09:00:00Z",
  createdAt: "2026-01-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  ownerMemberId: operator.memberId,
  owner: person(operator.memberId, "Priya Shah"),
  reviewIntervalMonths: 12,
  inForceRevision: 2,
  effectiveFrom: "2026-06-01",
  nextReviewOn: "2027-06-01",
  reviewDue: false,
  retiredAt: null,
};

const draftOnlyPolicy: Policy = {
  id: DRAFT_POLICY_ID,
  title: DRAFT_POLICY_TITLE,
  currentRevision: 1,
  currentState: "draft",
  latestPublishedRevision: null,
  lastPublishedAt: null,
  createdAt: "2026-07-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  ownerMemberId: operator.memberId,
  owner: person(operator.memberId, "Priya Shah"),
  reviewIntervalMonths: null,
  inForceRevision: null,
  effectiveFrom: null,
  nextReviewOn: null,
  reviewDue: false,
  retiredAt: null,
};

const revision2: Revision = {
  policyId: POLICY_ID,
  revision: 2,
  title: POLICY_TITLE,
  content: "Every production change requires peer approval and automated test verification.",
  createdAt: "2026-06-01T08:00:00Z",
  createdByMemberId: operator.memberId,
  createdBy: person(operator.memberId, "Priya Shah"),
  state: "in_force",
  change: { class: "material", reason: "Added emergency change post-review window." },
  submission: {
    submittedAt: "2026-06-01T08:30:00Z",
    submittedByMemberId: operator.memberId,
    submittedBy: person(operator.memberId, "Priya Shah"),
  },
  review: {
    decision: "approved",
    reason: approvalV2.reason,
    reviewedAt: approvalV2.reviewedAt,
    reviewedByMemberId: approvalV2.reviewedByMemberId,
    reviewedBy: approvalV2.reviewedBy,
    singleOperator: false,
  },
  publication: {
    publishedAt: "2026-06-01T09:00:00Z",
    publishedByMemberId: "marcus-lee",
    publishedBy: person("marcus-lee", "Marcus Lee"),
    effectiveFrom: "2026-06-01",
    nextReviewOn: "2027-06-01",
    supersedesRevision: 1,
    approvalRecorded: true,
  },
};

const timelineV1: PolicyTimelineVersion = {
  revision: 1,
  title: POLICY_TITLE,
  state: "superseded",
  change: null,
  revisionDigest: digestV1,
  effectiveFrom: "2026-01-01",
  supersededOn: "2026-06-01",
  inForceForQuery: true,
  approval: approvalV1,
};

const timelineV2: PolicyTimelineVersion = {
  revision: 2,
  title: POLICY_TITLE,
  state: "in_force",
  change: { class: "material", reason: "Added emergency change post-review window." },
  revisionDigest: digestV2,
  effectiveFrom: "2026-06-01",
  supersededOn: null,
  inForceForQuery: true,
  approval: approvalV2,
};

const timelineDraftV3: PolicyTimelineVersion = {
  revision: 3,
  title: POLICY_TITLE,
  state: "draft",
  change: { class: "minor", reason: "Editorial clarifications." },
  revisionDigest: digestDraft,
  effectiveFrom: null,
  supersededOn: null,
  inForceForQuery: false,
  approval: null,
};

const rosterRows: Schemas["PolicyRosterRow"][] = [
  {
    personId: "501",
    memberId: "marco-alvarez",
    displayName: "Marco Alvarez",
    email: "marco@northwind.example",
    sourceKind: "group",
    sourceGroupName: "Engineering",
    addedAt: "2026-01-02T09:00:00Z",
    dueOn: "2026-01-16",
    state: "acknowledged",
    acknowledgedAt: "2026-01-10T11:30:00Z",
    revisionDigest: digestV1,
    reason: null,
  },
  {
    personId: "502",
    memberId: "elena-rostova",
    displayName: "Elena Rostova",
    email: "elena@northwind.example",
    sourceKind: "group",
    sourceGroupName: "Engineering",
    addedAt: "2026-01-02T09:00:00Z",
    dueOn: "2026-01-16",
    state: "overdue",
    acknowledgedAt: null,
    revisionDigest: null,
    reason: null,
  },
];

function makeRosterResponse(
  revision: number,
  asOfOn: string,
  access: WorkspaceAccess = operator,
): PolicyRosterResponse {
  return {
    access,
    policyId: POLICY_ID,
    policyTitle: POLICY_TITLE,
    revision,
    revisionDigest: revision === 1 ? digestV1 : digestV2,
    effectiveFrom: revision === 1 ? "2026-01-01" : "2026-06-01",
    supersededOn: revision === 1 ? "2026-06-01" : null,
    asOfOn,
    roundId: revision === 1 ? "801" : "802",
    roundNumber: revision,
    rosterDigest: revision === 1 ? rosterDigestV1 : rosterDigestV2,
    counts: {
      total: 2,
      requiredTotal: 2,
      acknowledged: 1,
      pending: 0,
      overdue: 1,
      excluded: 0,
      notRequired: 0,
    },
    rows: rosterRows,
  };
}

function makeEngagement(id: string, title: string) {
  return {
    id,
    workspaceId: operator.workspaceId,
    title,
    ...releasedTeam,
    assuranceType: "soc2_type2",
    periodFrom: "2026-01-01",
    periodUntil: "2026-07-01",
    asOfOn: null,
    createdByMemberId: operator.memberId,
    createdBy: person(operator.memberId, "Priya Shah"),
    createdAt: "2026-07-05T09:00:00Z",
    periodState: "ended",
    revokedAt: null,
    revokedByMemberId: null,
  };
}

async function routeTimelineAndRoster(page: Page, timelineQueries: string[], exportFormats: string[]) {
  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/timeline(?:\\?|$)`),
    (route) => {
      const url = new URL(route.request().url());
      timelineQueries.push(url.search);
      const asOf = url.searchParams.get("asOf");
      const from = url.searchParams.get("from");
      const to = url.searchParams.get("to");

      const versions = [timelineV1, timelineV2, timelineDraftV3].map((version) => {
        if (!version.effectiveFrom) return { ...version, inForceForQuery: false };
        if (asOf) {
          const inForce =
            version.effectiveFrom <= asOf &&
            (version.supersededOn === null || asOf < version.supersededOn);
          return { ...version, inForceForQuery: inForce };
        }
        if (from && to) {
          const inForce =
            version.effectiveFrom <= to &&
            (version.supersededOn === null || from < version.supersededOn);
          return { ...version, inForceForQuery: inForce };
        }
        return { ...version, inForceForQuery: version.state === "in_force" };
      });

      const inForceRevisions = versions
        .filter((version) => version.inForceForQuery)
        .map((version) => version.revision);

      return route.fulfill({
        json: {
          access: operator,
          policyId: POLICY_ID,
          query: { asOf, from, to },
          inForceRevisions,
          versions,
        },
      });
    },
  );

  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/revisions/(\\d+)/roster\\?`),
    (route) => {
      const url = new URL(route.request().url());
      const parts = url.pathname.split("/");
      const revision = Number(parts[parts.length - 2]);
      const asOf = url.searchParams.get("asOf") ?? "2026-03-15";
      return route.fulfill({ json: makeRosterResponse(revision, asOf) });
    },
  );

  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/revisions/(\\d+)/roster/export\\?`),
    (route) => {
      const format = new URL(route.request().url()).searchParams.get("format") ?? "csv";
      exportFormats.push(format);
      return route.fulfill({
        status: 200,
        headers: {
          "content-type": format === "csv" ? "text/csv; charset=utf-8" : "application/json",
          "content-disposition": `attachment; filename="policy-49-r1-roster.${format}"`,
        },
        body: format === "csv" ? "person,state\nMarco Alvarez,acknowledged\n" : JSON.stringify({ roster: 1 }),
      });
    },
  );
}

test("operator queries policy timeline on a date and during a period and inspects and exports a dated roster", async ({
  page,
}) => {
    const timelineQueries: string[] = [];
    const exportFormats: string[] = [];

    await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, policies: [publishedPolicy], nextBefore: null } }),
    );
    await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, required: [], nextAfter: null } }),
    );
    await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
      route.fulfill({
        json: {
          access: operator,
          policy: publishedPolicy,
          currentRevision: revision2,
          lastPublishedRevision: revision2,
          inForceRevision: revision2,
        },
      }),
    );
    await routeTimelineAndRoster(page, timelineQueries, exportFormats);

    await page.goto(`/policies?policy=${POLICY_ID}`);
    await page.getByRole("button", { name: "Timeline", exact: true }).click();

    const timelineTable = page.getByRole("table", { name: "Policy timeline" });
    await expect(timelineTable).toContainText("Revision 1");
    await expect(timelineTable).toContainText("Revision 2");
    await expect(timelineTable).toContainText("Revision 3");

    await page.getByRole("radio", { name: "On date", exact: true }).click();
    await page.getByLabel("As of date (UTC)").fill("2026-03-15");
    await page.getByLabel("As of date (UTC)").press("Enter");
    await expect.poll(() => timelineQueries.some((q) => q.includes("asOf=2026-03-15"))).toBe(true);
    await expect(timelineTable).toContainText("Revision 1");
    await expect(timelineTable).not.toContainText("Revision 2");

    await page.getByRole("radio", { name: "Period", exact: true }).click();
    await page.getByLabel("From (UTC)").fill("2026-01-01");
    await page.getByLabel("From (UTC)").press("Enter");
    await page.getByLabel("To (UTC)").fill("2026-06-30");
    await page.getByLabel("To (UTC)").press("Enter");
    await expect
      .poll(() => timelineQueries.some((q) => q.includes("from=2026-01-01") && q.includes("to=2026-06-30")))
      .toBe(true);
    await expect(timelineTable).toContainText("Revision 1");
    await expect(timelineTable).toContainText("Revision 2");
    await expect(timelineTable).not.toContainText("Revision 3");

    const viewRosterButton = timelineTable.getByRole("button", { name: "View roster", exact: true }).first();
    await viewRosterButton.click();
    const drawer = page.getByRole("dialog", { name: "Acknowledgement roster · Revision 1" });
    await expect(drawer).toBeVisible();
    await expect(drawer.getByLabel("Point-in-time roster summary")).toContainText("1 of 2");
    await expect(drawer).toContainText("Marco Alvarez");
    await expect(drawer).toContainText("Elena Rostova");

    await drawer.getByRole("button", { name: "Export CSV", exact: true }).click();
    await expect.poll(() => exportFormats).toEqual(["csv"]);
    await expect(notifications(page).getByText("Exported revision 1 roster as CSV.", { exact: true })).toBeVisible();
    await drawer.getByRole("button", { name: "Export JSON", exact: true }).click();
    await expect.poll(() => exportFormats).toEqual(["csv", "json"]);
    await expect(notifications(page).getByText("Exported revision 1 roster as JSON.", { exact: true })).toBeVisible();
    await expect(drawer.getByRole("button", { name: "Export JSON", exact: true })).toBeEnabled();
    await drawer.getByRole("button", { name: "Export JSON", exact: true }).focus();

    await page.keyboard.press("Escape");
    await expect(drawer).toHaveCount(0);
    await expect(viewRosterButton).toBeFocused();
});

test("operator selects frozen policy versions and dated rosters in engagement creation and Add Evidence, excluding draft policies", async ({
  page,
}) => {
  const timelineQueries: string[] = [];
  const createRequests: Array<Record<string, unknown>> = [];
  const addEvidenceRequests: Array<Record<string, unknown>> = [];
  const createdEngagement = makeEngagement("eng-policy-1", "H1 2026 SOC 2 audit");

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeContinuity(page, operator);
  await routeEvidenceCandidates(page, operator, []);
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [] } }));
  await page.route("**/api/external-findings*", (route) =>
    route.fulfill({ json: { findings: [], nextAfter: null } }),
  );
  await page.route("**/api/members*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        signInMethod: "accessCode",
        nextAfter: null,
        members: [memberRow("daniel-okafor", "Daniel Okafor", "daniel@halden.example")],
      },
    }),
  );
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [socPack], nextBefore: null } }),
  );
  await page.route("**/api/program/scope*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        nextBefore: null,
        entries: [scopeRegisterEntry({ id: "11", name: "Core platform", description: "Main services" })],
      },
    }),
  );
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({
      json: { access: operator, policies: [draftOnlyPolicy, publishedPolicy], nextBefore: null },
    }),
  );
  await page.route(/\/api\/program\/risks(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, risks: [], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/applicability-statements(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, statements: [], nextBefore: null } }),
  );
  await routeTimelineAndRoster(page, timelineQueries, []);

  let engagements = [] as ReturnType<typeof makeEngagement>[];
  await page.route("**/api/audit-engagements", (route) => {
    if (route.request().method() === "POST") {
      createRequests.push(route.request().postDataJSON() as Record<string, unknown>);
      engagements = [createdEngagement];
      return route.fulfill({ status: 201, json: createdEngagement });
    }
    return route.fulfill({ json: { access: operator, engagements, nextAfter: null } });
  });
  await page.route(`**/api/audit-engagements/${createdEngagement.id}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        engagement: createdEngagement,
        selections: [],
        reviewers: [],
        policies: [
          {
            policyId: POLICY_ID,
            revision: 1,
            title: POLICY_TITLE,
            effectiveFrom: "2026-01-01",
            supersededOn: "2026-06-01",
            revisionDigest: digestV1,
            approval: approvalV1,
            frozen: true,
          },
        ],
        policyRosters: [],
      },
    }),
  );
  await page.route(`**/api/audit-engagements/${createdEngagement.id}/feedback*`, (route) =>
    route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }),
  );
  await page.route(`**/api/audit-engagements/${createdEngagement.id}/evidence`, (route) => {
    addEvidenceRequests.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({ status: 201, json: createdEngagement });
  });

  await page.goto("/?view=engagements");
  await page.getByRole("button", { name: "New engagement", exact: true }).click();
  const createDrawer = page.getByRole("dialog", { name: "Create audit engagement" });
  await expect(createDrawer).toBeVisible();

  await createDrawer.getByLabel("Engagement title").fill(createdEngagement.title);
  await chooseAuditType(page, "SOC 2 Type 2");
  await createDrawer.getByLabel("Audit period start").fill("2026-01-01");
  await createDrawer.getByLabel("Audit period end").fill("2026-07-01");
  await createDrawer.getByLabel("Access starts").fill("2026-07-05");
  await createDrawer.getByLabel("Access ends").fill("2027-07-05");

  await createDrawer.getByRole("button", { name: "Browse policy versions and rosters", exact: true }).click();
  await createDrawer.getByRole("combobox", { name: /^Policy/ }).click();
  await expect(page.getByRole("option", { name: DRAFT_POLICY_TITLE })).toHaveCount(0);
  await page.getByRole("option", { name: POLICY_TITLE, exact: true }).click();

  await createDrawer.getByRole("button", { name: "Freeze all 2 versions in force", exact: true }).click();
  await expect(createDrawer.getByRole("button", { name: "Add dated roster", exact: true })).toBeEnabled();
  await createDrawer.getByRole("button", { name: "Add dated roster", exact: true }).click();

  await createDrawer.getByRole("button", { name: "Create engagement", exact: true }).click();
  await expect(createDrawer).toHaveCount(0);

  expect(createRequests).toHaveLength(1);
  expect(createRequests[0]).toMatchObject({
    workspaceId: operator.workspaceId,
    memberId: operator.memberId,
    title: createdEngagement.title,
    policyVersionSelections: [
      { policyId: POLICY_ID, revision: 1 },
      { policyId: POLICY_ID, revision: 2 },
    ],
    policyRosterSelections: [
      { policyId: POLICY_ID, revision: 1, asOfOn: "2026-05-31", roundId: "801" },
    ],
  });

  // Now open the engagement detail and verify Add Evidence freezes version 2 and a dated roster.
  await page.goto(`/?view=engagements&engagement=${createdEngagement.id}&section=evidence`);
  await page.getByRole("button", { name: "Add evidence", exact: true }).click();
  const addDrawer = page.getByRole("dialog", { name: "Add evidence" });
  await expect(addDrawer).toBeVisible();

  await addDrawer.getByRole("button", { name: "Browse policy versions and rosters", exact: true }).click();
  await addDrawer.getByRole("combobox", { name: /^Policy/ }).click();
  await expect(page.getByRole("option", { name: DRAFT_POLICY_TITLE })).toHaveCount(0);
  await page.getByRole("option", { name: POLICY_TITLE, exact: true }).click();

  // Revision 1 is already held; freeze revision 2 and add its dated roster.
  await addDrawer.getByRole("button", { name: "Freeze version", exact: true }).click();
  await addDrawer.getByRole("button", { name: "Choose for roster", exact: true }).click();
  await expect(addDrawer.getByRole("button", { name: "Add dated roster", exact: true })).toBeEnabled();
  await addDrawer.getByRole("button", { name: "Add dated roster", exact: true }).click();

  await addDrawer.getByRole("button", { name: "Add evidence", exact: true }).click();
  await expect(addDrawer).toHaveCount(0);

  expect(addEvidenceRequests).toHaveLength(1);
  expect(addEvidenceRequests[0]).toMatchObject({
    policyVersionSelections: [{ policyId: POLICY_ID, revision: 2 }],
    policyRosterSelections: [{ policyId: POLICY_ID, revision: 2, asOfOn: "2026-06-30", roundId: "802" }],
  });
});

test("reviewer inspects pinned policy version and dated roster, exports roster, and records feedback in non-stacked sibling drawers", async ({
  page,
}) => {
    const engagement = makeEngagement("eng-review-1", "H1 2026 Audit");
    const feedbackPosts: Schemas["WriteAuditFeedback"][] = [];
    const feedbackEvents: Schemas["AuditFeedbackEvent"][] = [];
    const exportFormats: string[] = [];
    let policyInspectReads = 0;
    let rosterInspectReads = 0;

    await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await routeContinuity(page, reviewer);
    await page.route("**/api/audit-engagements", (route) =>
      route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }),
    );
    await page.route(`**/api/audit-engagements/${engagement.id}`, (route) =>
      route.fulfill({
        json: {
          access: reviewer,
          engagement,
          selections: [],
          reviewers: [],
          policies: [
            {
              policyId: POLICY_ID,
              revision: 1,
              title: POLICY_TITLE,
              effectiveFrom: "2026-01-01",
              supersededOn: "2026-06-01",
              revisionDigest: digestV1,
              approval: approvalV1,
              frozen: true,
            },
          ],
          policyRosters: [
            {
              id: ROSTER_ID,
              policyId: POLICY_ID,
              policyTitle: POLICY_TITLE,
              revision: 1,
              roundNumber: 1,
              asOfOn: "2026-03-15",
              revisionDigest: digestV1,
              rosterDigest: rosterDigestV1,
              counts: {
                total: 2,
                requiredTotal: 2,
                acknowledged: 1,
                pending: 0,
                overdue: 1,
                excluded: 0,
                notRequired: 0,
              },
              selectedAt: "2026-07-05T09:00:00Z",
            },
          ],
        },
      }),
    );
    await page.route(
      `**/api/audit-engagements/${engagement.id}/policies/${POLICY_ID}/revisions/1`,
      (route) => {
        policyInspectReads += 1;
        return route.fulfill({
          json: {
            access: reviewer,
            policy: {
              policyId: POLICY_ID,
              revision: 1,
              title: POLICY_TITLE,
              content: "All production changes must have documented peer review before deployment.",
              effectiveFrom: "2026-01-01",
              supersededOn: "2026-06-01",
              revisionDigest: digestV1,
              approval: approvalV1,
              frozen: true,
            },
          },
        });
      },
    );
    await page.route(
      `**/api/audit-engagements/${engagement.id}/policy-rosters/${ROSTER_ID}`,
      (route) => {
        rosterInspectReads += 1;
        return route.fulfill({
          json: {
            access: reviewer,
            roster: {
              id: ROSTER_ID,
              policyId: POLICY_ID,
              policyTitle: POLICY_TITLE,
              revision: 1,
              roundId: "801",
              roundNumber: 1,
              asOfOn: "2026-03-15",
              revisionDigest: digestV1,
              rosterDigest: rosterDigestV1,
              counts: {
                total: 2,
                requiredTotal: 2,
                acknowledged: 1,
                pending: 0,
                overdue: 1,
                excluded: 0,
                notRequired: 0,
              },
              selectedAt: "2026-07-05T09:00:00Z",
              rows: rosterRows,
            },
          },
        });
      },
    );
    await page.route(
      new RegExp(`/api/audit-engagements/${engagement.id}/policy-rosters/${ROSTER_ID}/export\\?`),
      (route) => {
        const format = new URL(route.request().url()).searchParams.get("format") ?? "csv";
        exportFormats.push(format);
        return route.fulfill({
          status: 200,
          headers: {
            "content-type": format === "csv" ? "text/csv; charset=utf-8" : "application/json",
            "content-disposition": `attachment; filename="engagement-roster-901.${format}"`,
          },
          body: format === "csv" ? "person,state\nMarco Alvarez,acknowledged\n" : JSON.stringify({ id: ROSTER_ID }),
        });
      },
    );
    await page.route(`**/api/audit-engagements/${engagement.id}/feedback*`, (route) => {
      if (route.request().method() === "POST") {
        const body = route.request().postDataJSON() as Schemas["WriteAuditFeedback"];
        feedbackPosts.push(body);
        if (body.action !== "disposition" && body.action !== "follow_up") {
          return route.fulfill({ status: 400, json: { error: "invalid_action" } });
        }
        const event: Schemas["AuditFeedbackEvent"] = {
          id: `fb-${feedbackPosts.length}`,
          kind: body.action === "disposition" ? "disposition" : "follow_up",
          selection: body.selection as Schemas["FeedbackSelection"],
          followUpId: body.action === "follow_up" ? `fup-${feedbackPosts.length}` : null,
          disposition: body.action === "disposition" ? body.disposition : null,
          message: body.action === "disposition" ? body.rationale : body.prompt,
          authorMemberId: reviewer.memberId,
          author: person(reviewer.memberId, "Daniel Okafor"),
          authorDisplayName: "Daniel Okafor",
          authorRole: "reviewer",
          recordedAt: "2026-07-06T10:00:00Z",
        };
        feedbackEvents.push(event);
        return route.fulfill({ status: 201, json: event });
      }
      return route.fulfill({ json: { access: reviewer, entries: feedbackEvents, nextBefore: null } });
    });

    await page.goto(`/?view=engagements&engagement=${engagement.id}&section=governance`);

    // 1. Inspect pinned policy version and record disposition + follow-up without stacking drawers.
    await page.getByRole("button", { name: `Inspect ${POLICY_TITLE}, version 1`, exact: true }).click();
    const policyDrawer = page.getByRole("dialog", { name: POLICY_TITLE });
    await expect(policyDrawer).toBeVisible();
    await expect(policyDrawer).toContainText(
      "All production changes must have documented peer review before deployment.",
    );
    await expect(policyDrawer).toContainText("Marcus Lee");
    await expect(page.getByRole("dialog")).toHaveCount(1);

    await policyDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
    await expect(page.getByRole("dialog")).toHaveCount(1);
    const dispDrawer = page.getByRole("dialog", { name: "Record disposition" });
    await expect(dispDrawer).toBeVisible();
    await dispDrawer.getByRole("radio", { name: "Follow-up requested", exact: true }).check();
    await dispDrawer.getByLabel("Disposition rationale").fill("Confirm emergency bypass rules.");
    await dispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
    await expect(notifications(page).getByText("Disposition recorded.", { exact: true })).toBeVisible();
    await dismissToasts(page);

    // Policy inspect drawer reappears as the single open dialog; open follow-up on the policy version.
    await expect(policyDrawer).toBeVisible();
    await policyDrawer.getByRole("button", { name: "Open follow-up", exact: true }).click();
    await expect(page.getByRole("dialog")).toHaveCount(1);
    const followUpDrawer = page.getByRole("dialog", { name: "Open follow-up question" });
    await followUpDrawer.getByLabel("Follow-up prompt").fill("Where are emergency changes logged?");
    await followUpDrawer.getByRole("button", { name: "Open follow-up", exact: true }).click();
    await expect(notifications(page).getByText("Follow-up opened.", { exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);

    // 2. Inspect pinned dated roster, export CSV/JSON, and submit disposition + follow-up.
    await page
      .getByRole("button", { name: new RegExp(`^Inspect ${POLICY_TITLE}, version 1 roster as of`) })
      .click();
    const rosterDrawer = page.getByRole("dialog", { name: POLICY_TITLE });
    await expect(rosterDrawer).toBeVisible();
    await expect(notifications(page).getByText("Follow-up opened.", { exact: true })).toHaveCount(0);
    await expect(rosterDrawer.getByLabel("Acknowledgement roster details")).toContainText("1 of 2");
    await expect(rosterDrawer).toContainText("Marco Alvarez");
    await expect(rosterDrawer).toContainText("Elena Rostova");

    await rosterDrawer.getByRole("button", { name: "Export CSV", exact: true }).click();
    await expect.poll(() => exportFormats).toEqual(["csv"]);
    await expect(notifications(page).getByText("Roster exported as CSV", { exact: true })).toBeVisible();
    await rosterDrawer.getByRole("button", { name: "Export JSON", exact: true }).click();
    await expect.poll(() => exportFormats).toEqual(["csv", "json"]);
    await expect(notifications(page).getByText("Roster exported as JSON", { exact: true })).toBeVisible();
    await expect(notifications(page).getByText("Roster exported as CSV", { exact: true })).toHaveCount(0);
    await expect(rosterDrawer.getByRole("button", { name: "Export JSON", exact: true })).toBeEnabled();

    const recordDisposition = rosterDrawer.getByRole("button", { name: "Record disposition", exact: true });
    await recordDisposition.focus();
    await recordDisposition.press("Enter");
    await expectToastsClearedByForm(page);
    await expect(page.getByRole("dialog")).toHaveCount(1);
    const rosterDispDrawer = page.getByRole("dialog", { name: "Record disposition" });
    await rosterDispDrawer.getByRole("radio", { name: "Accepted", exact: true }).check();
    await rosterDispDrawer.getByLabel("Disposition rationale").fill("Roster counts verified against HR snapshot.");
    await rosterDispDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
    await expect(rosterDrawer).toBeVisible();
    await expect(notifications(page).getByText("Disposition recorded.", { exact: true })).toBeVisible();
    await dismissToasts(page);

    await rosterDrawer.getByRole("button", { name: "Open follow-up", exact: true }).click();
    await expect(page.getByRole("dialog")).toHaveCount(1);
    const rosterFollowUp = page.getByRole("dialog", { name: "Open follow-up question" });
    await rosterFollowUp.getByLabel("Follow-up prompt").fill("Explain Elena Rostova's overdue reminder status.");
    await rosterFollowUp.getByRole("button", { name: "Open follow-up", exact: true }).click();
    await expect(rosterDrawer).toBeVisible();
    expect(await page.locator('[role="dialog"]').count()).toBeLessThanOrEqual(1);
    expect(policyInspectReads).toBe(1);
    expect(rosterInspectReads).toBe(1);

    expect(feedbackPosts).toHaveLength(4);
    expect(feedbackPosts[0]).toMatchObject({
      action: "disposition",
      selection: { kind: "policy_version", policyId: POLICY_ID, revision: 1 },
      disposition: "follow_up_requested",
      rationale: "Confirm emergency bypass rules.",
    });
    expect(feedbackPosts[1]).toMatchObject({
      action: "follow_up",
      selection: { kind: "policy_version", policyId: POLICY_ID, revision: 1 },
      prompt: "Where are emergency changes logged?",
    });
    expect(feedbackPosts[2]).toMatchObject({
      action: "disposition",
      selection: { kind: "policy_roster", policyRosterId: ROSTER_ID },
      disposition: "accepted",
      rationale: "Roster counts verified against HR snapshot.",
    });
    expect(feedbackPosts[3]).toMatchObject({
      action: "follow_up",
      selection: { kind: "policy_roster", policyRosterId: ROSTER_ID },
      prompt: "Explain Elena Rostova's overdue reminder status.",
    });
});

test("reviewer receives clean 403 refusal without content leakage or sign-out for unselected policy version or roster", async ({
  page,
}) => {
  const engagement = makeEngagement("eng-denied-1", "Scoped audit");

  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await routeContinuity(page, reviewer);
  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }),
  );
  await page.route(`**/api/audit-engagements/${engagement.id}`, (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        engagement,
        selections: [],
        reviewers: [],
        policies: [
          {
            policyId: POLICY_ID,
            revision: 1,
            title: POLICY_TITLE,
            effectiveFrom: "2026-01-01",
            supersededOn: "2026-06-01",
            revisionDigest: digestV1,
            approval: approvalV1,
            frozen: true,
          },
        ],
        policyRosters: [
          {
            id: ROSTER_ID,
            policyId: POLICY_ID,
            policyTitle: POLICY_TITLE,
            revision: 1,
            roundNumber: 1,
            asOfOn: "2026-03-15",
            revisionDigest: digestV1,
            rosterDigest: rosterDigestV1,
            counts: {
              total: 2,
              requiredTotal: 2,
              acknowledged: 1,
              pending: 0,
              overdue: 1,
              excluded: 0,
              notRequired: 0,
            },
            selectedAt: "2026-07-05T09:00:00Z",
          },
        ],
      },
    }),
  );
  await page.route(`**/api/audit-engagements/${engagement.id}/feedback*`, (route) =>
    route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }),
  );
  await page.route(
    `**/api/audit-engagements/${engagement.id}/policies/${POLICY_ID}/revisions/1`,
    (route) => route.fulfill({ status: 403, json: { error: "policy_access_denied" } }),
  );
  await page.route(
    `**/api/audit-engagements/${engagement.id}/policy-rosters/${ROSTER_ID}`,
    (route) => route.fulfill({ status: 403, json: { error: "policy_access_denied" } }),
  );

  await page.goto(`/?view=engagements&engagement=${engagement.id}&section=governance`);
  await expect(page.getByRole("heading", { level: 1, name: engagement.title })).toBeVisible();

  await page.getByRole("button", { name: `Inspect ${POLICY_TITLE}, version 1`, exact: true }).click();
  const policyDrawer = page.getByRole("dialog", { name: POLICY_TITLE });
  await expect(policyDrawer.getByRole("heading", { name: "Policy revision not selected" })).toBeVisible();
  await expect(policyDrawer).not.toContainText("Approved policy text");
  await expect(page.getByRole("heading", { name: /Sign in/i })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);

  await page
    .getByRole("button", { name: new RegExp(`^Inspect ${POLICY_TITLE}, version 1 roster as of`) })
    .click();
  const rosterDrawer = page.getByRole("dialog", { name: POLICY_TITLE });
  await expect(
    rosterDrawer.getByRole("heading", { name: "Acknowledgement roster not selected" }),
  ).toBeVisible();
  await expect(rosterDrawer).not.toContainText("Marco Alvarez");
  await expect(page.getByRole("heading", { name: /Sign in/i })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: engagement.title })).toBeVisible();
});

test("legacy member-prefixed roster row renders cleanly in PolicyRosterDrawer without scope failure", async ({
  page,
}) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [publishedPolicy], nextBefore: null } }),
  );
  await page.route(/\/api\/program\/policies\/required(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, required: [], nextAfter: null } }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        policy: publishedPolicy,
        currentRevision: revision2,
        lastPublishedRevision: revision2,
        inForceRevision: revision2,
      },
    }),
  );
  await page.route(`**/api/program/policies/${POLICY_ID}/timeline`, (route) =>
    route.fulfill({
      json: {
        access: operator,
        policyId: POLICY_ID,
        query: { asOf: null, from: null, to: null },
        inForceRevisions: [1],
        versions: [timelineV1],
      } satisfies Schemas["PolicyTimelineResponse"],
    }),
  );
  await page.route(
    new RegExp(`/api/program/policies/${POLICY_ID}/revisions/1/roster(?:\\?|$)`),
    (route) =>
      route.fulfill({
        json: {
          ...makeRosterResponse(1, "2026-03-15", operator),
          roundId: null,
          roundNumber: null,
          counts: {
            total: 1,
            requiredTotal: 1,
            acknowledged: 1,
            pending: 0,
            overdue: 0,
            excluded: 0,
            notRequired: 0,
          },
          rows: [
            {
              personId: "member:legacy-emp",
              memberId: "legacy-emp",
              displayName: "Legacy Employee",
              email: "legacy@northwind.example",
              sourceKind: "direct",
              sourceGroupName: null,
              addedAt: "2026-01-10T09:00:00Z",
              dueOn: null,
              state: "acknowledged",
              acknowledgedAt: "2026-01-12T10:00:00Z",
              revisionDigest: digestV1,
              reason: null,
            },
          ],
        } satisfies PolicyRosterResponse,
      }),
  );

  await page.goto(`/policies?policy=${POLICY_ID}&tab=timeline`);
  await expect(page.getByRole("heading", { name: "Policy timeline", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "View roster", exact: true }).click();

  const drawer = page.getByRole("dialog", { name: "Acknowledgement roster · Revision 1" });
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText("Legacy Employee");
  await expect(page.getByRole("heading", { name: /Sign in/i })).toHaveCount(0);
});

test(
  "policy and roster peeks restore keyboard focus to their Inspect triggers across sibling feedback handoffs",
  { tag: "@matrix" },
  async ({ page }) => {
    const engagement = makeEngagement("eng-focus-1", "H1 2026 Focus Audit");

    await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await routeContinuity(page, reviewer);
    await page.route("**/api/audit-engagements", (route) =>
      route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }),
    );
    await page.route(`**/api/audit-engagements/${engagement.id}`, (route) =>
      route.fulfill({
        json: {
          access: reviewer,
          engagement,
          selections: [],
          reviewers: [],
          policies: [
            {
              policyId: POLICY_ID,
              revision: 1,
              title: POLICY_TITLE,
              effectiveFrom: "2026-01-01",
              supersededOn: "2026-06-01",
              revisionDigest: digestV1,
              approval: approvalV1,
              frozen: true,
            },
          ],
          policyRosters: [
            {
              id: ROSTER_ID,
              policyId: POLICY_ID,
              policyTitle: POLICY_TITLE,
              revision: 1,
              roundNumber: 1,
              asOfOn: "2026-03-15",
              revisionDigest: digestV1,
              rosterDigest: rosterDigestV1,
              counts: {
                total: 2,
                requiredTotal: 2,
                acknowledged: 1,
                pending: 0,
                overdue: 1,
                excluded: 0,
                notRequired: 0,
              },
              selectedAt: "2026-07-05T09:00:00Z",
            },
          ],
        },
      }),
    );
    await page.route(`**/api/audit-engagements/${engagement.id}/feedback*`, (route) =>
      route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } }),
    );
    await page.route(
      `**/api/audit-engagements/${engagement.id}/policies/${POLICY_ID}/revisions/1`,
      (route) =>
        route.fulfill({
          json: {
            access: reviewer,
            policy: {
              policyId: POLICY_ID,
              revision: 1,
              title: POLICY_TITLE,
              content: "All production changes must have documented peer review before deployment.",
              effectiveFrom: "2026-01-01",
              supersededOn: "2026-06-01",
              revisionDigest: digestV1,
              approval: approvalV1,
              frozen: true,
            },
          },
        }),
    );
    await page.route(
      `**/api/audit-engagements/${engagement.id}/policy-rosters/${ROSTER_ID}`,
      (route) =>
        route.fulfill({
          json: {
            access: reviewer,
            roster: {
              id: ROSTER_ID,
              policyId: POLICY_ID,
              policyTitle: POLICY_TITLE,
              revision: 1,
              roundId: "801",
              roundNumber: 1,
              asOfOn: "2026-03-15",
              revisionDigest: digestV1,
              rosterDigest: rosterDigestV1,
              counts: {
                total: 2,
                requiredTotal: 2,
                acknowledged: 1,
                pending: 0,
                overdue: 1,
                excluded: 0,
                notRequired: 0,
              },
              selectedAt: "2026-07-05T09:00:00Z",
              rows: rosterRows,
            },
          },
        }),
    );

    await page.goto(`/?view=engagements&engagement=${engagement.id}&section=governance`);

    const inspectPolicy = page.getByRole("button", { name: `Inspect ${POLICY_TITLE}, version 1`, exact: true });
    await inspectPolicy.click();
    const policyDrawer = page.getByRole("dialog", { name: POLICY_TITLE });
    await expect(policyDrawer).toBeVisible();
    await expect(policyDrawer.getByRole("button", { name: "Record disposition", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(inspectPolicy).toBeFocused();

    // Policy peek focus survives the sibling feedback drawer handoff.
    await inspectPolicy.click();
    await expect(policyDrawer).toBeVisible();
    await policyDrawer.getByRole("button", { name: "Record disposition", exact: true }).click();
    const dispDrawer = page.getByRole("dialog", { name: "Record disposition" });
    await expect(dispDrawer).toBeVisible();
    await dispDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(dispDrawer).toHaveCount(0);
    await expect(policyDrawer).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(inspectPolicy).toBeFocused();

    // Roster peek focus survives the sibling follow-up drawer handoff.
    const inspectRoster = page.getByRole("button", {
      name: new RegExp(`^Inspect ${POLICY_TITLE}, version 1 roster as of`),
    });
    await inspectRoster.click();
    const rosterDrawer = page.getByRole("dialog", { name: POLICY_TITLE });
    await expect(rosterDrawer).toBeVisible();
    await rosterDrawer.getByRole("button", { name: "Open follow-up", exact: true }).click();
    const followUpDrawer = page.getByRole("dialog", { name: "Open follow-up question" });
    await expect(followUpDrawer).toBeVisible();
    await followUpDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await expect(followUpDrawer).toHaveCount(0);
    await expect(rosterDrawer).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("dialog")).toHaveCount(0);
    await expect(inspectRoster).toBeFocused();
  },
);
