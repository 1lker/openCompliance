import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { person } from "./support/people";

type Schemas = components["schemas"];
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
const ROSTER_ID = "901";

const digestV1 = `sha256:${"1".repeat(64)}`;
const rosterDigestV1 = `sha256:${"a".repeat(64)}`;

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
