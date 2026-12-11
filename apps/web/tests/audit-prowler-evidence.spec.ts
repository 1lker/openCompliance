import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { person } from "./support/people";
import { truncateMiddle } from "../src/ui/truncate";

type AuditEngagement = components["schemas"]["AuditEngagement"];
type ProwlerEvidence = components["schemas"]["ProwlerEvidence"];

const reviewer: WorkspaceAccess = {
  workspaceId: "alpha",
  memberId: "auditor",
  role: "reviewer",
};

const engagement: AuditEngagement = {
  id: "audit-prowler-1",
  workspaceId: "alpha",
  title: "Q1 AWS S3 Scanner Review",
  ...releasedTeam,
  createdByMemberId: "operator",
  createdBy: person("operator", "Priya Shah"),
  periodFrom: "2026-01-01",
  periodUntil: "2026-02-01",
  periodState: "ended",
  createdAt: "2026-02-02T09:30:00Z",
};

const digestA = `sha256:${"a".repeat(64)}`;
const digestB = `sha256:${"b".repeat(64)}`;

const prowlerInPeriodCurrentRev: ProwlerEvidence = {
  id: "401",
  controlRevision: 2,
  scannerVersion: "5.53.0",
  accountId: "111122223333",
  checkId: "s3_account_level_public_access_blocks",
  resourceId: "arn:aws:s3:us-east-1:111122223333:account",
  observedAt: "2026-01-25T14:00:00Z",
  sourceDigest: digestA,
  reportedVerdict: "pass",
  reportedCoverage: "partial",
  freshnessAtImport: "recent",
  submittedByMemberId: "operator",
  submittedBy: person("operator", "Priya Shah"),
  recordedAt: "2026-01-25T15:00:00Z",
};

const prowlerInclusiveStartOldRev: ProwlerEvidence = {
  id: "400",
  controlRevision: 1,
  scannerVersion: "5.53.0",
  accountId: "111122223333",
  checkId: "s3_account_level_public_access_blocks",
  resourceId: "arn:aws:s3:us-west-2:111122223333:account",
  observedAt: "2026-01-01T00:00:00Z",
  sourceDigest: digestB,
  reportedVerdict: "fail",
  reportedCoverage: "complete",
  freshnessAtImport: "stale",
  submittedByMemberId: "prior-operator",
  recordedAt: "2026-01-03T11:30:00Z",
};

test("assigned reviewer inspects frozen Prowler projections with zero operator catalog calls, strips untrusted fields, and passes WCAG 2.2 AA", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ json: reviewer }));

  let operatorCatalogCalls = 0;
  const forbiddenCatalog = (route: Parameters<Parameters<Page["route"]>[1]>[0]) => {
    operatorCatalogCalls += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  };
  await page.route(/\/api\/controls(?:\/|\?|$)/, forbiddenCatalog);
  await page.route(/\/api\/checks(?:\/|\?|$)/, forbiddenCatalog);
  await page.route(/\/api\/external-findings(?:\/|\?|$)/, forbiddenCatalog);
  await page.route(/\/api\/workspace\/members(?:\/|\?|$)/, forbiddenCatalog);

  let feedbackCalls = 0;
  await page.route("**/api/audit-engagements/audit-prowler-1/feedback*", (route) => {
    feedbackCalls += 1;
    return route.fulfill({ json: { access: reviewer, entries: [], nextBefore: null } });
  });

  await page.route("**/api/audit-engagements", (route) =>
    route.fulfill({ json: { access: reviewer, engagements: [engagement], nextAfter: null } }),
  );
  await page.route("**/api/audit-engagements/audit-prowler-1", (route) =>
    route.fulfill({
      json: {
        access: reviewer,
        engagement,
        selections: [],
        prowlerEvidence: [
          {
            controlId: "12",
            evidence: {
              ...prowlerInPeriodCurrentRev,
              report: "SYNTHETIC-RAW-REPORT-MUST-NOT-RENDER",
              requestId: "secret-req-id-must-not-render",
              ready: true,
              readiness: "compliant-must-not-render",
            },
          },
          {
            controlId: "12",
            evidence: prowlerInclusiveStartOldRev,
          },
        ],
      },
    }),
  );

  await page.goto("/?view=engagements&engagement=audit-prowler-1&section=evidence");
  await expect(page.getByRole("heading", { name: engagement.title, exact: true })).toBeVisible();
  await expect(page.getByRole("heading", { name: "Selected evidence (2)", exact: true })).toBeVisible();

  const pinned = page.getByRole("region", { name: "Pinned Prowler scanner results (2)", exact: true });
  await expect(pinned).toBeVisible();
  await expect(pinned.getByText("Scanner reported: Pass", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Coverage: Partial", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Freshness at import: Recent", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Scanner reported: Fail", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Coverage: Complete", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Freshness at import: Stale", { exact: true })).toBeVisible();
  await expect(pinned.getByText(truncateMiddle(digestA), { exact: true })).toBeVisible();
  await expect(pinned.getByText(truncateMiddle(digestB), { exact: true })).toBeVisible();
  await expect(pinned.getByText(prowlerInPeriodCurrentRev.resourceId, { exact: true })).toBeVisible();
  await expect(pinned.getByText(prowlerInclusiveStartOldRev.resourceId, { exact: true })).toBeVisible();
  await expect(pinned.getByText(/separate from control readiness and reviewer disposition/i)).toBeVisible();
  // Who submitted a result reads as a name; a member the response sent no person for is "Unknown member", never the ID.
  await expect(pinned.getByText("Priya Shah", { exact: true })).toBeVisible();
  await expect(pinned.getByText("Unknown member", { exact: true })).toHaveCount(1);
  await expect(pinned.getByText("operator", { exact: true })).toHaveCount(0);
  await expect(pinned).not.toContainText(prowlerInclusiveStartOldRev.submittedByMemberId);

  // Never render untrusted raw report/secrets or readiness conflation or links or operator actions.
  await expect(page.getByText("SYNTHETIC-RAW-REPORT-MUST-NOT-RENDER")).toHaveCount(0);
  await expect(page.getByText("secret-req-id-must-not-render")).toHaveCount(0);
  await expect(page.getByText("compliant-must-not-render")).toHaveCount(0);
  await expect(pinned.getByRole("link")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "New engagement", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Revoke engagement" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record disposition" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Open follow-up" })).toHaveCount(0);
  await expect(page.getByText("Select a pinned check revision or external report above to inspect it.")).toHaveCount(0);

  expect(operatorCatalogCalls).toBe(0);
  expect(feedbackCalls).toBe(0);
});
