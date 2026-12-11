import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { releasedTeam } from "./support/auditTeam";
import { routeContinuity } from "./support/engagementAssurance";
import { person } from "./support/people";

type Catalog = components["schemas"]["TestCatalog"];
type Entry = components["schemas"]["TestCatalogEntry"];
type Detail = components["schemas"]["TestRuleDetail"];
type CustomEntry = components["schemas"]["CustomCatalogEntry"];
type CustomDetail = components["schemas"]["CustomRuleDetail"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const digestPinned = `sha256:${"a".repeat(64)}`;
const digestCustom = `sha256:${"b".repeat(64)}`;
const digestClosed = `sha256:${"c".repeat(64)}`;

const changeApprovalVersion = {
  version: "github.change-approval@1",
  checks: "Every merged pull request was approved by someone other than its author.",
  passesWhen: "An independent reviewer approved the final head before merge.",
  failsWhen: "The pull request was merged without independent approval.",
  insufficientWhen: "Reviews could not be read in full.",
};

const githubEntry: Entry = {
  ruleId: "github.change-approval",
  title: "Change approval",
  provider: "github",
  version: changeApprovalVersion.version,
  permissions: ["pull_requests:read"],
  resourceScope: "Merged pull requests.",
  cadence: { kind: "scheduled", intervalHours: 24 },
  requirements: [],
  howToFix: "Require an independent approving review before merge.",
  versions: [changeApprovalVersion],
  connectorHealth: "configured",
  state: "run",
  scopes: [{
    targetId: "77",
    targetName: "northwind/payments-api",
    result: "failed",
    ruleVersion: changeApprovalVersion.version,
    versionKnown: true,
    checkId: "github-approval-6a1f",
    checkedAt: "2026-12-02T09:05:00Z",
    coverage: "complete",
    coverageReasons: [],
    runReason: null,
    lastCompleteRunAt: "2026-12-02T09:05:00Z",
  }],
};

const pinnedCheck: Check = {
  id: "github-approval-6a1f",
  title: "Change approval for PR #184",
  description: "Independent review before production merge.",
  repository: "northwind/payments-api",
  checkedAt: "2026-12-02T09:00:00Z",
  status: "failed",
  rule: "Every merged pull request requires an independent approval.",
  observations: [],
};

const pinnedCustomCheck: Check = {
  id: "custom-1",
  title: "Backup restore tested on orders-db",
  description: "Restore test run.",
  repository: "orders-db",
  checkedAt: "2026-12-06T04:00:00Z",
  status: "passed",
  rule: "The restore finished and every table was read.",
  observations: [],
};

const customEntry: CustomEntry = {
  rule: {
    id: "backups.restore-tested",
    title: "Backup restore tested",
    description: "Database backups were restored into a scratch instance.",
    passesWhen: "The restore finished and every table was read.",
    failsWhen: "The restore failed.",
    cadenceHours: 24,
    createdBy: priya,
    createdAt: "2026-12-01T09:00:00Z",
  },
  state: "reported",
  latestReportedAt: "2026-12-06T04:00:00Z",
  results: { subjects: 2, passed: 1, failed: 0, insufficientEvidence: 1, notApplicable: 0 },
};

const openEngagement = {
  id: "eng-1",
  workspaceId: reviewer.workspaceId,
  title: "FY2026 SOC 2 Type II",
  ...releasedTeam,
  periodFrom: "2026-10-01",
  periodUntil: "2026-12-31",
  createdByMemberId: operator.memberId,
  createdBy: priya,
  createdAt: "2026-11-01T09:00:00Z",
  periodState: "in_progress" as const,
  revokedAt: null,
  revokedByMemberId: null,
};

const secondOpenEngagement = {
  ...openEngagement,
  id: "eng-2",
  title: "PCI DSS readiness review",
};

const completedEngagement = {
  ...openEngagement,
  id: "eng-closed",
  title: "Completed Q3 audit",
  state: "completed" as const,
  completedAt: "2026-11-20T09:00:00Z",
};

const revokedEngagement = {
  ...openEngagement,
  id: "eng-revoked",
  title: "Revoked pilot",
  revokedAt: "2026-11-25T09:00:00Z",
  revokedByMemberId: operator.memberId,
};

async function mockRuleAndCustomRoutes(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, entries: [githubEntry], unknown: [] } satisfies Catalog }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
    route.fulfill({ json: { access, rules: [customEntry], nextAfter: null, total: 1 } }));
  await page.route("**/api/test-catalog/github.change-approval*", (route) => {
    const body: Detail = {
      access,
      entry: githubEntry,
      settings: [],
      runs: [
        {
          checkId: "github-approval-6a1f",
          title: "Change approval",
          pullRequest: 184,
          ruleVersion: changeApprovalVersion.version,
          versionKnown: true,
          targetName: "northwind/payments-api",
          result: "failed",
          checkedAt: "2026-12-02T09:00:00Z",
          coverage: "complete",
          coverageReasons: [],
        },
        {
          checkId: "github-approval-5e02",
          title: "Change approval",
          pullRequest: 183,
          ruleVersion: changeApprovalVersion.version,
          versionKnown: true,
          targetName: "northwind/payments-api",
          result: "passed",
          checkedAt: "2026-12-02T08:40:00Z",
          coverage: "complete",
          coverageReasons: [],
        },
        {
          checkId: "github-approval-31c0",
          title: "Change approval",
          pullRequest: 181,
          ruleVersion: changeApprovalVersion.version,
          versionKnown: true,
          targetName: "northwind/payments-api",
          result: "insufficient_evidence",
          checkedAt: "2026-12-01T09:00:00Z",
          coverage: "partial",
          coverageReasons: ["missing_permission"],
        },
      ],
      controls: [],
      intendedControls: [],
      starterControls: [],
      detachedControls: [],
    };
    return route.fulfill({ json: body });
  });
  await page.route("**/api/custom-rules/backups.restore-tested*", (route) => {
    const body: CustomDetail = {
      access,
      entry: customEntry,
      results: [
        {
          subject: "orders-db",
          result: "passed",
          reportedOutcome: "passed",
          coverage: "complete",
          coverageReason: null,
          checkedAt: "2026-12-06T04:00:00Z",
          checkId: "custom-1",
          tokenName: "Backup script",
        },
        {
          subject: "billing-db",
          result: "insufficient_evidence",
          reportedOutcome: "passed",
          coverage: "incomplete",
          coverageReason: "Two tables were skipped",
          checkedAt: "2026-12-06T03:00:00Z",
          checkId: "custom-2",
          tokenName: "Backup script",
        },
      ],
      nextAfter: null,
      controls: [],
    };
    return route.fulfill({ json: body });
  });
}

test("a reviewer's test run link opens the pinned evidence item at its pinned revision inside their engagement, and unpinned runs show no link", async ({ page }) => {
  let checkApiReads = 0;
  let releaseList!: () => void;
  const holdList = new Promise<void>((resolve) => { releaseList = resolve; });

  await page.route("**/api/checks/**", (route) => {
    checkApiReads += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await mockRuleAndCustomRoutes(page, reviewer);
  await routeContinuity(page, reviewer);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, async (route) => {
    await holdList;
    return route.fulfill({
      json: {
        access: reviewer,
        engagements: [openEngagement, secondOpenEngagement, completedEngagement, revokedEngagement],
        nextAfter: null,
      },
    });
  });
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement: openEngagement,
      reviewers: [],
      selections: [
        { kind: "check", checkId: pinnedCheck.id, evidenceRevisionDigest: digestPinned, title: pinnedCheck.title },
        { kind: "check", checkId: pinnedCustomCheck.id, evidenceRevisionDigest: digestCustom, title: pinnedCustomCheck.title },
      ],
      reviewSummary: { accepted: 0, waitingForReview: 2, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-2", (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement: secondOpenEngagement,
      reviewers: [],
      selections: [],
      reviewSummary: { accepted: 0, waitingForReview: 0, flagged: 0 },
    },
  }));
  await page.route("**/api/audit-engagements/eng-closed", (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement: completedEngagement,
      reviewers: [],
      selections: [
        { kind: "check", checkId: "github-approval-5e02", evidenceRevisionDigest: digestClosed, title: "Closed PR #183" },
      ],
      reviewSummary: { accepted: 1, waitingForReview: 0, flagged: 0 },
    },
  }));
  await page.route(`**/api/audit-engagements/eng-1/checks/${pinnedCheck.id}/revisions/*`, (route) => route.fulfill({
    json: {
      access: reviewer,
      evidenceRevisionDigest: digestPinned,
      captureDigest: null,
      evidence: pinnedCheck,
      exception: null,
      coveredBy: null,
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) => route.fulfill({
    json: { access: reviewer, entries: [], nextBefore: null },
  }));

  await page.goto("/tests?rule=github.change-approval");
  await expect(page.getByRole("heading", { name: "Change approval", level: 1 })).toBeVisible();
  // While engagements are loading, never flash a /evidence?check=... link to the reviewer.
  await expect(page.getByText("Pull request #184")).toBeVisible();
  await expect(page.getByRole("link", { name: "Pull request #184" })).toHaveCount(0);

  releaseList();

  const expectedHref = `/audits/engagements?engagement=eng-1&item=check&check=${pinnedCheck.id}&revision=${encodeURIComponent(digestPinned)}`;
  const pinnedLink = page.getByRole("link", { name: "Pull request #184" });
  await expect(pinnedLink).toHaveAttribute("href", expectedHref);

  // Unpinned run and run only pinned in a completed engagement show plain text with no link.
  await expect(page.getByText("Pull request #183")).toBeVisible();
  await expect(page.getByRole("link", { name: "Pull request #183" })).toHaveCount(0);
  await expect(page.getByText("Pull request #181")).toBeVisible();
  await expect(page.getByRole("link", { name: "Pull request #181" })).toHaveCount(0);

  // Following the link lands directly on the engagement record with the pinned check at its pinned revision.
  await pinnedLink.click();
  await expect(page).toHaveURL((url) =>
    url.pathname === "/audits/engagements"
    && url.searchParams.get("engagement") === "eng-1"
    && url.searchParams.get("item") === "check"
    && url.searchParams.get("check") === pinnedCheck.id
    && url.searchParams.get("revision") === digestPinned);
  await expect(page.getByRole("heading", { name: openEngagement.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: pinnedCheck.title })).toBeVisible();
  await expect(page.getByText("sha256:aaaaaa…aaaa", { exact: true })).toBeVisible();

  // TestPeek also links pinned runs into the engagement and renders unpinned runs as plain text.
  await page.goto("/tests?peek=test:github.change-approval");
  const testPeek = page.getByRole("dialog", { name: "Change approval" });
  await expect(testPeek.getByRole("link", { name: "Pull request #184" })).toHaveAttribute("href", expectedHref);
  await expect(testPeek.getByText("Pull request #183")).toBeVisible();
  await expect(testPeek.getByRole("link", { name: "Pull request #183" })).toHaveCount(0);
  await expect(testPeek.getByText("Pull request #181")).toBeVisible();
  await expect(testPeek.getByRole("link", { name: "Pull request #181" })).toHaveCount(0);
  await testPeek.getByRole("link", { name: "Pull request #184" }).click();
  await expect(page).toHaveURL((url) =>
    url.pathname === "/audits/engagements"
    && url.searchParams.get("engagement") === "eng-1"
    && url.searchParams.get("item") === "check"
    && url.searchParams.get("check") === pinnedCheck.id
    && url.searchParams.get("revision") === digestPinned);
  expect(checkApiReads).toBe(0);
});

test("a reviewer's custom rule result links to its pinned item inside their engagement and hides links for unpinned results", async ({ page }) => {
  let checkApiReads = 0;
  await page.route("**/api/checks/**", (route) => {
    checkApiReads += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await mockRuleAndCustomRoutes(page, reviewer);
  await routeContinuity(page, reviewer);
  await page.route(/\/api\/audit-engagements(?:\?|$)/, (route) => route.fulfill({
    json: { access: reviewer, engagements: [openEngagement], nextAfter: null },
  }));
  await page.route("**/api/audit-engagements/eng-1", (route) => route.fulfill({
    json: {
      access: reviewer,
      engagement: openEngagement,
      reviewers: [],
      selections: [
        { kind: "check", checkId: pinnedCustomCheck.id, evidenceRevisionDigest: digestCustom, title: pinnedCustomCheck.title },
      ],
      reviewSummary: { accepted: 0, waitingForReview: 1, flagged: 0 },
    },
  }));
  await page.route(`**/api/audit-engagements/eng-1/checks/${pinnedCustomCheck.id}/revisions/*`, (route) => route.fulfill({
    json: {
      access: reviewer,
      evidenceRevisionDigest: digestCustom,
      captureDigest: null,
      evidence: pinnedCustomCheck,
      exception: null,
      coveredBy: null,
    },
  }));
  await page.route("**/api/audit-engagements/eng-1/feedback*", (route) => route.fulfill({
    json: { access: reviewer, entries: [], nextBefore: null },
  }));

  await page.goto("/tests?custom=backups.restore-tested");
  const results = page.getByRole("region", { name: "Results" });
  const pinnedRow = results.getByRole("row").filter({ hasText: "orders-db" });
  const unpinnedRow = results.getByRole("row").filter({ hasText: "billing-db" });

  const expectedHref = `/audits/engagements?engagement=eng-1&item=check&check=${pinnedCustomCheck.id}&revision=${encodeURIComponent(digestCustom)}`;
  await expect(pinnedRow.getByRole("link")).toHaveAttribute("href", expectedHref);
  await expect(unpinnedRow).toContainText("6 Dec 2026, 03:00 UTC");
  await expect(unpinnedRow.getByRole("link")).toHaveCount(0);

  await pinnedRow.getByRole("link").click();
  await expect(page.getByRole("heading", { name: openEngagement.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: pinnedCustomCheck.title })).toBeVisible();
  await expect(page.getByText("sha256:bbbbbb…bbbb", { exact: true })).toBeVisible();
  expect(checkApiReads).toBe(0);
});

test("an operator's run links stay pointed at Evidence and never read audit engagements", async ({ page }) => {
  let engagementReads = 0;
  await page.route("**/api/audit-engagements*", (route) => {
    engagementReads += 1;
    return route.abort();
  });
  await mockRuleAndCustomRoutes(page, operator);

  await page.goto("/tests?rule=github.change-approval");
  await expect(page.getByRole("link", { name: "Pull request #184" }))
    .toHaveAttribute("href", "/evidence?check=github-approval-6a1f");
  await expect(page.getByRole("link", { name: "Pull request #183" }))
    .toHaveAttribute("href", "/evidence?check=github-approval-5e02");

  await page.goto("/tests?peek=test:github.change-approval");
  const testPeek = page.getByRole("dialog", { name: "Change approval" });
  await expect(testPeek.getByRole("link", { name: "Pull request #184" }))
    .toHaveAttribute("href", "/evidence?check=github-approval-6a1f");
  await expect(testPeek.getByRole("link", { name: "Pull request #183" }))
    .toHaveAttribute("href", "/evidence?check=github-approval-5e02");

  await page.goto("/tests?custom=backups.restore-tested");
  const results = page.getByRole("region", { name: "Results" });
  await expect(results.getByRole("row").filter({ hasText: "orders-db" }).getByRole("link"))
    .toHaveAttribute("href", "/evidence?check=custom-1");
  await expect(results.getByRole("row").filter({ hasText: "billing-db" }).getByRole("link"))
    .toHaveAttribute("href", "/evidence?check=custom-2");
  expect(engagementReads).toBe(0);
});
