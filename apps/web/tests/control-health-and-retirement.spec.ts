import { expect, test } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { notifications } from "./support/toast";

const operator: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "workspace_administration", reach: "workspace" },
  ],
};
const priya = person("priya-shah", "Priya Shah");

const failingControl: Control = {
  id: "21",
  title: "Production change approval",
  objective: "Every production change is approved before merge.",
  scope: "Production repositories",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-06-01",
  reviewIntervalMonths: 6,
  reviewDueOn: "2027-06-01",
  reviewState: "upcoming",
  freshness: { state: "current", date: "2026-12-11" },
  health: {
    state: "check_failed",
    evidenceDate: "2026-12-11",
    latestCheckResult: "failed",
    latestCheckAt: "2026-12-11T14:20:00Z",
    failedChecks: 1,
    insufficientChecks: 0,
    notReportedChecks: 0,
    passedChecks: 0,
    missingRequiredItems: 0,
    totalRequiredItems: 1,
    sourceProvider: "github",
    sourceDisconnected: true,
    sourceExplicitlyDisconnected: false,
    openRemediationCount: 0,
    openRemediationDueOn: null,
  },
  retirement: null,
  evidenceCadence: "continuous_automated",
  automatedRule: "github.change-approval@1",
  createdByMemberId: "priya-shah",
  createdAt: "2026-03-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: "priya-shah",
  revisedBy: priya,
  revisedAt: "2026-12-11T10:00:00Z",
};

const overdueNeedsWorkControl: Control = {
  id: "16",
  title: "Quarterly access review",
  objective: "Production access is reviewed every quarter.",
  scope: "Production infrastructure",
  ownerMemberId: "priya-shah",
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2026-12-04",
  reviewIntervalMonths: 3,
  reviewDueOn: "2026-12-04",
  reviewState: "overdue",
  freshness: { state: "current", date: "2026-12-10" },
  health: {
    state: "needs_work",
    evidenceDate: "2026-12-10",
    latestCheckResult: null,
    latestCheckAt: null,
    failedChecks: 0,
    insufficientChecks: 0,
    notReportedChecks: 0,
    passedChecks: 0,
    missingRequiredItems: 0,
    totalRequiredItems: 0,
    sourceProvider: null,
    sourceDisconnected: false,
    sourceExplicitlyDisconnected: false,
    openRemediationCount: 1,
    openRemediationDueOn: "2027-01-10",
  },
  retirement: null,
  evidenceCadence: "periodic_manual",
  evidenceInterval: "quarterly",
  evidenceGraceDays: 10,
  evidenceAssigneeMemberId: "priya-shah",
  evidenceAssignee: priya,
  automatedRule: null,
  createdByMemberId: "priya-shah",
  createdAt: "2026-03-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: "priya-shah",
  revisedBy: priya,
  revisedAt: "2026-12-01T09:00:00Z",
};

const catalog: components["schemas"]["TestCatalog"] = {
  access: operator,
  entries: [
    {
      ruleId: "github.change-approval",
      title: "Change approval",
      provider: "github",
      version: "github.change-approval@1",
      permissions: [],
      resourceScope: "Merged pull requests.",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [],
      howToFix: "Connect GitHub and run the test.",
      versions: [{ version: "github.change-approval@1", checks: "Checks.", passesWhen: "Passes.", failsWhen: "Fails.", insufficientWhen: "Insufficient." }],
      connectorHealth: "not_configured",
      state: "never_run",
      scopes: [],
    },
  ],
  unknown: [],
};

test("failing control shows Check failed across register, peek, header and item row; retiring a control removes it from active register and logs history and server-filtered activity", async ({ page }) => {
  let activeControls: Control[] = [failingControl, overdueNeedsWorkControl];
  let retiredControl: Control | null = null;
  const retireCalls: unknown[] = [];
  const activityUrls: string[] = [];

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: catalog }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: operator, memberIds: ["priya-shah"], people: [priya], nextAfter: null } }),
  );
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        controls: activeControls,
        hasMore: false,
        nextBefore: null,
        owners: [priya],
      },
    }),
  );
  await page.route(/\/api\/controls\/21\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, revisions: [failingControl], nextBefore: null } }),
  );
  await page.route(/\/api\/controls\/16\/revisions(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        revisions: [retiredControl ?? overdueNeedsWorkControl],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/controls/16/retire", async (route) => {
    const body = route.request().postDataJSON();
    retireCalls.push(body);
    retiredControl = {
      ...overdueNeedsWorkControl,
      health: {
        ...overdueNeedsWorkControl.health!,
        state: "retired",
      },
      retirement: {
        retiredAt: "2026-12-12T11:30:00Z",
        retiredByMemberId: "priya-shah",
        retiredBy: priya,
        reason: null,
      },
    };
    activeControls = [failingControl];
    return route.fulfill({ status: 201, json: { access: operator, control: retiredControl } });
  });
  await page.route("**/api/controls/21/evidence-items*", (route) => {
    if (route.request().url().includes("library-changes")) {
      return route.fulfill({ json: { access: operator, version: 1, changes: [] } });
    }
    return route.fulfill({
      json: {
        access: operator,
        items: [
          {
            id: "101",
            libraryItemId: null,
            revision: 1,
            name: "Change approval test result",
            description: "Automated pull request review verification.",
            type: "automated",
            cadence: "continuous",
            interval: null,
            providingRole: "Engineering",
            need: "required",
            requiredWhen: null,
            rule: "github.change-approval",
            status: "active",
            notApplicableReason: null,
            revisedAt: "2026-12-11T10:00:00Z",
            revisedByMemberId: "priya-shah",
            revisedBy: priya,
            state: "current",
            dueOn: null,
            latestDocument: null,
            documentCount: 0,
            latestCheck: {
              linkId: "5",
              checkId: "chk-21",
              checkTitle: "Change approval #21",
              result: "failed",
              checkedAt: "2026-12-11T14:20:00Z",
              evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
            },
            checkCount: 1,
          },
        ],
        nextAfter: null,
      },
    });
  });
  await page.route("**/api/controls/16/evidence-items*", (route) => {
    if (route.request().url().includes("library-changes")) {
      return route.fulfill({ json: { access: operator, version: 1, changes: [] } });
    }
    return route.fulfill({ json: { access: operator, items: [], nextAfter: null } });
  });
  await page.route("**/api/controls/*/evidence-periods*", (route) =>
    route.fulfill({ json: { access: operator, revision: 1, periods: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/prowler-findings*", (route) => {
    const controlId = /\/api\/controls\/([^/]+)\/prowler-findings/.exec(route.request().url())?.[1] ?? "21";
    return route.fulfill({
      json: {
        access: operator,
        controlId,
        catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    });
  });
  await page.route("**/api/controls/*/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/*/reviews*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        schedule: { intervalMonths: 3, dueOn: "2026-12-04", state: "overdue", revision: 1, intervalMonthsMax: 95_676 },
        reviews: [],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/controls/*/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }),
  );
  await page.route("**/api/framework-packs/controls/*/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [] } }),
  );
  await page.route("**/api/controls/*/scope*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }),
  );
  await page.route("**/api/workspace/activity*", (route) => {
    activityUrls.push(route.request().url());
    return route.fulfill({
      json: {
        access: operator,
        events: retiredControl ? [
          {
            id: "900",
            recordedAt: "2026-12-12T11:30:00Z",
            kind: "control_retired",
            memberId: "priya-shah",
            member: priya,
            controlId: "16",
            controlRevision: 1,
            controlTitle: overdueNeedsWorkControl.title,
            checkId: null,
            externalFindingId: null,
            auditEngagementId: null,
            auditItemId: null,
            applicabilityStatementId: null,
            policyId: null,
            policyRevision: null,
            documentId: null,
            documentVersion: null,
            previousMemberId: null,
            actorMemberId: null,
          },
        ] : [],
        nextBefore: null,
      },
    });
  });

  // 1. Register shows truthful health (never "Current") for both failing and needs-work controls.
  await page.goto("/controls");
  const failingRow = page.getByRole("row", { name: /Production change approval/ });
  await expect(failingRow).toContainText("Check failed");
  await expect(failingRow).not.toContainText("Current");
  const needsWorkRow = page.getByRole("row", { name: /Quarterly access review/ });
  await expect(needsWorkRow).toContainText("Needs work");
  await expect(needsWorkRow).not.toContainText("Current");

  // 2. ControlPeek agrees on health, shows Latest check, omits constant Applicability, and adapts primary action.
  await failingRow.getByRole("link", { name: failingControl.title }).click();
  const peek = page.getByRole("dialog", { name: failingControl.title, exact: true });
  await expect(peek).toContainText("Check failed");
  await expect(peek).not.toContainText("Current");
  await expect(peek).toContainText("Failed");
  await expect(peek).not.toContainText("Applicability");

  // 3. Full record header, item row, and Details tab agree on health & disconnected history.
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\/21/);
  const facts = page.getByLabel("Control facts");
  await expect(facts).toContainText("Check failed");
  await expect(facts).not.toContainText("Current");
  await expect(facts).toContainText("Failed");
  await expect(facts).toContainText("Priya Shah");
  await expect(facts).not.toContainText("Applicability");
  await expect(page.getByRole("button", { name: "Add evidence", exact: true }).first()).toBeVisible();

  const itemRow = page.getByRole("region", { name: "Evidence items", exact: true })
    .getByRole("listitem")
    .filter({ hasText: "Change approval test result" });
  await expect(itemRow).toContainText("Check failed");
  await expect(itemRow).not.toContainText("Current");

  await page.getByRole("button", { name: "Details", exact: true }).click();
  const autoRule = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(autoRule).toContainText("Historical checks remain on this control; new checks cannot run until it is connected.");
  await expect(autoRule.getByRole("link", { name: /What GitHub would test/ })).toHaveCount(0);

  // 4. Overdue control promotes Record review, shows inline interval, and retires cleanly via confirmation dialog.
  await page.goto("/controls/16");
  const overdueFacts = page.getByLabel("Control facts");
  await expect(overdueFacts).toContainText("Needs work");
  await expect(overdueFacts).toContainText("Every 3 months");
  await expect(page.getByRole("button", { name: "Record review", exact: true })).toBeVisible();

  await page.getByRole("button", { name: "More control actions", exact: true }).click();
  await page.getByRole("menuitem", { name: "Retire control", exact: true }).click();
  const confirm = page.getByRole("alertdialog", { name: `Retire ${overdueNeedsWorkControl.title}?` });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Retire control", exact: true }).click();

  await expect(notifications(page).getByText("Control retired.")).toBeVisible();
  expect(retireCalls).toHaveLength(1);
  await expect(page.getByText("Retired control", { exact: true })).toBeVisible();
  await expect(overdueFacts).toContainText("Retired");
  await expect(page.getByRole("button", { name: "More control actions", exact: true })).toHaveCount(0);

  // 5. History records retirement and Activity queries the server with recordType=control&recordId=16.
  await page.getByRole("button", { name: "History", exact: true }).click();
  const historyList = page.getByRole("region", { name: "Revision history", exact: true })
    .getByRole("list", { name: "Control revisions", exact: true });
  await expect(historyList.getByRole("listitem").first()).toContainText("Retired");

  await page.getByRole("button", { name: "Activity", exact: true }).click();
  const activity = page.getByRole("region", { name: "Activity", exact: true });
  await expect(activity.getByRole("table")).toContainText("Control retired");
  expect(activityUrls.some((url) => url.includes("recordType=control") && url.includes("recordId=16"))).toBe(true);

  // 6. Returning to Controls register shows the retired control has left the default view.
  await page.getByRole("navigation", { name: "Control navigation" }).getByRole("link", { name: "Controls", exact: true }).click();
  await expect(page.getByRole("row", { name: /Production change approval/ })).toBeVisible();
  await expect(page.getByRole("row", { name: /Quarterly access review/ })).toHaveCount(0);
});
