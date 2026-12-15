import { expect, test, type Page } from "@playwright/test";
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
    evidenceDate: "2026-12-12",
    latestCheckResult: "insufficient_evidence",
    latestCheckAt: "2026-12-12T14:20:00Z",
    latestFailedCheckAt: "2026-12-10T10:00:00Z",
    failedChecks: 1,
    insufficientChecks: 1,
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
  revision: 2,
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

const retiredLine = "Retired 12 Dec 2026 by Priya Shah. Reason: Replaced by automated IAM audit.";

const missingAccessReviewItem = {
  id: "161",
  libraryItemId: null,
  revision: 1,
  name: "Access review sign-off",
  description: "The reviewer's signed list of accounts kept and removed.",
  type: "document",
  cadence: "periodic",
  interval: "quarterly",
  providingRole: "Security",
  need: "required",
  requiredWhen: null,
  rule: null,
  status: "active",
  notApplicableReason: null,
  revisedAt: "2026-12-01T09:00:00Z",
  revisedByMemberId: "priya-shah",
  revisedBy: priya,
  state: "missing",
  dueOn: "2026-12-14",
  latestDocument: null,
  documentCount: 0,
  latestCheck: null,
  checkCount: 0,
  failedCheckCount: 0,
  latestFailedCheckAt: null,
  insufficientCheckCount: 0,
};

/** The open menu's rows in order, a divider read as "—". */
async function menuOrder(page: Page): Promise<string[]> {
  return page.getByRole("menu").locator('[role="menuitem"], [role="separator"]').evaluateAll((nodes) =>
    nodes.map((node) => (node.getAttribute("role") === "separator" ? "—" : (node.textContent ?? "").trim())));
}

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
    const body = route.request().postDataJSON() as { reason?: string | null };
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
        reason: body.reason ?? null,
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
              result: "insufficient_evidence",
              checkedAt: "2026-12-12T14:20:00Z",
              evidenceRevisionDigest: `sha256:${"a".repeat(64)}`,
            },
            checkCount: 2,
            failedCheckCount: 1,
            latestFailedCheckAt: "2026-12-10T10:00:00Z",
            insufficientCheckCount: 1,
          },
          {
            id: "102",
            libraryItemId: null,
            revision: 1,
            name: "Change sample review",
            description: "A reviewer samples merged changes.",
            type: "document",
            cadence: "periodic",
            interval: null,
            providingRole: "Engineering",
            need: "suggested",
            requiredWhen: null,
            rule: null,
            status: "active",
            notApplicableReason: null,
            revisedAt: "2026-12-11T10:00:00Z",
            revisedByMemberId: "priya-shah",
            revisedBy: priya,
            state: "current",
            dueOn: null,
            latestDocument: null,
            documentCount: 0,
            latestCheck: null,
            checkCount: 0,
            failedCheckCount: 0,
            latestFailedCheckAt: null,
            insufficientCheckCount: 0,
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
    return route.fulfill({ json: { access: operator, items: [missingAccessReviewItem], nextAfter: null } });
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
        schedule: { intervalMonths: 3, dueOn: "2026-12-04", state: "overdue", revision: 2, intervalMonthsMax: 95_676 },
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
  // A status badge carries exactly one icon, beside its words.
  await expect(failingRow.locator(".oc-status-badge", { hasText: "Check failed" }).locator("svg")).toHaveCount(1);
  const needsWorkRow = page.getByRole("row", { name: /Quarterly access review/ });
  await expect(needsWorkRow).toContainText("Needs work");
  await expect(needsWorkRow).not.toContainText("Current");

  // 2. ControlPeek agrees on health (without repeating missing connection), lists the record's sections,
  //    keeps footer to Open full record, and moves Edit control & Request evidence into header ⋯ (595-15, 595-16).
  await failingRow.getByRole("link", { name: failingControl.title }).click();
  const peek = page.getByRole("dialog", { name: failingControl.title, exact: true });
  // Health names its own reason from the server's check counts; no separate Latest check fact contradicts it (595-24).
  await expect(peek).toContainText("Check failed");
  await expect(peek).toContainText("1 of 2 checks failed");
  await expect(peek).not.toContainText("Current");
  await expect(peek).not.toContainText("Latest check");
  await expect(peek).not.toContainText("Insufficient evidence");
  await expect(peek).not.toContainText("Applicability");
  await expect(peek.getByRole("heading", { name: "Record sections" })).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open connection" })).toHaveCount(0);
  await expect(peek.getByRole("button", { name: "Edit control", exact: true })).toHaveCount(0);
  await expect(peek.getByRole("button", { name: "Request evidence", exact: true })).toHaveCount(0);
  await peek.getByRole("button", { name: `Actions for ${failingControl.title}`, exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Edit control", exact: true })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Request evidence", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  // 3. Full record header, item row, and Details tab agree on health, failing check date (595-21),
  //    single Add evidence entry point (595-5), single connection link (595-16), and horizontal Definition facts (595-17).
  await peek.getByRole("link", { name: "Open full record", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\/21/);
  const facts = page.getByLabel("Control facts");
  await expect(facts).toContainText("Check failed");
  await expect(facts.locator(".oc-status-badge", { hasText: "Check failed" }).locator("svg")).toHaveCount(1);
  await expect(facts).toContainText("1 of 2 checks failed");
  await expect(facts).not.toContainText("Current");
  await expect(facts).not.toContainText("Latest check");
  await expect(facts).not.toContainText("Insufficient evidence");
  await expect(facts).toContainText("Priya Shah");
  await expect(facts).not.toContainText("Applicability");
  await expect(facts.getByRole("link", { name: "Open connection" })).toHaveCount(0);
  // Single Add evidence entry point (595-5, 595-25): the page primary is a plain button that opens the item drawer,
  // where the type is chosen; the other ways to add evidence sit in the header menu.
  const addEvidenceButtons = page.getByRole("button", { name: "Add evidence", exact: true });
  await expect(addEvidenceButtons).toHaveCount(1);
  await expect(addEvidenceButtons).not.toHaveAttribute("aria-haspopup", /.+/);
  await addEvidenceButtons.click();
  const addItemDrawer = page.getByRole("dialog", { name: "Add evidence item", exact: true });
  await expect(addItemDrawer).toBeVisible();
  await addItemDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(addItemDrawer).toHaveCount(0);
  await page.getByRole("button", { name: "More control actions", exact: true }).click();
  // The other ways to add evidence, then the control actions, then Retire alone and last, each group after a divider (595-33).
  expect(await menuOrder(page)).toEqual([
    "Pin document", "Link check", "Record manual evidence", "—",
    "Edit control", "Record review", "Change review interval", "—",
    "Retire control",
  ]);
  await page.keyboard.press("Escape");

  // An item row is its title, its status and one meta line: the check receipt lives only under Linked checks (595-23).
  const itemsRegion = page.getByRole("region", { name: "Evidence items", exact: true });
  const itemRow = itemsRegion.getByRole("listitem").filter({ hasText: "Change approval test result" });
  await expect(itemRow).toContainText("Check failed");
  await expect(itemRow).toContainText("10 Dec 2026");
  await expect(itemRow).not.toContainText("Current");
  await expect(itemRow).toContainText("2 checks");
  await expect(itemRow).not.toContainText("Change approval #21");
  await expect(itemRow).not.toContainText("Insufficient evidence");
  await expect(itemRow).not.toContainText("Automated pull request review verification.");
  await itemRow.getByRole("button", { name: "More actions for Change approval test result", exact: true }).click();
  expect((await menuOrder(page)).slice(-2)).toEqual(["—", "Retire"]);
  await page.keyboard.press("Escape");
  // A periodic item with no interval on it or its control leaves the cadence out rather than saying it is unset (595-27).
  const unsetIntervalRow = itemsRegion.getByRole("listitem").filter({ hasText: "Change sample review" });
  await expect(unsetIntervalRow).toContainText("Engineering");
  await expect(unsetIntervalRow).not.toContainText("Interval not set");

  await page.getByRole("button", { name: "Details", exact: true }).click();
  const definition = page.getByRole("region", { name: "Definition", exact: true });
  await expect(definition).toContainText("Scope");
  await expect(definition).toContainText("Evidence type");
  const autoRule = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(autoRule.getByRole("link", { name: "Connect GitHub", exact: true })).toHaveAttribute("href", "/github");
  await expect(autoRule.getByRole("link", { name: "Open GitHub connection" })).toHaveCount(0);
  await expect(autoRule.getByRole("link", { name: /What GitHub would test/ })).toHaveCount(0);

  // 4. Overdue control promotes Record review once on Details (595-18), does not reopen drawer on revisit (595-8),
  //    moves Change review interval to header ⋯, and retires with optional reason (595-11).
  await page.goto("/controls/16");
  const overdueFacts = page.getByLabel("Control facts");
  await expect(overdueFacts).toContainText("Needs work");
  await expect(overdueFacts).toContainText("Every 3 months");
  await page.getByRole("button", { name: "Record review", exact: true }).click();
  const reviewDrawer = page.getByRole("dialog", { name: "Record review" });
  await expect(reviewDrawer).toBeVisible();
  await reviewDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(reviewDrawer).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Record review", exact: true })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "More review actions", exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Evidence", exact: true }).click();
  await page.getByRole("button", { name: "Details", exact: true }).click();
  await expect(page.getByRole("dialog", { name: "Record review" })).toHaveCount(0);

  await page.getByRole("button", { name: "More control actions", exact: true }).click();
  await expect(page.getByRole("menuitem", { name: "Change review interval", exact: true })).toBeVisible();
  await page.getByRole("menuitem", { name: "Retire control", exact: true }).click();
  const retireDialog = page.getByRole("dialog", { name: `Retire ${overdueNeedsWorkControl.title}?` });
  await expect(retireDialog).toBeVisible();
  await retireDialog.getByLabel("Reason").fill("Replaced by automated IAM audit.");
  await retireDialog.getByRole("button", { name: "Retire control", exact: true }).click();

  await expect(notifications(page).getByText("Control retired.")).toBeVisible();
  await expect(retireDialog).toHaveCount(0);
  expect(retireCalls).toEqual([
    expect.objectContaining({ reason: "Replaced by automated IAM audit." }),
  ]);
  // One line of fact; the facts strip does not repeat the retirement as a Health value (595-34).
  await expect(page.getByText(retiredLine, { exact: true })).toBeVisible();
  await expect(page.getByText(/Excluded from active readiness/)).toHaveCount(0);
  await expect(overdueFacts).not.toContainText("Health");
  await expect(page.getByRole("button", { name: "More control actions", exact: true })).toHaveCount(0);
  // Retired control omits empty Evidence requests region (595-19), hides Prowler attachment controls (595-3),
  // and drops 1-item More menus on evidence items (595-18).
  await page.getByRole("button", { name: "Evidence", exact: true }).click();
  await expect(page.getByRole("region", { name: "Evidence requests", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Request evidence", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Attach Prowler report", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^More actions for / })).toHaveCount(0);
  // Nothing can be added to a retired control, so its items carry no state that asks for action (595-34).
  const retiredItem = page.getByRole("region", { name: "Evidence items", exact: true })
    .getByRole("listitem").filter({ hasText: missingAccessReviewItem.name });
  await expect(retiredItem).toBeVisible();
  await expect(retiredItem).not.toContainText("Missing");

  // Opening a retired control via an older ?revision= query folds the note into the single retirement banner (595-22).
  await page.goto("/controls/16?revision=1");
  await expect(page.getByText(retiredLine, { exact: true })).toBeVisible();
  await expect(page.getByText(/Opened from revision 1; showing final revision 2\./)).toBeVisible();
  await expect(page.getByText("The control revision changed", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Evidence requests", exact: true })).toHaveCount(0);

  // 5. History records retirement with reason and Activity omits duplicate tab heading while querying server-filtered events (595-19).
  await page.getByRole("button", { name: "History", exact: true }).click();
  const historyList = page.getByRole("region", { name: "Revision history", exact: true })
    .getByRole("list", { name: "Control revisions", exact: true });
  await expect(historyList.getByRole("listitem").first()).toContainText("Retired");
  await expect(historyList.getByRole("listitem").first()).toContainText("Replaced by automated IAM audit.");

  await page.getByRole("button", { name: "Activity", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Activity", exact: true })).toHaveCount(0);
  const activity = page.getByRole("region", { name: "Control activity", exact: true });
  await expect(activity.getByRole("table")).toContainText("Control retired");
  expect(activityUrls.some((url) => url.includes("recordType=control") && url.includes("recordId=16"))).toBe(true);

  // 6. Returning to Controls register shows the retired control has left the default view.
  await page.getByRole("navigation", { name: "Control navigation" }).getByRole("link", { name: "Controls", exact: true }).click();
  await expect(page.getByRole("row", { name: /Production change approval/ })).toBeVisible();
  await expect(page.getByRole("row", { name: /Quarterly access review/ })).toHaveCount(0);

  // A retired control's peek offers no way to change it: no Edit control, no Request evidence, so no ⋯ at all.
  await page.goto("/controls?peek=control:16");
  const retiredPeek = page.getByRole("dialog", { name: overdueNeedsWorkControl.title, exact: true });
  await expect(retiredPeek).toBeVisible();
  await expect(retiredPeek.getByRole("button", { name: `Actions for ${overdueNeedsWorkControl.title}`, exact: true })).toHaveCount(0);
  await expect(retiredPeek.getByRole("button", { name: "Edit control", exact: true })).toHaveCount(0);
});

test("non-admin never sees connector setup links (595-6), and manual evidence receipt drawer shows stored-file custody metadata (595-12)", async ({ page }) => {
  const nonAdmin: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "priya-shah",
    role: "operator",
    capabilities: [
      { capability: "program_management", reach: "workspace" },
      { capability: "contribution", reach: "workspace" },
    ],
  };
  const disconnectedControl: Control = {
    ...failingControl,
    health: {
      ...failingControl.health!,
      state: "source_disconnected",
      latestCheckResult: null,
      latestCheckAt: null,
      failedChecks: 0,
      sourceProvider: "github",
      sourceDisconnected: true,
      sourceExplicitlyDisconnected: false,
    },
  };
  const storedDigest = `sha256:${"e".repeat(64)}`;

  await page.route("**/api/session", (route) => route.fulfill({ json: nonAdmin }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: { ...catalog, access: nonAdmin } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill({ json: { access: nonAdmin, memberIds: ["priya-shah"], people: [priya], nextAfter: null } }),
  );
  await page.route(/\/api\/controls\/21\/revisions(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: nonAdmin, revisions: [disconnectedControl], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/evidence-items*", (route) => {
    if (route.request().url().includes("library-changes")) {
      return route.fulfill({ json: { access: nonAdmin, version: 1, changes: [] } });
    }
    return route.fulfill({ json: { access: nonAdmin, items: [], nextAfter: null } });
  });
  await page.route("**/api/controls/21/evidence-links*", (route) =>
    route.fulfill({ json: { access: nonAdmin, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/evidence-requests*", (route) =>
    route.fulfill({ json: { access: nonAdmin, requests: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/manual-evidence*", (route) =>
    route.fulfill({
      json: {
        access: nonAdmin,
        evidence: [
          {
            id: "88",
            controlRevision: 1,
            title: "Q4 Signed Access Review",
            documentReference: "q4-access-review.pdf",
            documentDigest: `sha256:${"d".repeat(64)}`,
            evidenceOn: "2026-12-10",
            coversFrom: null,
            coversTo: null,
            validUntil: null,
            recordedAt: "2026-12-10T15:00:00Z",
            submittedByMemberId: "priya-shah",
            submittedBy: priya,
            acceptance: null,
            document: {
              documentId: "77",
              version: 2,
              digest: storedDigest,
              fileName: "q4-access-review-v2.pdf",
              contentType: "application/pdf",
              sizeBytes: 2048,
              uploadedThrough: "CI Evidence Bot",
            },
          },
        ],
        nextBefore: null,
      },
    }),
  );
  await page.route("**/api/controls/21/document-pins*", (route) =>
    route.fulfill({ json: { access: nonAdmin, pins: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: nonAdmin, configuredAccountId: null, evidence: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: nonAdmin,
        controlId: "21",
        catalogRuleIds: [],
        summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }),
  );
  await page.route("**/api/controls/21/policies*", (route) =>
    route.fulfill({ json: { access: nonAdmin, links: [], nextBefore: null } }),
  );
  await page.route("**/api/controls/21/reviews*", (route) =>
    route.fulfill({
      json: {
        access: nonAdmin,
        schedule: { intervalMonths: 6, dueOn: "2027-06-01", state: null, revision: 1, intervalMonthsMax: 95_676 },
        reviews: [],
        nextBefore: null,
      },
    }),
  );

  await page.goto("/controls/21");
  const facts = page.getByLabel("Control facts");
  await expect(facts).toContainText("GitHub not connected");
  await expect(page.getByRole("link", { name: "Connect GitHub", exact: true })).toHaveCount(0);
  await expect(facts.getByRole("link", { name: "Open connection", exact: true })).toHaveCount(0);

  // Manual evidence row click opens receipt InfoDrawer with stored-file custody metadata (595-12).
  const manualSection = page.getByRole("region", { name: "Manual evidence", exact: true });
  await manualSection.getByRole("button", { name: /Q4 Signed Access Review/ }).click();
  const receipt = page.getByRole("dialog", { name: "Q4 Signed Access Review" });
  await expect(receipt).toBeVisible();
  await expect(receipt).toContainText("q4-access-review-v2.pdf");
  await expect(receipt).toContainText("application/pdf");
  await expect(receipt).toContainText("2.0 KiB");
  await expect(receipt).toContainText("CI Evidence Bot");
  await expect(receipt.getByRole("button", { name: "Copy Stored file SHA-256 hash", exact: true })).toBeVisible();
  await receipt.getByRole("button", { name: "Close" }).click();
  await expect(receipt).toHaveCount(0);

  // Details > Automated test also withholds Connect GitHub for non-admins.
  await page.getByRole("button", { name: "Details", exact: true }).click();
  const autoRule = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(autoRule).toContainText("Not connected");
  await expect(autoRule.getByRole("link", { name: "Connect GitHub", exact: true })).toHaveCount(0);
  await expect(autoRule.getByRole("link", { name: "Open GitHub connection" })).toHaveCount(0);
});

/** Routes one control's record page for `access`, with `items` as its evidence items. */
async function routeControlRecord(page: Page, access: WorkspaceAccess, control: Control, items: unknown[]) {
  const empty = (body: Record<string, unknown>) => ({ json: { access, ...body } });
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: { ...catalog, access } }));
  await page.route("**/api/workspace/members*", (route) =>
    route.fulfill(empty({ memberIds: ["priya-shah"], people: [priya], nextAfter: null })));
  await page.route(new RegExp(`/api/controls/${control.id}/revisions(?:\\?|$)`), (route) =>
    route.fulfill(empty({ revisions: [control], nextBefore: null })));
  await page.route(`**/api/controls/${control.id}/evidence-items*`, (route) =>
    route.fulfill(route.request().url().includes("library-changes")
      ? empty({ version: 1, changes: [] })
      : empty({ items, nextAfter: null })));
  await page.route(`**/api/controls/${control.id}/evidence-items/*/revisions*`, (route) =>
    route.fulfill(empty({ revisions: [], nextBefore: null })));
  await page.route("**/api/controls/*/evidence-periods*", (route) =>
    route.fulfill(empty({ revision: 1, periods: [], nextBefore: null })));
  await page.route("**/api/controls/*/evidence-links*", (route) => route.fulfill(empty({ links: [], nextBefore: null })));
  await page.route("**/api/controls/*/evidence-requests*", (route) => route.fulfill(empty({ requests: [], nextBefore: null })));
  await page.route("**/api/controls/*/manual-evidence*", (route) => route.fulfill(empty({ evidence: [], nextBefore: null })));
  await page.route("**/api/controls/*/document-pins*", (route) => route.fulfill(empty({ pins: [], nextBefore: null })));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill(empty({ configuredAccountId: null, evidence: [], nextBefore: null })));
  await page.route("**/api/controls/*/prowler-findings*", (route) =>
    route.fulfill(empty({
      controlId: control.id,
      catalogRuleIds: [],
      summary: { passingCount: 0, failingCount: 0, exceptedCount: 0, insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false },
      scopeAssessments: [],
      findings: [],
      nextAfter: null,
    })));
  await page.route("**/api/controls/*/policies*", (route) => route.fulfill(empty({ links: [], nextBefore: null })));
  await page.route("**/api/controls/*/reviews*", (route) =>
    route.fulfill(empty({
      schedule: { intervalMonths: 6, dueOn: "2027-06-01", state: "upcoming", revision: 1, intervalMonthsMax: 95_676 },
      reviews: [],
      nextBefore: null,
    })));
  await page.route("**/api/controls/*/framework-references*", (route) => route.fulfill(empty({ references: [], nextBefore: null })));
  await page.route("**/api/framework-packs/controls/*/requirements*", (route) => route.fulfill(empty({ requirements: [] })));
  await page.route("**/api/controls/*/scope*", (route) => route.fulfill(empty({ links: [], nextBefore: null })));
  await page.route("**/api/workspace/activity*", (route) => route.fulfill(empty({ events: [], nextBefore: null })));
}

const conditionalItem = {
  ...missingAccessReviewItem,
  id: "211",
  name: "Branch protection export",
  description: "An export of the branch protection rules on every production repository.",
  requiredWhen: "the repository deploys to production",
};

test("the control header menu keeps Retire last behind a divider and fully on screen @narrow", async ({ page }) => {
  await routeControlRecord(page, operator, failingControl, [conditionalItem]);
  await page.goto("/controls/21");
  await expect(page.getByRole("heading", { level: 1, name: failingControl.title })).toBeVisible();
  await page.getByRole("button", { name: "More control actions", exact: true }).click();
  const retire = page.getByRole("menuitem", { name: "Retire control", exact: true });
  expect((await menuOrder(page)).slice(-2)).toEqual(["—", "Retire control"]);
  // Retire is reachable in full at 360, inside the menu's own scroll if the rows outgrow it (595-33).
  await retire.scrollIntoViewIfNeeded();
  await expect(retire).toBeInViewport({ ratio: 1 });
  await page.keyboard.press("Escape");

  // On one line, Next review joins its date and interval with a dot, as the other facts do (595-36).
  if ((page.viewportSize()?.width ?? 1440) < 640) {
    const nextReview = page.getByLabel("Control facts").locator(".oc-facts-line").filter({ hasText: "Every 6 months" });
    await expect(nextReview.locator(":scope > .oc-fact")).toHaveCount(2);
    await expect(nextReview.locator(":scope > .oc-fact").first()).toContainText("1 Jun 2027");
  }
});

test("a member who only reads a control reads an evidence item's description and condition from its row", async ({ page }) => {
  const reader: WorkspaceAccess = {
    workspaceId: "northwind",
    memberId: "omar",
    role: "operator",
    presets: ["control_owner"],
    capabilities: [{ capability: "contribution", reach: "own_controls" }],
  };
  await routeControlRecord(page, reader, failingControl, [conditionalItem]);
  await page.goto("/controls/21?tab=evidence");
  const row = page.getByRole("region", { name: "Evidence items", exact: true })
    .getByRole("listitem").filter({ hasText: conditionalItem.name });
  await expect(row).toBeVisible();
  // The row stays a title, a status and one meta line (595-23); its description lives one click away (595-32).
  await expect(row).not.toContainText(conditionalItem.description);
  await expect(row.getByRole("button", { name: /^More actions for / })).toHaveCount(0);
  await row.getByRole("button", { name: new RegExp(conditionalItem.name) }).click();
  const history = page.getByRole("dialog", { name: "Item history" });
  await expect(history).toBeVisible();
  await expect(history).toContainText(conditionalItem.description);
  await expect(history).toContainText(`Required when ${conditionalItem.requiredWhen}`);
});

test("on a phone the control header menu opens as a sheet that shows Retire in full without scrolling", async ({ browser, baseURL }) => {
  const context = await browser.newContext({ baseURL, viewport: { width: 360, height: 800 }, hasTouch: true });
  const page = await context.newPage();
  try {
    await routeControlRecord(page, operator, failingControl, [conditionalItem]);
    await page.goto("/controls/21");
    expect(await page.evaluate(() => window.matchMedia("(pointer: coarse)").matches)).toBe(true);
    await page.getByRole("button", { name: "More control actions", exact: true }).click();
    const retire = page.getByText("Retire control", { exact: true });
    await expect(retire).toBeVisible();
    await expect(retire).toBeInViewport({ ratio: 1 });
  } finally {
    await context.close();
  }
});
