import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { JiraConnection, JiraTicketResult } from "../src/jira-connection/transport";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "elena-vargas", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/jira";
const runPath = "**/api/connectors/jira/runs";
const schedulePath = "**/api/connectors/jira/schedule";
const disconnectPath = "**/api/connectors/inventory/jira/disconnect";
const reconnectPath = "**/api/connectors/inventory/jira/reconnect";
const catalogPath = /\/api\/test-catalog(?:\?|$)/;

const CLOUD_ID = "11111111-2222-3333-4444-555555555555";
const SITE_URL = "https://northwind.atlassian.net";
const RULE_ID = "jira.change-and-access-approvals";
const RULE_TITLE = "Jira Cloud change approvals";
const SETTINGS_HREF = `/tests?rule=${RULE_ID}&tab=settings`;
const ACCESS_RULE_ID = "jira.access-request-approvals";
const ACCESS_RULE_TITLE = "Jira Cloud access request approvals";
const ACCESS_SETTINGS_HREF = `/tests?rule=${ACCESS_RULE_ID}&tab=settings`;
const FORBIDDEN_CONNECTED_SETUP_COPY = /OPEN_COMPLIANCE_JIRA_|\b(?:token|secret)\s+file\b/i;

const defaultScopes: JiraConnection["scopes"] = [
  {
    scope: "read:jira-work",
    purpose: "Search issues in configured projects, read status transition history, and read linked pull requests.",
    granted: null,
  },
  {
    scope: "read:servicedesk-request",
    purpose: "Read Jira Service Management approval records, decisions, approvers, and completion timestamps.",
    granted: null,
  },
  {
    scope: "read:jira-user",
    purpose: "Read requester and approver account identities on issues, changelogs, and approval records to verify separation of duties.",
    granted: null,
  },
];

const grantedScopes: JiraConnection["scopes"] = defaultScopes.map((item) => ({ ...item, granted: true }));

function makeTicket(overrides: Partial<JiraTicketResult> = {}): JiraTicketResult {
  return {
    key: "CHG-101",
    issueId: "10101",
    projectKey: "CHG",
    issueType: "Change",
    title: "Rotate payment signing key",
    currentStatus: "Implemented",
    requester: { accountId: "acct-priya", displayName: "Priya Shah" },
    approver: { accountId: "acct-daniel", displayName: "Daniel Okafor" },
    approvalAt: "2026-12-08T08:10:00Z",
    implementedAt: "2026-12-08T08:40:00Z",
    transitions: [
      {
        createdAt: "2026-12-08T08:40:00Z",
        fromStatus: "Approved",
        toStatus: "Implemented",
        author: { accountId: "acct-priya", displayName: "Priya Shah" },
      },
    ],
    linkedPullRequests: [
      {
        url: "https://github.com/northwind/payments-api/pull/412",
        title: "Rotate signing key #412",
      },
    ],
    emergencyLabelMatched: null,
    retrospectiveDeadline: null,
    approvalRule: "jsm_approval_record",
    standing: "approved",
    reason: "Approved by Daniel Okafor before implementation.",
    ...overrides,
  };
}

function baseConnection(overrides: Partial<JiraConnection> = {}): JiraConnection {
  return {
    access: operator,
    configured: true,
    cloudId: CLOUD_ID,
    siteUrl: SITE_URL,
    authMode: "scoped_api_token",
    health: "configured",
    disconnected: false,
    schedule: null,
    nextRunAt: null,
    running: false,
    scopes: defaultScopes,
    parameters: {
      projectKeys: ["chg", "it"],
      issueTypes: ["change", "access request"],
      approvedStatuses: null,
      implementedStatuses: ["done", "implemented"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    accessRequestParameters: {
      projectKeys: null,
      issueTypes: null,
      approvedStatuses: null,
      grantedStatuses: null,
      lookbackDays: null,
    },
    latestRun: null,
    ...overrides,
  };
}

function passedConnection(overrides: Partial<JiraConnection> = {}): JiraConnection {
  return baseConnection({
    health: "verified",
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    scopes: grantedScopes,
    latestRun: {
      trigger: "scheduled",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      outcome: "passed",
      failure: null,
      checkId: "chk-jira-passed",
      accessRequests: null,
      assessment: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        issueLinkingDisabled: false,
        sampledTickets: 1,
        approved: 1,
        selfApproved: 0,
        unapproved: 0,
        approvedAfterImplementation: 0,
        undecided: 0,
        tickets: [makeTicket()],
        ticketsWithoutApproval: [],
      },
    },
    ...overrides,
  });
}

function failedConnection(overrides: Partial<JiraConnection> = {}): JiraConnection {
  const selfApprovedTicket = makeTicket({
    key: "CHG-102",
    issueId: "10102",
    title: "Grant temporary database write role",
    issueType: "Access Request",
    requester: { accountId: "acct-omar", displayName: "Omar Haddad" },
    approver: { accountId: "acct-omar", displayName: "Omar Haddad" },
    approvalAt: "2026-12-08T07:20:00Z",
    implementedAt: "2026-12-08T07:50:00Z",
    linkedPullRequests: [],
    standing: "self_approved",
    reason: "Ticket was approved by its requester.",
  });
  const unapprovedTicket = makeTicket({
    key: "CHG-103",
    issueId: "10103",
    title: "Update egress allowlist",
    requester: { accountId: "acct-cara", displayName: "Cara Diaz" },
    approver: null,
    approvalAt: null,
    implementedAt: "2026-12-08T08:15:00Z",
    linkedPullRequests: [],
    standing: "unapproved",
    reason: "No completed Jira Service Management approval was recorded.",
  });
  const lateApprovedTicket = makeTicket({
    key: "CHG-104",
    issueId: "10104",
    title: "Restart webhook workers",
    requester: { accountId: "acct-priya", displayName: "Priya Shah" },
    approver: { accountId: "acct-daniel", displayName: "Daniel Okafor" },
    approvalAt: "2026-12-08T08:50:00Z",
    implementedAt: "2026-12-08T08:30:00Z",
    linkedPullRequests: [],
    standing: "approved_after_implementation",
    reason: "Approval was completed after implementation.",
  });
  return baseConnection({
    health: "verified",
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    scopes: grantedScopes,
    latestRun: {
      trigger: "manual",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      outcome: "failed",
      failure: null,
      checkId: "chk-jira-failed",
      accessRequests: null,
      assessment: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        issueLinkingDisabled: false,
        sampledTickets: 3,
        approved: 0,
        selfApproved: 1,
        unapproved: 1,
        approvedAfterImplementation: 1,
        undecided: 0,
        tickets: [selfApprovedTicket, unapprovedTicket, lateApprovedTicket],
        ticketsWithoutApproval: ["CHG-102", "CHG-103", "CHG-104"],
      },
    },
    ...overrides,
  });
}

async function mockSession(page: Page, access: WorkspaceAccess | null = operator) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) =>
    access ? route.fulfill({ json: access }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

async function mockCatalog(page: Page, entries: unknown[] = []) {
  await page.route(catalogPath, (route) => route.fulfill({
    json: { access: operator, entries, unknown: [] },
  }));
}

function pageMainStatuses(page: Page) {
  return page.getByRole("main").getByRole("status").filter({ hasText: /\S/ }).filter({ hasNotText: /^Loading / });
}

test("shows the not-configured state with every required scope and reason and never asks for credentials", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({
      configured: false,
      cloudId: null,
      siteUrl: null,
      authMode: null,
      health: "not_configured",
      parameters: {
        projectKeys: null,
        issueTypes: null,
        approvedStatuses: null,
        implementedStatuses: null,
        lookbackDays: null,
        emergencyLabel: null,
        retrospectiveApprovalDays: null,
      },
    }),
  }));

  await page.goto("/jira");
  await expect(page.getByRole("heading", { name: "Jira Cloud", level: 1 })).toBeVisible();
  await expectNotSetUp(page.getByRole("group", { name: "Jira Cloud", exact: true }), { isOperator: true });
  await page.getByRole("button", { name: "Permissions it needs" }).click();

  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  await expect(accessRegion.locator("dl")).toHaveCount(0);
  const scopeList = accessRegion.getByRole("list", { name: "Jira Cloud scopes" });
  for (const expected of defaultScopes) {
    const item = scopeList.getByRole("listitem").filter({ hasText: expected.scope });
    await expect(item).toBeVisible();
    await expect(item).toContainText(expected.purpose);
    await expect(item.locator('[data-status-form="plain"]')).toHaveCount(1);
  }
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
});

test("renders a passing run with approved ticket evidence, linked PR, test links, and granted scopes", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, [{
    ruleId: RULE_ID,
    title: RULE_TITLE,
    provider: "jira",
    version: `${RULE_ID}@1`,
    permissions: defaultScopes.map((item) => item.scope),
    resourceScope: "Implemented change tickets in configured Jira Cloud projects.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Require independent JSM approval before moving tickets to an implemented status.",
    versions: [{ version: `${RULE_ID}@1`, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: CLOUD_ID,
      targetName: "Jira Cloud (northwind.atlassian.net)",
      result: "failed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-07T09:00:00Z",
      checkId: "chk-jira-older",
    }],
  }]);
  await page.route(connectionPath, (route) => route.fulfill({ json: passedConnection() }));

  await page.goto("/jira");
  await expect(page.getByRole("heading", { name: "Jira Cloud", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  // Tests region uses the fresher run result and checkId rather than a stale catalog scope.
  const testsTable = page.getByRole("table", { name: "Jira Cloud tests" });
  await expect(testsTable.getByRole("link", { name: RULE_TITLE }))
    .toHaveAttribute("href", `/tests?rule=${RULE_ID}`);
  await expect(testsTable.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-jira-passed");
  await expect(testsTable.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(testsTable.locator('[data-status-form="done"]', { hasText: "Covered" })).toHaveCount(1);
  await expect(testsTable).toContainText("1 of 1 approved");

  // Change tickets region links directly to the test's Settings tab and renders ticket evidence.
  const ticketsRegion = page.getByRole("region", { name: "Change tickets" });
  await expect(ticketsRegion).toContainText("1 of 1 approved");
  await expect(ticketsRegion.getByRole("link", { name: "Test settings" }))
    .toHaveAttribute("href", SETTINGS_HREF);
  const ticketsTable = page.getByRole("table", { name: "Jira Cloud sampled change tickets" });
  const row = ticketsTable.getByRole("row").filter({ hasText: "CHG-101" });
  await expect(row).toContainText("Rotate payment signing key");
  await expect(row).toContainText("Priya Shah");
  await expect(row).toContainText("Daniel Okafor");
  await expect(row.locator('time[datetime="2026-12-08T08:10:00Z"]')).toHaveCount(1);
  await expect(row.locator('time[datetime="2026-12-08T08:40:00Z"]')).toHaveCount(1);
  await expect(row.getByRole("link", { name: "Rotate signing key #412" }))
    .toHaveAttribute("href", "https://github.com/northwind/payments-api/pull/412");
  await expect(row.locator('[data-status-form="done"]')).toHaveCount(1);

  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  await expect(accessRegion.getByRole("button", { name: "Copy cloud ID" })).toBeVisible();
  await expect(accessRegion.locator('[data-status-form="done"]')).toHaveCount(3);
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);
});

test("marks self-approved, unapproved, and approved-after-implementation tickets as failed", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ json: failedConnection() }));

  await page.goto("/jira");
  const testsTable = page.getByRole("table", { name: "Jira Cloud tests" });
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Failed");
  await expect(testsTable.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-jira-failed");

  const ticketsTable = page.getByRole("table", { name: "Jira Cloud sampled change tickets" });
  const selfApprovedRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-102" });
  await expect(selfApprovedRow.locator('[data-status-form="failure"]')).toContainText("Self-approved");
  await expect(selfApprovedRow).toContainText("Omar Haddad");

  const unapprovedRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-103" });
  await expect(unapprovedRow.locator('[data-status-form="failure"]')).toContainText("Unapproved");
  await expect(unapprovedRow).toContainText("Cara Diaz");

  const lateRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-104" });
  await expect(lateRow.locator('[data-status-form="failure"]')).toContainText("Approved after implementation");
  await expect(lateRow.locator('time[datetime="2026-12-08T08:50:00Z"]')).toHaveCount(1);
  await expect(lateRow.locator('time[datetime="2026-12-08T08:30:00Z"]')).toHaveCount(1);
});

test("surfaces load error retry, token failure, missing scope, unreadable listing, unavailable approval record, unset, and overlapping settings", async ({ page }) => {
  await mockSession(page, operator);

  let catalogEntries: unknown[] = [];
  await page.route(catalogPath, (route) => route.fulfill({
    json: { access: operator, entries: catalogEntries, unknown: [] },
  }));

  let state: JiraConnection | null = null;
  let loadStatus = 500;
  await page.route(connectionPath, (route) => {
    if (loadStatus !== 200 || !state) return route.fulfill({ status: loadStatus, json: { error: "internal" } });
    return route.fulfill({ json: state });
  });

  // Initial 500 load error shows failure alert with Retry.
  await page.goto("/jira");
  await expect(page.getByRole("alert")).toBeVisible();
  loadStatus = 200;
  state = passedConnection({
    health: "revoked",
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: "token_unreadable",
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);

  // Missing read:servicedesk-request scope -> insufficient evidence, scope alert, and missing scope status.
  state = passedConnection({
    health: "degraded",
    scopes: defaultScopes.map((item) => ({
      ...item,
      granted: item.scope === "read:servicedesk-request" ? false : true,
    })),
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("alert")).toContainText("read:servicedesk-request");
  const testsTable = page.getByRole("table", { name: "Jira Cloud tests" });
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  const missingScopeItem = accessRegion.getByRole("listitem").filter({ hasText: "read:servicedesk-request" });
  await expect(missingScopeItem.locator('[data-status-form="attention"]')).toHaveCount(1);

  // Unreadable ticket listing (partial pagination gap) -> insufficient evidence, status banner, and hidden approval ratio.
  state = passedConnection({
    health: "degraded",
    scopes: grantedScopes,
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["pagination_gap"],
        sampledTickets: 2,
        approved: 1,
        tickets: [makeTicket()],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(pageMainStatuses(page).first()).toContainText(/pagination|ended early/i);
  await expect(testsTable).not.toContainText("1 of 2 approved");
  await expect(page.getByRole("region", { name: "Change tickets" })).not.toContainText("1 of 2 approved");

  // Undecided ticket standings (unavailable JSM approval, unreadable history/approval, missing requester/approver) -> insufficient evidence.
  state = passedConnection({
    health: "verified",
    scopes: grantedScopes,
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["source_unavailable"],
        sampledTickets: 5,
        approved: 0,
        undecided: 5,
        tickets: [
          makeTicket({
            key: "ENG-55",
            issueId: "10555",
            projectKey: "ENG",
            approver: null,
            approvalAt: null,
            standing: "approval_record_unavailable",
            reason: "Jira Service Management approval record was not found.",
          }),
          makeTicket({
            key: "ENG-56",
            issueId: "10556",
            projectKey: "ENG",
            approver: null,
            approvalAt: null,
            implementedAt: null,
            standing: "unreadable_history",
            reason: "Status transition changelog could not be read in full.",
          }),
          makeTicket({
            key: "ENG-57",
            issueId: "10557",
            projectKey: "ENG",
            approver: null,
            approvalAt: null,
            standing: "unreadable_approval",
            reason: "Jira Service Management approval response could not be read.",
          }),
          makeTicket({
            key: "ENG-58",
            issueId: "10558",
            projectKey: "ENG",
            requester: null,
            approver: null,
            approvalAt: null,
            standing: "missing_requester",
            reason: "Ticket lacked a requester account identity.",
          }),
          makeTicket({
            key: "ENG-59",
            issueId: "10559",
            projectKey: "ENG",
            approver: null,
            approvalAt: "2026-12-08T08:10:00Z",
            standing: "approver_identity_missing",
            reason: "Approved JSM record lacked an approving account identity.",
          }),
        ],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(pageMainStatuses(page).first()).toContainText(/approval/i);
  const ticketsTable = page.getByRole("table", { name: "Jira Cloud sampled change tickets" });
  const undecidedCases = [
    ["ENG-55", "Approval record unavailable"],
    ["ENG-56", "History unreadable"],
    ["ENG-57", "Approval unreadable"],
    ["ENG-58", "Requester missing"],
    ["ENG-59", "Approver identity missing"],
  ] as const;
  for (const [key, label] of undecidedCases) {
    const row = ticketsTable.getByRole("row").filter({ hasText: key });
    await expect(row.locator('[data-status-form="attention"]')).toContainText(label);
  }
  await expect(ticketsTable.getByRole("row").filter({ hasText: "ENG-58" }).getByText("Missing", { exact: true })).toBeVisible();

  // Mid-run token_refused after evaluating a failing ticket still displays that failing ticket row.
  state = passedConnection({
    health: "revoked",
    scopes: grantedScopes,
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "failed",
      failure: "token_refused",
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "failed",
        coverage: "partial",
        coverageReasons: ["source_unavailable"],
        sampledTickets: 1,
        approved: 0,
        selfApproved: 1,
        tickets: [
          makeTicket({
            key: "CHG-209",
            issueId: "10209",
            requester: { accountId: "acct-omar", displayName: "Omar Haddad" },
            approver: { accountId: "acct-omar", displayName: "Omar Haddad" },
            standing: "self_approved",
            reason: "Ticket was approved by its requester before token revocation.",
          }),
        ],
        ticketsWithoutApproval: ["CHG-209"],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Failed");
  const midRunRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-209" });
  await expect(midRunRow.locator('[data-status-form="failure"]')).toContainText("Self-approved");

  // Unset test settings -> insufficient evidence and notice linking to /tests?rule=jira.change-and-access-approvals&tab=settings.
  state = passedConnection({
    health: "configured",
    parameters: {
      projectKeys: null,
      issueTypes: null,
      approvedStatuses: null,
      implementedStatuses: null,
      lookbackDays: null,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["project_keys", "issue_types", "implemented_statuses", "lookback_days"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(page.getByRole("link", { name: "the test's Settings page" })).toHaveAttribute("href", SETTINGS_HREF);
  await expect(testsTable).toContainText("Jira project keys");

  // Non-JSM workflow-transition ticket with approved_statuses unset -> setting_not_set standing and Approved statuses notice.
  state = passedConnection({
    health: "verified",
    scopes: defaultScopes.map((item) => ({
      ...item,
      granted: item.scope === "read:servicedesk-request" ? null : true,
    })),
    parameters: {
      projectKeys: ["eng"],
      issueTypes: ["story"],
      approvedStatuses: null,
      implementedStatuses: ["done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["approved_statuses"],
        sampledTickets: 1,
        approved: 0,
        undecided: 1,
        tickets: [
          makeTicket({
            key: "ENG-60",
            issueId: "10600",
            projectKey: "ENG",
            issueType: "Story",
            approver: null,
            approvalAt: null,
            linkedPullRequests: [],
            approvalRule: "workflow_status_transition",
            standing: "setting_not_set",
            reason: "Approved statuses (approved_statuses) is not set.",
          }),
        ],
      },
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page).first()).toContainText("Approved statuses");
  const settingNotSetRow = ticketsTable.getByRole("row").filter({ hasText: "ENG-60" });
  await expect(settingNotSetRow.locator('[data-status-form="attention"]')).toContainText("Setting not set");
  await expect(settingNotSetRow).toContainText("Workflow transition");

  // Pure Jira Software workflow-transition run with issueLinkingDisabled and siteUrl omitted -> passes cleanly without banner or duplicate Cloud ID.
  state = passedConnection({
    siteUrl: null,
    health: "verified",
    scopes: defaultScopes.map((item) => ({
      ...item,
      granted: item.scope === "read:servicedesk-request" ? null : true,
    })),
    parameters: {
      projectKeys: ["eng"],
      issueTypes: ["story"],
      approvedStatuses: ["approved"],
      implementedStatuses: ["done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "passed",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        issueLinkingDisabled: true,
        sampledTickets: 1,
        approved: 1,
        tickets: [
          makeTicket({
            key: "ENG-301",
            issueId: "10301",
            projectKey: "ENG",
            issueType: "Story",
            currentStatus: "Done",
            linkedPullRequests: [],
            approvalRule: "workflow_status_transition",
            standing: "approved",
            reason: "Approved via Jira workflow status transition.",
          }),
        ],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(pageMainStatuses(page)).toHaveCount(0);
  const ticketsRegion = page.getByRole("region", { name: "Change tickets" });
  await expect(ticketsRegion).toContainText("1 of 1 approved");
  await expect(ticketsRegion).toContainText(/Issue Linking is disabled/i);
  await expect(ticketsTable.getByRole("row").filter({ hasText: "ENG-301" })).toContainText("Workflow transition");
  const connectionFacts = page.locator('section[aria-label="Connection"]');
  await expect(connectionFacts.getByRole("button", { name: "Copy cloud ID" })).toBeVisible();
  await expect(accessRegion.locator("dl dt", { hasText: /^Cloud ID$/ })).toHaveCount(0);
  const jsmScopeItem = accessRegion.getByRole("listitem").filter({ hasText: "read:servicedesk-request" });
  await expect(jsmScopeItem.locator('[data-status-form="plain"]')).toHaveCount(1);

  // Overlapping approved and implemented statuses with empty catalog (fallback) -> overlap notice and Tests row never read as "not set", plus plain Not available fallback.
  state = passedConnection({
    siteUrl: null,
    cloudId: null,
    health: "configured",
    parameters: {
      projectKeys: ["eng"],
      issueTypes: ["story"],
      approvedStatuses: ["Approved", "Done"],
      implementedStatuses: ["done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["overlapping_settings"],
        missingParameters: [],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(testsTable).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(testsTable).not.toContainText(/not set/i);
  await expect(pageMainStatuses(page).first()).toContainText(/overlap/i);
  await expect(pageMainStatuses(page).first()).toContainText("Done");
  await expect(pageMainStatuses(page).first()).not.toContainText("Set test settings");
  await expect(page.getByRole("link", { name: "the test's Settings page" })).toHaveAttribute("href", SETTINGS_HREF);
  await expect(ticketsRegion).toContainText(/overlap/i);
  await expect(ticketsRegion).not.toContainText(/are not set/i);
  await expect(connectionFacts).toContainText("Not available");
  await expect(connectionFacts.getByRole("button", { name: "Copy cloud ID" })).toHaveCount(0);

  // Catalog-backed overlapping statuses, stale overlap after fixing settings before re-run, and mixed unset + overlap.
  const overlapCatalogEntry = (
    coverageReasons: string[],
    opts: { unsetSettings?: string[]; overlappingSettings?: string[] },
  ) => [{
    ruleId: RULE_ID,
    title: RULE_TITLE,
    provider: "jira",
    version: `${RULE_ID}@2`,
    permissions: defaultScopes.map((item) => item.scope),
    resourceScope: "Implemented change tickets in configured Jira Cloud projects.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Choose disjoint approved and implemented statuses.",
    versions: [{ version: `${RULE_ID}@2`, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: CLOUD_ID,
      targetName: "Jira Cloud (northwind.atlassian.net)",
      result: "insufficient_evidence",
      ruleVersion: `${RULE_ID}@2`,
      versionKnown: true,
      coverage: "partial",
      coverageReasons,
      ...(opts.unsetSettings ? { unsetSettings: opts.unsetSettings } : {}),
      ...(opts.overlappingSettings ? { overlappingSettings: opts.overlappingSettings } : {}),
      checkedAt: "2026-12-08T09:00:00Z",
      checkId: "chk-jira-overlap",
      runReason: null,
      lastCompleteRunAt: null,
    }],
  }];

  catalogEntries = overlapCatalogEntry(["overlapping_settings"], {
    overlappingSettings: ["Approved statuses", "Implemented statuses"],
  });
  state = passedConnection({
    health: "verified",
    parameters: {
      projectKeys: ["eng"],
      issueTypes: ["story"],
      approvedStatuses: ["Approved", "Done"],
      implementedStatuses: ["Done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      checkId: "chk-jira-overlap",
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["overlapping_settings"],
        missingParameters: [],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(testsTable).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(testsTable).not.toContainText(/not set/i);
  await expect(pageMainStatuses(page).first()).toContainText(/overlap/i);
  await expect(pageMainStatuses(page).first()).toContainText("Done");
  await expect(pageMainStatuses(page).first()).not.toContainText("Set test settings");
  await expect(ticketsRegion).toContainText(/overlap/i);

  // If the operator makes the settings disjoint before re-running, the latest run still reads as overlapping rather than unset.
  state = {
    ...state,
    parameters: {
      ...state.parameters,
      approvedStatuses: ["Approved"],
      implementedStatuses: ["Done"],
    },
  };
  await page.reload();
  await expect(testsTable).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(testsTable).not.toContainText(/not set/i);
  await expect(pageMainStatuses(page).first()).toContainText(/overlapped/i);
  await expect(pageMainStatuses(page).first()).not.toContainText("Set test settings");
  await expect(ticketsRegion).toContainText(/overlapped/i);

  // When one setting is unset and statuses also overlap, both reasons stay distinct on the Tests row.
  catalogEntries = overlapCatalogEntry(["setting_not_set", "overlapping_settings"], {
    unsetSettings: ["Jira project keys"],
    overlappingSettings: ["Approved statuses", "Implemented statuses"],
  });
  state = passedConnection({
    health: "configured",
    parameters: {
      projectKeys: null,
      issueTypes: ["story"],
      approvedStatuses: ["Approved", "Done"],
      implementedStatuses: ["Done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      checkId: "chk-jira-overlap",
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set", "overlapping_settings"],
        missingParameters: ["project_keys"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(testsTable).toContainText("Jira project keys is not set");
  await expect(testsTable).toContainText("Approved statuses and Implemented statuses overlap");
  await expect(testsTable).not.toContainText("Approved statuses and Implemented statuses are not set");
});

test("starts a manual run and handles 409 conflict, 404, and 500 errors", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = baseConnection();
  let connectionReads = 0;
  const requests: unknown[] = [];
  let nextStatus = 202;
  let nextError = "";

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: state });
  });
  await page.route(runPath, (route) => {
    requests.push(route.request().postDataJSON());
    if (nextStatus !== 202) {
      return route.fulfill({ status: nextStatus, json: { error: nextError } });
    }
    state = baseConnection({ running: true });
    return route.fulfill({ status: 202, json: state });
  });

  await page.goto("/jira");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => requests).toEqual([{ workspaceId: "northwind", memberId: "priya-shah" }]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Reloading after completion refreshes into latestRun and switches button to Run again.
  state = passedConnection({ running: false });
  await page.reload();
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
  await expect(page.getByRole("table", { name: "Jira Cloud sampled change tickets" })).toContainText("CHG-101");

  // Conflict: jira_run_in_progress refreshes connection without Retry and never leaks raw code.
  const readsBeforeConflict = connectionReads;
  nextStatus = 409;
  nextError = "jira_run_in_progress";
  await page.getByRole("button", { name: "Run again" }).click();
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforeConflict);
  await expect(notifications(page)).toContainText(/already in progress/i);
  await expect(notifications(page)).not.toContainText("jira_run_in_progress");
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Conflict: connector disconnected.
  nextStatus = 409;
  nextError = "connector_disconnected";
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText(/disconnected/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Conflict: collection paused on a restored installation.
  nextStatus = 409;
  nextError = "collection_paused";
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText(/paused/i);
  await expect(notifications(page)).not.toContainText("collection_paused");
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Not found: connector no longer configured.
  nextStatus = 404;
  nextError = "not_found";
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText(/not configured/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Transient server error offers Retry.
  nextStatus = 500;
  nextError = "internal";
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toBeVisible();
});

test("saves, validates, and disables the schedule and disconnects/reconnects via confirmation dialog", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = baseConnection();
  const schedulePayloads: unknown[] = [];
  let failScheduleCode: string | null = null;
  const lifecycleCalls: string[] = [];

  const inventoryConnector = (disconnected: boolean) => ({
    provider: "jira",
    collection: disconnected ? "disconnected" : "connected",
    health: disconnected ? "disconnected" : "healthy",
    healthReason: null,
    resources: [SITE_URL],
    secretReference: { source: "file", reference: "/run/secrets/jira_token" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: disconnected
      ? { at: "2026-12-08T09:10:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } }
      : null,
    lastAttemptAt: "2026-12-08T09:00:00Z",
    lastCompleteRunAt: "2026-12-08T09:00:00Z",
    lastRunCoverage: "complete",
    nextRunAt: disconnected ? null : "2026-12-09T09:00:00Z",
    collectedResource: null,
    secretProblem: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
  });

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(schedulePath, (route) => {
    const body = route.request().postDataJSON() as {
      workspaceId: string;
      memberId: string;
      intervalHours: number;
      enabled: boolean;
    };
    schedulePayloads.push(body);
    if (failScheduleCode) {
      const code = failScheduleCode;
      failScheduleCode = null;
      return route.fulfill({ status: 400, json: { error: code } });
    }
    state = baseConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-09T09:00:00Z" : null,
    });
    return route.fulfill({ json: state });
  });
  await page.route(disconnectPath, (route) => {
    lifecycleCalls.push("disconnect");
    state = { ...state, disconnected: true, nextRunAt: null };
    return route.fulfill({ json: { access: operator, connector: inventoryConnector(true) } });
  });
  await page.route(reconnectPath, (route) => {
    lifecycleCalls.push("reconnect");
    state = { ...state, disconnected: false };
    return route.fulfill({ json: { access: operator, connector: inventoryConnector(false) } });
  });

  await page.goto("/jira");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const scheduleDialog = page.getByRole("dialog");
  await expect(scheduleDialog).toBeVisible();

  // Server 400 keeps dialog open with inline validation message.
  failScheduleCode = "invalid_schedule_interval";
  await scheduleDialog.getByRole("textbox").fill("12");
  await scheduleDialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(scheduleDialog).toBeVisible();
  await expect(scheduleDialog).toContainText(/1 to 168/i);

  // Valid save posts to /api/connectors/jira/schedule and closes dialog.
  await scheduleDialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(scheduleDialog).toBeHidden();
  expect(schedulePayloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 12,
    enabled: true,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await dismissToasts(page);

  // Disable schedule via action menu.
  await page.getByRole("button", { name: "Jira Cloud connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect.poll(() => schedulePayloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 12,
    enabled: false,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await dismissToasts(page);

  // Disconnect through confirmation dialog disables runs and shows disconnected notice.
  await page.getByRole("button", { name: "Jira Cloud connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const confirmDialog = page.getByRole("alertdialog", { name: "Disconnect Jira Cloud?" });
  await expect(confirmDialog).toBeVisible();
  await confirmDialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirmDialog).toBeHidden();
  expect(lifecycleCalls).toEqual(["disconnect"]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Reconnect restores Run now.
  await page.getByRole("button", { name: "Jira Cloud connection actions" }).click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => lifecycleCalls).toEqual(["disconnect", "reconnect"]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeEnabled();
});

test("enforces 403 refusal, 401 session expiry, and hides the page from non-operator roles", async ({ page }) => {
  // 403 on the connection endpoint shows unavailable banner without actions.
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.goto("/jira");
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();

  // 401 on the connection endpoint triggers sign-in flow when session expires.
  let signedIn = true;
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) =>
    signedIn ? route.fulfill({ json: operator }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.unroute(connectionPath);
  await page.route(connectionPath, (route) => {
    signedIn = false;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/jira");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // Reviewer, tester, and participant never fetch the Jira endpoint.
  for (const role of [reviewer, tester, participant]) {
    let reads = 0;
    await page.unroute("**/api/session");
    await mockSession(page, role);
    await page.unroute(connectionPath);
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/jira");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    expect(reads).toBe(0);
  }
});

test("displays retrospectively approved emergency changes distinctly on the Tests row and sampled tickets table", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  const preImplTicket = makeTicket({
    key: "CHG-101",
    issueId: "10101",
    title: "Rotate payment signing key",
    emergencyLabelMatched: null,
    retrospectiveDeadline: null,
    standing: "approved",
  });
  const retroTicket = makeTicket({
    key: "CHG-105",
    issueId: "10105",
    title: "Patch production TLS trust store",
    labels: ["emergency"],
    requester: { accountId: "acct-priya", displayName: "Priya Shah" },
    approver: { accountId: "acct-daniel", displayName: "Daniel Okafor" },
    implementedAt: "2026-12-08T08:00:00Z",
    approvalAt: "2026-12-08T10:30:00Z",
    linkedPullRequests: [],
    approvalRule: "jsm_approval_record",
    emergencyLabelMatched: "emergency",
    retrospectiveDeadline: "2026-12-11T08:00:00Z",
    standing: "retrospectively_approved",
    reason: "Emergency ticket carrying label 'emergency' was independently approved retrospectively by Daniel Okafor before deadline.",
  });

  await page.route(connectionPath, (route) => route.fulfill({
    json: passedConnection({
      parameters: {
        projectKeys: ["chg", "it"],
        issueTypes: ["change", "access request"],
        approvedStatuses: null,
        implementedStatuses: ["done", "implemented"],
        lookbackDays: 30,
        emergencyLabel: "emergency",
        retrospectiveApprovalDays: 3,
      },
      latestRun: {
        ...passedConnection().latestRun!,
        outcome: "passed",
        assessment: {
          ...passedConnection().latestRun!.assessment,
          outcome: "passed",
          coverage: "complete",
          coverageReasons: [],
          missingParameters: [],
          sampledTickets: 2,
          approved: 1,
          retrospectivelyApproved: 1,
          emergencyPending: 0,
          tickets: [preImplTicket, retroTicket],
          ticketsWithoutApproval: [],
          ticketsRetrospectivelyApproved: ["CHG-105"],
        },
      },
    }),
  }));

  await page.goto("/jira");
  const testsTable = page.getByRole("table", { name: "Jira Cloud tests" });
  await expect(testsTable.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(testsTable).toContainText("2 of 2 approved (1 retrospective)");

  const ticketsRegion = page.getByRole("region", { name: "Change tickets" });
  await expect(ticketsRegion).toContainText("2 of 2 approved (1 retrospective)");

  const ticketsTable = page.getByRole("table", { name: "Jira Cloud sampled change tickets" });
  const preImplRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-101" });
  await expect(preImplRow.locator('[data-status-form="done"]')).toContainText("Approved");
  await expect(preImplRow.locator('[data-status-form="done"]')).not.toContainText("Retrospectively approved");
  await expect(preImplRow.locator('[data-status-form="done"]')).not.toContainText("Emergency:");

  const retroRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-105" });
  await expect(retroRow.locator('[data-status-form="done"]')).toContainText("Retrospectively approved");
  await expect(retroRow.locator('[data-status-form="done"]')).toContainText("Emergency: emergency");
  await expect(retroRow).toContainText("Daniel Okafor");
  await expect(retroRow.locator('time[datetime="2026-12-08T10:30:00Z"]')).toHaveCount(1);
  await expect(retroRow.locator('time[datetime="2026-12-08T08:00:00Z"]')).toHaveCount(1);

});

test("shows pending emergency retrospective approvals, half-configured emergency settings, and rejects invalid emergency payloads", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let state: unknown = passedConnection({
    parameters: {
      projectKeys: ["chg"],
      issueTypes: ["change"],
      approvedStatuses: null,
      implementedStatuses: ["done"],
      lookbackDays: 30,
      emergencyLabel: "emergency",
      retrospectiveApprovalDays: 3,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        sampledTickets: 2,
        approved: 1,
        retrospectivelyApproved: 0,
        emergencyPending: 1,
        undecided: 1,
        tickets: [
          makeTicket(),
          makeTicket({
            key: "CHG-106",
            issueId: "10106",
            title: "Fail over payment gateway region",
            labels: ["emergency"],
            approver: null,
            approvalAt: null,
            implementedAt: "2026-12-08T08:00:00Z",
            linkedPullRequests: [],
            emergencyLabelMatched: "emergency",
            retrospectiveDeadline: "2026-12-11T08:00:00Z",
            standing: "emergency_approval_pending",
            reason: "Emergency ticket awaiting independent retrospective approval before deadline.",
          }),
        ],
        ticketsWithoutApproval: [],
        ticketsRetrospectivelyApproved: [],
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  // Pending emergency ticket inside retrospective window -> Insufficient evidence, Awaiting retrospective approval, and deadline.
  await page.goto("/jira");
  const testsTable = page.getByRole("table", { name: "Jira Cloud tests" });
  const ticketsTable = page.getByRole("table", { name: "Jira Cloud sampled change tickets" });
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(testsTable).toContainText("1 of 2 approved");
  await expect(testsTable).not.toContainText("retrospective");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(pageMainStatuses(page)).toHaveCount(0);

  const pendingRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-106" });
  await expect(pendingRow.locator('[data-status-form="progress"]')).toContainText("Awaiting retrospective approval");
  await expect(pendingRow.locator('[data-status-form="progress"]')).toContainText("Emergency: emergency");
  await expect(pendingRow).toContainText("Due");
  await expect(pendingRow.locator('time[datetime="2026-12-11T08:00:00Z"]')).toHaveCount(1);

  // Half-configured emergency settings (label set, window unset) -> Setting not set notice naming Retrospective approval window.
  state = passedConnection({
    parameters: {
      projectKeys: ["chg"],
      issueTypes: ["change"],
      approvedStatuses: null,
      implementedStatuses: ["done"],
      lookbackDays: 30,
      emergencyLabel: "emergency",
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["retrospective_approval_days"],
        sampledTickets: 1,
        approved: 0,
        retrospectivelyApproved: 0,
        emergencyPending: 0,
        undecided: 1,
        tickets: [
          makeTicket({
            key: "CHG-107",
            issueId: "10107",
            title: "Emergency hotfix without retrospective window",
            labels: ["emergency"],
            approver: null,
            approvalAt: null,
            linkedPullRequests: [],
            emergencyLabelMatched: "emergency",
            retrospectiveDeadline: null,
            standing: "setting_not_set",
            reason: "retrospective_approval_days is not set.",
          }),
        ],
        ticketsWithoutApproval: [],
        ticketsRetrospectivelyApproved: [],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(testsTable).toContainText("Retrospective approval window is not set");
  await expect(pageMainStatuses(page).first()).toContainText("Retrospective approval window");
  await expect(page.getByRole("link", { name: "the test's Settings page" })).toHaveAttribute("href", SETTINGS_HREF);
  const halfRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-107" });
  await expect(halfRow.locator('[data-status-form="attention"]')).toContainText("Setting not set");
  await expect(halfRow.locator('[data-status-form="attention"]')).toContainText("Emergency: emergency");

  // Malformed retrospectiveApprovalDays fails closed in the transport decoder.
  state = {
    ...passedConnection(),
    parameters: {
      ...passedConnection().parameters,
      retrospectiveApprovalDays: -1,
    },
  };
  await page.reload();
  await expect(page.getByRole("heading", { name: "Could not load the Jira Cloud connection" })).toBeVisible();
});

test("displays separate Jira change and access-request checks, regions, Granted column, and approved-after-grant failures", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  const approvedAccessTicket = makeTicket({
    key: "IT-201",
    issueId: "20201",
    projectKey: "IT",
    issueType: "Access Request",
    title: "Grant production analytics read role",
    currentStatus: "Access Granted",
    requester: { accountId: "acct-priya", displayName: "Priya Shah" },
    approver: { accountId: "acct-daniel", displayName: "Daniel Okafor" },
    approvalAt: "2026-12-08T07:30:00Z",
    implementedAt: "2026-12-08T08:00:00Z",
    linkedPullRequests: [],
    approvalRule: "jsm_approval_record",
    emergencyLabelMatched: null,
    retrospectiveDeadline: null,
    standing: "approved",
    reason: "Access request independently approved before access was granted.",
  });
  const lateAccessTicket = makeTicket({
    key: "IT-202",
    issueId: "20202",
    projectKey: "IT",
    issueType: "Access Request",
    title: "Grant emergency admin access to billing DB",
    currentStatus: "Access Granted",
    requester: { accountId: "acct-cara", displayName: "Cara Diaz" },
    approver: { accountId: "acct-daniel", displayName: "Daniel Okafor" },
    approvalAt: "2026-12-08T09:15:00Z",
    implementedAt: "2026-12-08T08:20:00Z",
    linkedPullRequests: [],
    approvalRule: "workflow_status_transition",
    emergencyLabelMatched: "emergency",
    retrospectiveDeadline: null,
    standing: "approved_after_grant",
    reason: "Access request was approved only after access was granted.",
  });

  let state: JiraConnection = passedConnection({
    accessRequestParameters: {
      projectKeys: ["it", "sec"],
      issueTypes: ["access request"],
      approvedStatuses: ["approved"],
      grantedStatuses: ["access granted"],
      lookbackDays: 14,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      checkId: "chk-jira-change-1",
      accessRequests: {
        outcome: "failed",
        checkId: "chk-jira-access-1",
        assessment: {
          outcome: "failed",
          coverage: "complete",
          coverageReasons: [],
          missingParameters: [],
          issueLinkingDisabled: false,
          sampledTickets: 2,
          approved: 1,
          retrospectivelyApproved: 0,
          selfApproved: 0,
          unapproved: 0,
          approvedAfterImplementation: 0,
          approvedAfterGrant: 1,
          emergencyPending: 0,
          undecided: 0,
          tickets: [approvedAccessTicket, lateAccessTicket],
          ticketsWithoutApproval: ["IT-202"],
          ticketsRetrospectivelyApproved: [],
        },
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/jira");
  const testsTable = page.getByRole("table", { name: "Jira Cloud tests" });
  const changeRow = testsTable.getByRole("row").filter({ hasText: RULE_TITLE });
  await expect(changeRow.getByRole("link", { name: RULE_TITLE })).toHaveAttribute("href", `/tests?rule=${RULE_ID}`);
  await expect(changeRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", "/evidence?check=chk-jira-change-1");
  await expect(changeRow.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(changeRow).toContainText("1 of 1 approved");

  const accessRow = testsTable.getByRole("row").filter({ hasText: ACCESS_RULE_TITLE });
  await expect(accessRow.getByRole("link", { name: ACCESS_RULE_TITLE })).toHaveAttribute("href", `/tests?rule=${ACCESS_RULE_ID}`);
  await expect(accessRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", "/evidence?check=chk-jira-access-1");
  await expect(accessRow.locator('[data-status-form="badge"]', { hasText: "Failed" })).toHaveCount(1);
  await expect(accessRow).toContainText("1 of 2 approved");

  // Change tickets region and Access requests region link to distinct test settings and show independent samples.
  const changeRegion = page.getByRole("region", { name: "Change tickets" });
  await expect(changeRegion.getByRole("link", { name: "Test settings" })).toHaveAttribute("href", SETTINGS_HREF);
  await expect(page.getByRole("table", { name: "Jira Cloud sampled change tickets" })).toContainText("CHG-101");

  const accessRegion = page.getByRole("region", { name: "Access requests" });
  await expect(accessRegion).toContainText("1 of 2 approved");
  await expect(accessRegion.getByRole("link", { name: "Test settings" })).toHaveAttribute("href", ACCESS_SETTINGS_HREF);
  await expect(accessRegion).toContainText("it, sec");
  await expect(accessRegion).toContainText("access granted");
  await expect(accessRegion).toContainText("14 days");

  const accessTable = page.getByRole("table", { name: "Jira Cloud sampled access requests" });
  await expect(accessTable.getByRole("columnheader", { name: "Granted" })).toBeVisible();
  const okAccessRow = accessTable.getByRole("row").filter({ hasText: "IT-201" });
  await expect(okAccessRow.locator('[data-status-form="done"]')).toContainText("Approved");
  await expect(okAccessRow.locator('time[datetime="2026-12-08T07:30:00Z"]')).toHaveCount(1);
  await expect(okAccessRow.locator('time[datetime="2026-12-08T08:00:00Z"]')).toHaveCount(1);

  const lateAccessRow = accessTable.getByRole("row").filter({ hasText: "IT-202" });
  await expect(lateAccessRow.locator('[data-status-form="failure"]')).toContainText("Approved after grant");
  await expect(lateAccessRow).not.toContainText("Emergency:");
  await expect(lateAccessRow.locator('time[datetime="2026-12-08T09:15:00Z"]')).toHaveCount(1);
  await expect(lateAccessRow.locator('time[datetime="2026-12-08T08:20:00Z"]')).toHaveCount(1);
  await page.setViewportSize({ width: 360, height: 800 });
  await expect(lateAccessRow).toContainText("Granted");
  await page.setViewportSize({ width: 1440, height: 900 });

  // Late-approved emergency ticket renders BOTH approver/timestamp and retrospective deadline at desktop and 360 px widths.
  const lateEmergencyTicket = makeTicket({
    key: "CHG-108",
    issueId: "10108",
    title: "Emergency failover approved after deadline",
    labels: ["emergency"],
    requester: { accountId: "acct-priya", displayName: "Priya Shah" },
    approver: { accountId: "acct-daniel", displayName: "Daniel Okafor" },
    implementedAt: "2026-12-08T08:00:00Z",
    approvalAt: "2026-12-12T10:30:00Z",
    linkedPullRequests: [],
    approvalRule: "jsm_approval_record",
    emergencyLabelMatched: "emergency",
    retrospectiveDeadline: "2026-12-11T08:00:00Z",
    standing: "approved_after_implementation",
    reason: "Emergency ticket was approved after the retrospective approval deadline.",
  });
  state = passedConnection({
    parameters: {
      ...passedConnection().parameters,
      emergencyLabel: "emergency",
      retrospectiveApprovalDays: 3,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "failed",
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "failed",
        sampledTickets: 1,
        approved: 0,
        approvedAfterImplementation: 1,
        tickets: [lateEmergencyTicket],
        ticketsWithoutApproval: ["CHG-108"],
      },
    },
  });
  await page.reload();
  const changeTable = page.getByRole("table", { name: "Jira Cloud sampled change tickets" });
  const lateEmergencyRow = changeTable.getByRole("row").filter({ hasText: "CHG-108" });
  await expect(lateEmergencyRow.locator('[data-status-form="failure"]')).toContainText("Approved after implementation");
  await expect(lateEmergencyRow.locator('[data-status-form="failure"]')).toContainText("Emergency: emergency");
  await expect(lateEmergencyRow).toContainText("Daniel Okafor");
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-12T10:30:00Z"]')).toHaveCount(1);
  await expect(lateEmergencyRow).toContainText("Deadline");
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-11T08:00:00Z"]')).toHaveCount(1);
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-08T08:00:00Z"]')).toHaveCount(1);

  await page.setViewportSize({ width: 360, height: 800 });
  await expect(changeTable.getByRole("columnheader", { name: "Approval" })).toHaveCount(0);
  await expect(lateEmergencyRow.locator('[data-status-form="failure"]')).toContainText("Approved after implementation");
  await expect(lateEmergencyRow.locator('[data-status-form="failure"]')).toContainText("Emergency: emergency");
  await expect(lateEmergencyRow).toContainText("Daniel Okafor");
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-12T10:30:00Z"]')).toHaveCount(1);
  await expect(lateEmergencyRow).toContainText("Deadline");
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-11T08:00:00Z"]')).toHaveCount(1);
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-08T08:00:00Z"]')).toHaveCount(1);
});

test("routes Jira access-request overlap, single-check or dual-check unset notices, and fails closed on invalid access payloads", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  // 1. Access-request overlap only -> change check stays Passed while access row & banner report overlap on granted_statuses.
  let state: unknown = passedConnection({
    accessRequestParameters: {
      projectKeys: ["it"],
      issueTypes: ["access request"],
      approvedStatuses: ["Approved", "Access Granted"],
      grantedStatuses: ["Access Granted"],
      lookbackDays: 30,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      accessRequests: {
        outcome: "insufficient_evidence",
        checkId: "chk-jira-access-overlap",
        assessment: {
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["overlapping_settings"],
          missingParameters: [],
          issueLinkingDisabled: false,
          sampledTickets: 0,
          approved: 0,
          selfApproved: 0,
          unapproved: 0,
          approvedAfterImplementation: 0,
          approvedAfterGrant: 0,
          undecided: 0,
          tickets: [],
          ticketsWithoutApproval: [],
        },
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/jira");
  const testsTable = page.getByRole("table", { name: "Jira Cloud tests" });
  const changeRow = testsTable.getByRole("row").filter({ hasText: RULE_TITLE });
  const accessRow = testsTable.getByRole("row").filter({ hasText: ACCESS_RULE_TITLE });
  await expect(changeRow.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(accessRow.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(accessRow).toContainText("Approved statuses and Access granted statuses overlap");
  await expect(accessRow).not.toContainText(/not set/i);
  await expect(pageMainStatuses(page).first()).toContainText(/overlap/i);
  await expect(pageMainStatuses(page).first()).toContainText("Access Granted");
  await expect(page.getByRole("link", { name: "the access-request test's Settings page" }))
    .toHaveAttribute("href", ACCESS_SETTINGS_HREF);
  const accessRegion = page.getByRole("region", { name: "Access requests" });
  await expect(accessRegion).toContainText(/overlap/i);
  await expect(accessRegion).toContainText("Access Granted");

  // 2. Access-request unset only -> change check stays Passed while notice points to access-request Settings.
  state = passedConnection({
    latestRun: {
      ...passedConnection().latestRun!,
      accessRequests: {
        outcome: "insufficient_evidence",
        checkId: "chk-jira-access-unset",
        assessment: {
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["setting_not_set"],
          missingParameters: ["project_keys", "granted_statuses"],
          issueLinkingDisabled: false,
          sampledTickets: 0,
          approved: 0,
          selfApproved: 0,
          unapproved: 0,
          approvedAfterImplementation: 0,
          approvedAfterGrant: 0,
          undecided: 0,
          tickets: [],
          ticketsWithoutApproval: [],
        },
      },
    },
  });
  await page.reload();
  await expect(changeRow.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(accessRow).toContainText("Jira access request project keys");
  await expect(accessRow).toContainText("Access granted statuses");
  await expect(pageMainStatuses(page).first()).toContainText("Jira access request project keys and Access granted statuses");
  await expect(page.getByRole("link", { name: "the access-request test's Settings page" }))
    .toHaveAttribute("href", ACCESS_SETTINGS_HREF);

  // 3. Both checks missing settings -> single prioritized notice links to BOTH Settings pages.
  state = passedConnection({
    parameters: {
      projectKeys: null,
      issueTypes: null,
      approvedStatuses: null,
      implementedStatuses: null,
      lookbackDays: null,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["project_keys", "implemented_statuses"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
      accessRequests: {
        outcome: "insufficient_evidence",
        checkId: "chk-jira-access-unset-both",
        assessment: {
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["setting_not_set"],
          missingParameters: ["project_keys", "granted_statuses"],
          issueLinkingDisabled: false,
          sampledTickets: 0,
          approved: 0,
          selfApproved: 0,
          unapproved: 0,
          approvedAfterImplementation: 0,
          approvedAfterGrant: 0,
          undecided: 0,
          tickets: [],
          ticketsWithoutApproval: [],
        },
      },
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page).first()).toBeVisible();
  await expect(page.getByRole("link", { name: "Change approval Settings" })).toHaveAttribute("href", SETTINGS_HREF);
  await expect(page.getByRole("link", { name: "Access request Settings" })).toHaveAttribute("href", ACCESS_SETTINGS_HREF);

  // 4. Malformed accessRequestParameters fails closed in the transport decoder.
  state = {
    ...passedConnection(),
    accessRequestParameters: {
      projectKeys: ["it"],
      issueTypes: null,
      approvedStatuses: null,
      grantedStatuses: "Access Granted",
      lookbackDays: 30,
    },
  };
  await page.reload();
  await expect(page.getByRole("heading", { name: "Could not load the Jira Cloud connection" })).toBeVisible();
});
