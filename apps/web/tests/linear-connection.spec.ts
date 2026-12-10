import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { LinearConnection, LinearTicketResult } from "../src/linear-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "elena-vargas", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/linear";
const runPath = "**/api/connectors/linear/runs";
const schedulePath = "**/api/connectors/linear/schedule";
const disconnectPath = "**/api/connectors/inventory/linear/disconnect";
const reconnectPath = "**/api/connectors/inventory/linear/reconnect";
const catalogPath = /\/api\/test-catalog(?:\?|$)/;

const ORGANIZATION = "northwind-eng";
const RULE_ID = "linear.change-and-access-approvals";
const RULE_TITLE = "Linear change approvals";
const SETTINGS_HREF = `/tests?rule=${RULE_ID}&tab=settings`;
const ACCESS_RULE_ID = "linear.access-request-approvals";
const ACCESS_RULE_TITLE = "Linear access request approvals";
const ACCESS_SETTINGS_HREF = `/tests?rule=${ACCESS_RULE_ID}&tab=settings`;
const FORBIDDEN_CONNECTED_SETUP_COPY = /OPEN_COMPLIANCE_LINEAR_|\b(?:token|secret)\s+file\b/i;

const defaultScopes: LinearConnection["scopes"] = [
  {
    scope: "read",
    purpose: "Read-only GraphQL access to workspace identity, accessible teams, issues in configured teams, workflow state transitions, and pull-request attachments.",
    granted: null,
  },
];

const grantedScopes: LinearConnection["scopes"] = defaultScopes.map((item) => ({ ...item, granted: true }));

function makeTicket(overrides: Partial<LinearTicketResult> = {}): LinearTicketResult {
  return {
    identifier: "CHG-42",
    issueId: "lin-issue-42",
    teamKey: "CHG",
    labels: ["change"],
    title: "Rotate webhook signing secret",
    currentState: "Done",
    requester: { id: "lin-user-priya", name: "Priya Shah" },
    approver: { id: "lin-user-daniel", name: "Daniel Okafor" },
    approvalAt: "2026-12-08T08:10:00Z",
    implementedAt: "2026-12-08T08:40:00Z",
    transitions: [
      {
        createdAt: "2026-12-08T08:10:00Z",
        fromState: "In Review",
        toState: "Approved",
        actor: { id: "lin-user-daniel", name: "Daniel Okafor" },
      },
      {
        createdAt: "2026-12-08T08:40:00Z",
        fromState: "Approved",
        toState: "Done",
        actor: { id: "lin-user-priya", name: "Priya Shah" },
      },
    ],
    linkedPullRequests: [
      {
        url: "https://github.com/northwind/payments-api/pull/512",
        title: "Rotate webhook secret #512",
      },
    ],
    emergencyLabelMatched: null,
    retrospectiveDeadline: null,
    standing: "approved",
    reason: "Transitioned to an approved state by Daniel Okafor before implementation.",
    ...overrides,
  };
}

function baseConnection(overrides: Partial<LinearConnection> = {}): LinearConnection {
  return {
    access: operator,
    configured: true,
    organization: ORGANIZATION,
    authMode: "token_file",
    credentialSource: "OAuth 2.0 bearer token",
    health: "configured",
    disconnected: false,
    schedule: null,
    nextRunAt: null,
    running: false,
    scopes: defaultScopes,
    parameters: {
      teamKeys: ["chg", "sec"],
      ticketLabels: ["change", "access"],
      approvedStates: ["approved"],
      implementedStates: ["done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    accessRequestParameters: {
      teamKeys: null,
      ticketLabels: null,
      approvedStates: null,
      grantedStates: null,
      lookbackDays: null,
    },
    latestRun: null,
    ...overrides,
  };
}

function passedConnection(overrides: Partial<LinearConnection> = {}): LinearConnection {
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
      checkId: "chk-linear-passed",
      accessRequests: null,
      assessment: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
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

function failedConnection(overrides: Partial<LinearConnection> = {}): LinearConnection {
  const selfApprovedTicket = makeTicket({
    identifier: "CHG-43",
    issueId: "lin-issue-43",
    title: "Grant production database access",
    labels: ["access"],
    requester: { id: "lin-user-omar", name: "Omar Haddad" },
    approver: { id: "lin-user-omar", name: "Omar Haddad" },
    approvalAt: "2026-12-08T07:20:00Z",
    implementedAt: "2026-12-08T07:50:00Z",
    linkedPullRequests: [],
    standing: "self_approved",
    reason: "Issue was moved into an approved state by its creator.",
  });
  const unapprovedTicket = makeTicket({
    identifier: "CHG-44",
    issueId: "lin-issue-44",
    title: "Update egress firewall rule",
    requester: { id: "lin-user-cara", name: "Cara Diaz" },
    approver: null,
    approvalAt: null,
    implementedAt: "2026-12-08T08:15:00Z",
    linkedPullRequests: [],
    standing: "unapproved",
    reason: "No transition into an approved workflow state was recorded.",
  });
  const lateApprovedTicket = makeTicket({
    identifier: "CHG-45",
    issueId: "lin-issue-45",
    title: "Restart queue consumers",
    requester: { id: "lin-user-priya", name: "Priya Shah" },
    approver: { id: "lin-user-daniel", name: "Daniel Okafor" },
    approvalAt: "2026-12-08T08:50:00Z",
    implementedAt: "2026-12-08T08:30:00Z",
    linkedPullRequests: [],
    standing: "approved_after_implementation",
    reason: "Approved state transition occurred after implementation.",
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
      checkId: "chk-linear-failed",
      accessRequests: null,
      assessment: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        sampledTickets: 3,
        approved: 0,
        selfApproved: 1,
        unapproved: 1,
        approvedAfterImplementation: 1,
        undecided: 0,
        tickets: [selfApprovedTicket, unapprovedTicket, lateApprovedTicket],
        ticketsWithoutApproval: ["CHG-43", "CHG-44", "CHG-45"],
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

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

function pageMainStatuses(page: Page) {
  return page.getByRole("main").getByRole("status").filter({ hasText: /\S/ }).filter({ hasNotText: /^Loading / });
}

test("shows the not-configured state with read scope and never asks for credentials", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({
      configured: false,
      organization: null,
      authMode: null,
      credentialSource: null,
      health: "not_configured",
      parameters: {
        teamKeys: null,
        ticketLabels: null,
        approvedStates: null,
        implementedStates: null,
        lookbackDays: null,
        emergencyLabel: null,
        retrospectiveApprovalDays: null,
      },
    }),
  }));

  await page.goto("/linear");
  await expect(page.getByRole("heading", { name: "Linear", level: 1 })).toBeVisible();
  await expectNotSetUp(page.getByRole("group", { name: "Linear", exact: true }), { isOperator: true });

  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  await expect(accessRegion.locator("dl")).toHaveCount(0);
  const scopeList = accessRegion.getByRole("list", { name: "Linear scopes" });
  const readScope = scopeList.getByRole("listitem").filter({ hasText: "read" });
  await expect(readScope).toBeVisible();
  await expect(readScope).toContainText(defaultScopes[0]!.purpose);
  await expect(readScope.locator('[data-status-form="plain"]')).toHaveCount(1);

  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expectAccessible(page);
});

test("renders a passing run with approved issue evidence, linked PR, test links, and granted read scope", { tag: ["@narrow"] }, async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, [{
    ruleId: RULE_ID,
    title: RULE_TITLE,
    provider: "linear",
    version: `${RULE_ID}@1`,
    permissions: ["read"],
    resourceScope: "Implemented change issues in configured Linear teams.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Require an independent transition into an approved state before implementation.",
    versions: [{ version: `${RULE_ID}@1`, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: ORGANIZATION,
      targetName: `Linear (${ORGANIZATION})`,
      result: "failed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-07T09:00:00Z",
      checkId: "chk-linear-older",
    }],
  }]);
  await page.route(connectionPath, (route) => route.fulfill({ json: passedConnection() }));

  await page.goto("/linear");
  await expect(page.getByRole("heading", { name: "Linear", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  // Tests region uses the fresher run result and checkId rather than a stale catalog scope.
  const testsTable = page.getByRole("table", { name: "Linear tests" });
  await expect(testsTable.getByRole("link", { name: RULE_TITLE }))
    .toHaveAttribute("href", `/tests?rule=${RULE_ID}`);
  await expect(testsTable.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-linear-passed");
  await expect(testsTable.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(testsTable.locator('[data-status-form="done"]', { hasText: "Covered" })).toHaveCount(1);
  await expect(testsTable).toContainText("1 of 1 approved");

  // Change tickets region links directly to the test's Settings tab and renders issue evidence.
  const ticketsRegion = page.getByRole("region", { name: "Change tickets" });
  await expect(ticketsRegion).toContainText("1 of 1 approved");
  await expect(ticketsRegion.getByRole("link", { name: "Test settings" }))
    .toHaveAttribute("href", SETTINGS_HREF);
  const ticketsTable = page.getByRole("table", { name: "Linear sampled change issues" });
  const row = ticketsTable.getByRole("row").filter({ hasText: "CHG-42" });
  await expect(row).toContainText("Rotate webhook signing secret");
  await expect(row).toContainText("Priya Shah");
  await expect(row).toContainText("Daniel Okafor");
  await expect(row.locator('time[datetime="2026-12-08T08:10:00Z"]')).toHaveCount(1);
  await expect(row.locator('time[datetime="2026-12-08T08:40:00Z"]')).toHaveCount(1);
  await expect(row.getByRole("link", { name: "Rotate webhook secret #512" }))
    .toHaveAttribute("href", "https://github.com/northwind/payments-api/pull/512");
  await expect(row.locator('[data-status-form="done"]')).toHaveCount(1);

  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  await expect(accessRegion.locator("dl dt", { hasText: /^Organization$/ })).toHaveCount(0);
  await expect(accessRegion).toContainText("OAuth 2.0 bearer token");
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);
  await expect(accessRegion.locator('[data-status-form="on"]')).toHaveCount(1);
  await expectAccessible(page);
});

test("displays OAuth client credentials mode, alerts on oauth_app failures without env-var copy, and fails closed on unknown authMode", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let payload: unknown = passedConnection({
    authMode: "oauth_app",
    credentialSource: "OAuth 2.0 client credentials app",
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: payload }));

  await page.goto("/linear");
  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  await expect(accessRegion).toContainText("OAuth 2.0 client credentials");
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expectAccessible(page);

  const oauthAppFailure = (failure: "token_unreadable" | "token_refused") => passedConnection({
    authMode: "oauth_app",
    credentialSource: "OAuth 2.0 client credentials app",
    health: "revoked",
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure,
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

  // Unreadable OAuth app credentials show an error alert without exposing env vars or file wording.
  payload = oauthAppFailure("token_unreadable");
  await page.reload();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("table", { name: "Linear tests" }).locator('[data-status-form="badge"]'))
    .toContainText("Insufficient evidence");
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);

  // Refused OAuth app credentials show an error alert without exposing env vars or file wording.
  payload = oauthAppFailure("token_refused");
  await page.reload();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);

  // Revoked connection without a run failure still shows an error alert and never leaks env vars or server file wording.
  payload = passedConnection({
    authMode: "oauth_app",
    credentialSource: "OAuth 2.0 client credentials app",
    health: "revoked",
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "complete",
        coverageReasons: [],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);

  // Hidden private team in oauth_app mode surfaces a permission alert and insufficient evidence.
  payload = passedConnection({
    authMode: "oauth_app",
    credentialSource: "OAuth 2.0 client credentials app",
    health: "degraded",
    scopes: grantedScopes,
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
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("table", { name: "Linear tests" }).locator('[data-status-form="badge"]'))
    .toContainText("Insufficient evidence");
  await expect(page.getByRole("main")).not.toContainText(FORBIDDEN_CONNECTED_SETUP_COPY);

  // Unknown authMode is rejected by decodeConnection and fails closed to the load error alert.
  payload = {
    ...passedConnection(),
    authMode: "personal_api_key",
  };
  await page.reload();
  await expect(page.getByRole("alert")).toContainText(/Could not load the Linear connection/i);
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
});

test("marks self-approved, unapproved, and approved-after-implementation issues as failed", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ json: failedConnection() }));

  await page.goto("/linear");
  const testsTable = page.getByRole("table", { name: "Linear tests" });
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Failed");
  await expect(testsTable.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-linear-failed");

  const ticketsTable = page.getByRole("table", { name: "Linear sampled change issues" });
  const selfApprovedRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-43" });
  await expect(selfApprovedRow.locator('[data-status-form="failure"]')).toContainText("Self-approved");
  await expect(selfApprovedRow).toContainText("Omar Haddad");

  const unapprovedRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-44" });
  await expect(unapprovedRow.locator('[data-status-form="failure"]')).toContainText("Unapproved");
  await expect(unapprovedRow).toContainText("Cara Diaz");

  const lateRow = ticketsTable.getByRole("row").filter({ hasText: "CHG-45" });
  await expect(lateRow.locator('[data-status-form="failure"]')).toContainText("Approved after implementation");
  await expect(lateRow.locator('time[datetime="2026-12-08T08:50:00Z"]')).toHaveCount(1);
  await expect(lateRow.locator('time[datetime="2026-12-08T08:30:00Z"]')).toHaveCount(1);
  await expectAccessible(page);
});

test("surfaces load error retry, token failure, missing scope or private team, unreadable listing, missing approver identity, unset, and overlapping settings", async ({ page }) => {
  await mockSession(page, operator);

  let catalogEntries: unknown[] = [];
  await page.route(catalogPath, (route) => route.fulfill({
    json: { access: operator, entries: catalogEntries, unknown: [] },
  }));

  let state: LinearConnection | null = null;
  let loadStatus = 500;
  await page.route(connectionPath, (route) => {
    if (loadStatus !== 200 || !state) return route.fulfill({ status: loadStatus, json: { error: "internal" } });
    return route.fulfill({ json: state });
  });

  // Initial 500 load error shows failure alert with Retry.
  await page.goto("/linear");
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

  // Missing read scope -> insufficient evidence, scope alert, and missing scope status.
  state = passedConnection({
    health: "degraded",
    scopes: [{ ...defaultScopes[0]!, granted: false }],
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
  await expect(page.getByRole("alert")).toContainText(/\bread\b/i);
  const testsTable = page.getByRole("table", { name: "Linear tests" });
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  const accessRegion = page.getByRole("region", { name: "Access", exact: true });
  const missingScopeItem = accessRegion.getByRole("listitem").filter({ hasText: "read" });
  await expect(missingScopeItem.locator('[data-status-form="attention"]')).toHaveCount(1);

  // Hidden private team with read scope granted -> insufficient evidence and private-team alert.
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
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("alert")).toContainText(/private team|configured teams/i);
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");

  // Unreadable issue listing (partial pagination gap) -> insufficient evidence, status banner, and hidden approval ratio.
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

  // Undecided issue standings (missing approver identity, unreadable history, missing creator) -> insufficient evidence.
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
        sampledTickets: 3,
        approved: 0,
        undecided: 3,
        tickets: [
          makeTicket({
            identifier: "SEC-19",
            issueId: "lin-issue-19",
            teamKey: "SEC",
            approver: null,
            approvalAt: "2026-12-08T08:10:00Z",
            standing: "approver_identity_missing",
            reason: "Approved state transition lacked an actor identity.",
          }),
          makeTicket({
            identifier: "SEC-20",
            issueId: "lin-issue-20",
            teamKey: "SEC",
            approver: null,
            approvalAt: null,
            implementedAt: null,
            standing: "unreadable_history",
            reason: "Issue state transition history could not be read in full.",
          }),
          makeTicket({
            identifier: "SEC-21",
            issueId: "lin-issue-21",
            teamKey: "SEC",
            requester: null,
            approver: null,
            approvalAt: null,
            standing: "missing_requester",
            reason: "Issue lacked a creator identity.",
          }),
        ],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  const issuesTable = page.getByRole("table", { name: "Linear sampled change issues" });
  const undecidedCases = [
    ["SEC-19", "Approver identity missing"],
    ["SEC-20", "History unreadable"],
    ["SEC-21", "Requester missing"],
  ] as const;
  for (const [identifier, label] of undecidedCases) {
    const row = issuesTable.getByRole("row").filter({ hasText: identifier });
    await expect(row.locator('[data-status-form="attention"]')).toContainText(label);
  }
  await expect(issuesTable.getByRole("row").filter({ hasText: "SEC-21" }).getByText("Missing", { exact: true })).toBeVisible();

  // Mid-run token_refused after evaluating a failing issue still displays that failing issue row.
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
            identifier: "CHG-209",
            issueId: "lin-issue-209",
            requester: { id: "lin-user-omar", name: "Omar Haddad" },
            approver: { id: "lin-user-omar", name: "Omar Haddad" },
            standing: "self_approved",
            reason: "Issue was approved by its creator before token revocation.",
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
  const midRunRow = issuesTable.getByRole("row").filter({ hasText: "CHG-209" });
  await expect(midRunRow.locator('[data-status-form="failure"]')).toContainText("Self-approved");

  // Unset or overlapping test settings -> insufficient evidence and notice linking to /tests?rule=linear.change-and-access-approvals&tab=settings.
  state = passedConnection({
    health: "configured",
    parameters: {
      teamKeys: null,
      ticketLabels: null,
      approvedStates: null,
      implementedStates: null,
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
        missingParameters: ["team_keys", "ticket_labels", "approved_states", "implemented_states", "lookback_days"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(page.getByRole("link", { name: "the test's Settings page" })).toHaveAttribute("href", SETTINGS_HREF);
  await expect(testsTable).toContainText("Linear team keys");

  // Overlapping approved and implemented workflow states with empty catalog (fallback) -> overlap notice and Tests row never read as "not set", plus plain Not available fallback.
  state = passedConnection({
    organization: null,
    health: "configured",
    parameters: {
      teamKeys: ["chg"],
      ticketLabels: ["change"],
      approvedStates: ["Approved", "Done"],
      implementedStates: ["done"],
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
  await expect(testsTable).toContainText("Approved workflow states and Implemented workflow states overlap");
  await expect(testsTable).not.toContainText(/not set/i);
  await expect(pageMainStatuses(page).first()).toContainText(/overlap/i);
  await expect(pageMainStatuses(page).first()).toContainText("Done");
  await expect(pageMainStatuses(page).first()).not.toContainText("Set test settings");
  await expect(page.getByRole("link", { name: "the test's Settings page" })).toHaveAttribute("href", SETTINGS_HREF);
  const ticketsRegion = page.getByRole("region", { name: "Change tickets" });
  await expect(ticketsRegion).toContainText(/overlap/i);
  await expect(ticketsRegion).not.toContainText(/are not set/i);
  const connectionFacts = page.locator('section[aria-label="Connection"]');
  await expect(connectionFacts).toContainText("Not available");

  // Catalog-backed overlapping workflow states, stale overlap after fixing settings before re-run, and mixed unset + overlap.
  const overlapCatalogEntry = (
    coverageReasons: string[],
    opts: { unsetSettings?: string[]; overlappingSettings?: string[] },
  ) => [{
    ruleId: RULE_ID,
    title: RULE_TITLE,
    provider: "linear",
    version: `${RULE_ID}@2`,
    permissions: ["read"],
    resourceScope: "Implemented change issues in configured Linear teams.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Choose disjoint approved and implemented workflow states.",
    versions: [{ version: `${RULE_ID}@2`, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: ORGANIZATION,
      targetName: `Linear (${ORGANIZATION})`,
      result: "insufficient_evidence",
      ruleVersion: `${RULE_ID}@2`,
      versionKnown: true,
      coverage: "partial",
      coverageReasons,
      ...(opts.unsetSettings ? { unsetSettings: opts.unsetSettings } : {}),
      ...(opts.overlappingSettings ? { overlappingSettings: opts.overlappingSettings } : {}),
      checkedAt: "2026-12-08T09:00:00Z",
      checkId: "chk-linear-overlap",
      runReason: null,
      lastCompleteRunAt: null,
    }],
  }];

  catalogEntries = overlapCatalogEntry(["overlapping_settings"], {
    overlappingSettings: ["Approved workflow states", "Implemented workflow states"],
  });
  state = passedConnection({
    health: "verified",
    parameters: {
      teamKeys: ["chg"],
      ticketLabels: ["change"],
      approvedStates: ["Approved", "Done"],
      implementedStates: ["Done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      checkId: "chk-linear-overlap",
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
  await expect(testsTable).toContainText("Approved workflow states and Implemented workflow states overlap");
  await expect(testsTable).not.toContainText(/not set/i);
  await expect(pageMainStatuses(page).first()).toContainText(/overlap/i);
  await expect(pageMainStatuses(page).first()).toContainText("Done");
  await expect(pageMainStatuses(page).first()).not.toContainText("Set test settings");
  await expect(ticketsRegion).toContainText(/overlap/i);
  await expectAccessible(page);

  // If the operator makes the settings disjoint before re-running, the latest run still reads as overlapping rather than unset.
  state = {
    ...state,
    parameters: {
      ...state.parameters,
      approvedStates: ["Approved"],
      implementedStates: ["Done"],
    },
  };
  await page.reload();
  await expect(testsTable).toContainText("Approved workflow states and Implemented workflow states overlap");
  await expect(testsTable).not.toContainText(/not set/i);
  await expect(pageMainStatuses(page).first()).toContainText(/overlapped/i);
  await expect(pageMainStatuses(page).first()).not.toContainText("Set test settings");
  await expect(ticketsRegion).toContainText(/overlapped/i);

  // When one setting is unset and workflow states also overlap, both reasons stay distinct on the Tests row.
  catalogEntries = overlapCatalogEntry(["setting_not_set", "overlapping_settings"], {
    unsetSettings: ["Linear team keys"],
    overlappingSettings: ["Approved workflow states", "Implemented workflow states"],
  });
  state = passedConnection({
    health: "configured",
    parameters: {
      teamKeys: null,
      ticketLabels: ["change"],
      approvedStates: ["Approved", "Done"],
      implementedStates: ["Done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: null,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      checkId: "chk-linear-overlap",
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set", "overlapping_settings"],
        missingParameters: ["team_keys"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
    },
  });
  await page.reload();
  await expect(testsTable).toContainText("Linear team keys is not set");
  await expect(testsTable).toContainText("Approved workflow states and Implemented workflow states overlap");
  await expect(testsTable).not.toContainText("Approved workflow states and Implemented workflow states are not set");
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

  await page.goto("/linear");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => requests).toEqual([{ workspaceId: "northwind", memberId: "priya-shah" }]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Reloading after completion refreshes into latestRun and switches button to Run again.
  state = passedConnection({ running: false });
  await page.reload();
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
  await expect(page.getByRole("table", { name: "Linear sampled change issues" })).toContainText("CHG-42");

  // Conflict: linear_run_in_progress refreshes connection without Retry and never leaks raw code.
  const readsBeforeConflict = connectionReads;
  nextStatus = 409;
  nextError = "linear_run_in_progress";
  await page.getByRole("button", { name: "Run again" }).click();
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforeConflict);
  await expect(notifications(page)).toContainText(/already in progress/i);
  await expect(notifications(page)).not.toContainText("linear_run_in_progress");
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
    provider: "linear",
    collection: disconnected ? "disconnected" : "connected",
    health: disconnected ? "disconnected" : "healthy",
    healthReason: null,
    resources: [ORGANIZATION],
    secretReference: { source: "file", reference: "/run/secrets/linear_token" },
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

  await page.goto("/linear");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const scheduleDialog = page.getByRole("dialog");
  await expect(scheduleDialog).toBeVisible();

  // Server 400 keeps dialog open with inline validation message.
  failScheduleCode = "invalid_schedule_interval";
  await scheduleDialog.getByRole("textbox").fill("12");
  await scheduleDialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(scheduleDialog).toBeVisible();
  await expect(scheduleDialog).toContainText(/1 to 168/i);

  // Valid save posts to /api/connectors/linear/schedule and closes dialog.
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
  await page.getByRole("button", { name: "Linear connection actions" }).click();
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
  await page.getByRole("button", { name: "Linear connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const confirmDialog = page.getByRole("alertdialog", { name: "Disconnect Linear?" });
  await expect(confirmDialog).toBeVisible();
  await confirmDialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirmDialog).toBeHidden();
  expect(lifecycleCalls).toEqual(["disconnect"]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Reconnect restores Run now.
  await page.getByRole("button", { name: "Linear connection actions" }).click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => lifecycleCalls).toEqual(["disconnect", "reconnect"]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeEnabled();
});

test("enforces 403 refusal, 401 session expiry, and hides the page from non-operator roles", async ({ page }) => {
  // 403 on the connection endpoint shows shared refusal view without actions.
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.goto("/linear");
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
  await page.goto("/linear");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // Reviewer, tester, and participant never fetch the Linear endpoint.
  for (const role of [reviewer, tester, participant]) {
    let reads = 0;
    await page.unroute("**/api/session");
    await mockSession(page, role);
    await page.unroute(connectionPath);
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/linear");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    expect(reads).toBe(0);
  }
});

test("displays retrospectively approved emergency changes distinctly on the Tests row and sampled issues table", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  const preImplIssue = makeTicket({
    identifier: "CHG-42",
    issueId: "lin-issue-42",
    title: "Rotate webhook signing secret",
    labels: ["change"],
    emergencyLabelMatched: null,
    retrospectiveDeadline: null,
    standing: "approved",
  });
  const retroIssue = makeTicket({
    identifier: "CHG-45",
    issueId: "lin-issue-45",
    title: "Patch production TLS trust store",
    labels: ["change", "emergency"],
    requester: { id: "lin-user-priya", name: "Priya Shah" },
    approver: { id: "lin-user-daniel", name: "Daniel Okafor" },
    implementedAt: "2026-12-08T08:00:00Z",
    approvalAt: "2026-12-08T10:30:00Z",
    linkedPullRequests: [],
    emergencyLabelMatched: "emergency",
    retrospectiveDeadline: "2026-12-11T08:00:00Z",
    standing: "retrospectively_approved",
    reason: "Emergency issue carrying label 'emergency' was independently approved retrospectively by Daniel Okafor before deadline.",
  });

  await page.route(connectionPath, (route) => route.fulfill({
    json: passedConnection({
      parameters: {
        teamKeys: ["chg", "sec"],
        ticketLabels: ["change", "access"],
        approvedStates: ["approved"],
        implementedStates: ["done"],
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
          tickets: [preImplIssue, retroIssue],
          ticketsWithoutApproval: [],
          ticketsRetrospectivelyApproved: ["CHG-45"],
        },
      },
    }),
  }));

  await page.goto("/linear");
  const testsTable = page.getByRole("table", { name: "Linear tests" });
  await expect(testsTable.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(testsTable).toContainText("2 of 2 approved (1 retrospective)");

  const ticketsRegion = page.getByRole("region", { name: "Change tickets" });
  await expect(ticketsRegion).toContainText("2 of 2 approved (1 retrospective)");

  const issuesTable = page.getByRole("table", { name: "Linear sampled change issues" });
  const preImplRow = issuesTable.getByRole("row").filter({ hasText: "CHG-42" });
  await expect(preImplRow.locator('[data-status-form="done"]')).toContainText("Approved");
  await expect(preImplRow.locator('[data-status-form="done"]')).not.toContainText("Retrospectively approved");
  await expect(preImplRow.locator('[data-status-form="done"]')).not.toContainText("Emergency:");

  const retroRow = issuesTable.getByRole("row").filter({ hasText: "CHG-45" });
  await expect(retroRow.locator('[data-status-form="done"]')).toContainText("Retrospectively approved");
  await expect(retroRow.locator('[data-status-form="done"]')).toContainText("Emergency: emergency");
  await expect(retroRow).toContainText("Daniel Okafor");
  await expect(retroRow.locator('time[datetime="2026-12-08T10:30:00Z"]')).toHaveCount(1);
  await expect(retroRow.locator('time[datetime="2026-12-08T08:00:00Z"]')).toHaveCount(1);

  await expectAccessible(page);
});

test("shows pending emergency retrospective approvals, half-configured emergency settings, and rejects invalid emergency payloads", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let state: unknown = passedConnection({
    parameters: {
      teamKeys: ["chg"],
      ticketLabels: ["change"],
      approvedStates: ["approved"],
      implementedStates: ["done"],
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
            identifier: "CHG-46",
            issueId: "lin-issue-46",
            title: "Fail over payment gateway region",
            labels: ["change", "emergency"],
            approver: null,
            approvalAt: null,
            implementedAt: "2026-12-08T08:00:00Z",
            linkedPullRequests: [],
            emergencyLabelMatched: "emergency",
            retrospectiveDeadline: "2026-12-11T08:00:00Z",
            standing: "emergency_approval_pending",
            reason: "Emergency issue awaiting independent retrospective approval before deadline.",
          }),
        ],
        ticketsWithoutApproval: [],
        ticketsRetrospectivelyApproved: [],
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  // Pending emergency issue inside retrospective window -> Insufficient evidence, Awaiting retrospective approval, and deadline.
  await page.goto("/linear");
  const testsTable = page.getByRole("table", { name: "Linear tests" });
  const issuesTable = page.getByRole("table", { name: "Linear sampled change issues" });
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(testsTable).toContainText("1 of 2 approved");
  await expect(testsTable).not.toContainText("retrospective");
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(pageMainStatuses(page)).toHaveCount(0);

  const pendingRow = issuesTable.getByRole("row").filter({ hasText: "CHG-46" });
  await expect(pendingRow.locator('[data-status-form="progress"]')).toContainText("Awaiting retrospective approval");
  await expect(pendingRow.locator('[data-status-form="progress"]')).toContainText("Emergency: emergency");
  await expect(pendingRow).toContainText("Due");
  await expect(pendingRow.locator('time[datetime="2026-12-11T08:00:00Z"]')).toHaveCount(1);

  // Half-configured emergency settings (window set, label unset) -> Setting not set notice naming Emergency change label.
  state = passedConnection({
    parameters: {
      teamKeys: ["chg"],
      ticketLabels: ["change"],
      approvedStates: ["approved"],
      implementedStates: ["done"],
      lookbackDays: 30,
      emergencyLabel: null,
      retrospectiveApprovalDays: 3,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...passedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["emergency_label"],
        sampledTickets: 1,
        approved: 0,
        retrospectivelyApproved: 0,
        emergencyPending: 0,
        undecided: 1,
        tickets: [
          makeTicket({
            identifier: "CHG-47",
            issueId: "lin-issue-47",
            title: "Emergency hotfix without emergency label setting",
            labels: ["change"],
            approver: null,
            approvalAt: null,
            linkedPullRequests: [],
            emergencyLabelMatched: null,
            retrospectiveDeadline: null,
            standing: "setting_not_set",
            reason: "emergency_label is not set.",
          }),
        ],
        ticketsWithoutApproval: [],
        ticketsRetrospectivelyApproved: [],
      },
    },
  });
  await page.reload();
  await expect(testsTable.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(testsTable).toContainText("Emergency change label is not set");
  await expect(pageMainStatuses(page).first()).toContainText("Emergency change label");
  await expect(page.getByRole("link", { name: "the test's Settings page" })).toHaveAttribute("href", SETTINGS_HREF);
  const halfRow = issuesTable.getByRole("row").filter({ hasText: "CHG-47" });
  await expect(halfRow.locator('[data-status-form="attention"]')).toContainText("Setting not set");

  // Malformed retrospectiveApprovalDays fails closed in the transport decoder.
  state = {
    ...passedConnection(),
    parameters: {
      ...passedConnection().parameters,
      retrospectiveApprovalDays: -1,
    },
  };
  await page.reload();
  await expect(page.getByRole("heading", { name: "Could not load the Linear connection" })).toBeVisible();
});

test("displays separate Linear change and access-request checks, regions, Granted column, and approved-after-grant failures", { tag: ["@narrow"] }, async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  const approvedAccessIssue = makeTicket({
    identifier: "SEC-501",
    issueId: "lin-issue-501",
    teamKey: "SEC",
    labels: ["access-request"],
    title: "Grant analytics warehouse read access",
    currentState: "Access Granted",
    requester: { id: "lin-user-priya", name: "Priya Shah" },
    approver: { id: "lin-user-daniel", name: "Daniel Okafor" },
    approvalAt: "2026-12-08T07:30:00Z",
    implementedAt: "2026-12-08T08:00:00Z",
    linkedPullRequests: [],
    emergencyLabelMatched: null,
    retrospectiveDeadline: null,
    standing: "approved",
    reason: "Access request independently approved before access was granted.",
  });
  const lateAccessIssue = makeTicket({
    identifier: "SEC-502",
    issueId: "lin-issue-502",
    teamKey: "SEC",
    labels: ["access-request", "emergency"],
    title: "Grant emergency billing admin access",
    currentState: "Access Granted",
    requester: { id: "lin-user-cara", name: "Cara Diaz" },
    approver: { id: "lin-user-daniel", name: "Daniel Okafor" },
    approvalAt: "2026-12-08T09:15:00Z",
    implementedAt: "2026-12-08T08:20:00Z",
    linkedPullRequests: [],
    emergencyLabelMatched: "emergency",
    retrospectiveDeadline: null,
    standing: "approved_after_grant",
    reason: "Access request was approved only after access was granted.",
  });

  let state: LinearConnection = passedConnection({
    accessRequestParameters: {
      teamKeys: ["it", "sec"],
      ticketLabels: ["access-request"],
      approvedStates: ["approved"],
      grantedStates: ["access granted"],
      lookbackDays: 14,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      checkId: "chk-linear-change-1",
      accessRequests: {
        outcome: "failed",
        checkId: "chk-linear-access-1",
        assessment: {
          outcome: "failed",
          coverage: "complete",
          coverageReasons: [],
          missingParameters: [],
          sampledTickets: 2,
          approved: 1,
          retrospectivelyApproved: 0,
          selfApproved: 0,
          unapproved: 0,
          approvedAfterImplementation: 0,
          approvedAfterGrant: 1,
          emergencyPending: 0,
          undecided: 0,
          tickets: [approvedAccessIssue, lateAccessIssue],
          ticketsWithoutApproval: ["SEC-502"],
          ticketsRetrospectivelyApproved: [],
        },
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/linear");
  const testsTable = page.getByRole("table", { name: "Linear tests" });
  const changeRow = testsTable.getByRole("row").filter({ hasText: RULE_TITLE });
  await expect(changeRow.getByRole("link", { name: RULE_TITLE })).toHaveAttribute("href", `/tests?rule=${RULE_ID}`);
  await expect(changeRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", "/evidence?check=chk-linear-change-1");
  await expect(changeRow.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(changeRow).toContainText("1 of 1 approved");

  const accessRow = testsTable.getByRole("row").filter({ hasText: ACCESS_RULE_TITLE });
  await expect(accessRow.getByRole("link", { name: ACCESS_RULE_TITLE })).toHaveAttribute("href", `/tests?rule=${ACCESS_RULE_ID}`);
  await expect(accessRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", "/evidence?check=chk-linear-access-1");
  await expect(accessRow.locator('[data-status-form="badge"]', { hasText: "Failed" })).toHaveCount(1);
  await expect(accessRow).toContainText("1 of 2 approved");

  // Change tickets region and Access requests region link to distinct test settings and show independent samples.
  const changeRegion = page.getByRole("region", { name: "Change tickets" });
  await expect(changeRegion.getByRole("link", { name: "Test settings" })).toHaveAttribute("href", SETTINGS_HREF);
  await expect(page.getByRole("table", { name: "Linear sampled change issues" })).toContainText("CHG-42");

  const accessRegion = page.getByRole("region", { name: "Access requests" });
  await expect(accessRegion).toContainText("1 of 2 approved");
  await expect(accessRegion.getByRole("link", { name: "Test settings" })).toHaveAttribute("href", ACCESS_SETTINGS_HREF);
  await expect(accessRegion).toContainText("it, sec");
  await expect(accessRegion).toContainText("access granted");
  await expect(accessRegion).toContainText("14 days");

  const accessTable = page.getByRole("table", { name: "Linear sampled access requests" });
  if ((page.viewportSize()?.width ?? 1440) >= 640) {
    await expect(accessTable.getByRole("columnheader", { name: "Granted" })).toBeVisible();
  }
  const okAccessRow = accessTable.getByRole("row").filter({ hasText: "SEC-501" });
  await expect(okAccessRow.locator('[data-status-form="done"]')).toContainText("Approved");
  await expect(okAccessRow.locator('time[datetime="2026-12-08T07:30:00Z"]')).toHaveCount(1);
  await expect(okAccessRow.locator('time[datetime="2026-12-08T08:00:00Z"]')).toHaveCount(1);

  const lateAccessRow = accessTable.getByRole("row").filter({ hasText: "SEC-502" });
  await expect(lateAccessRow.locator('[data-status-form="failure"]')).toContainText("Approved after grant");
  await expect(lateAccessRow).not.toContainText("Emergency:");
  await expect(lateAccessRow.locator('time[datetime="2026-12-08T09:15:00Z"]')).toHaveCount(1);
  await expect(lateAccessRow.locator('time[datetime="2026-12-08T08:20:00Z"]')).toHaveCount(1);
  if ((page.viewportSize()?.width ?? 1440) < 640) {
    await expect(lateAccessRow).toContainText("Granted");
  }

  // Late-approved emergency issue renders BOTH approver/timestamp and retrospective deadline at desktop and 360 px widths.
  const lateEmergencyIssue = makeTicket({
    identifier: "CHG-48",
    issueId: "lin-issue-48",
    title: "Emergency failover approved after deadline",
    labels: ["change", "emergency"],
    requester: { id: "lin-user-priya", name: "Priya Shah" },
    approver: { id: "lin-user-daniel", name: "Daniel Okafor" },
    implementedAt: "2026-12-08T08:00:00Z",
    approvalAt: "2026-12-12T10:30:00Z",
    linkedPullRequests: [],
    emergencyLabelMatched: "emergency",
    retrospectiveDeadline: "2026-12-11T08:00:00Z",
    standing: "approved_after_implementation",
    reason: "Emergency issue was approved after the retrospective approval deadline.",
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
        tickets: [lateEmergencyIssue],
        ticketsWithoutApproval: ["CHG-48"],
      },
    },
  });
  await page.reload();
  const changeTable = page.getByRole("table", { name: "Linear sampled change issues" });
  const lateEmergencyRow = changeTable.getByRole("row").filter({ hasText: "CHG-48" });
  await expect(lateEmergencyRow.locator('[data-status-form="failure"]')).toContainText("Approved after implementation");
  await expect(lateEmergencyRow.locator('[data-status-form="failure"]')).toContainText("Emergency: emergency");
  await expect(lateEmergencyRow).toContainText("Daniel Okafor");
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-12T10:30:00Z"]')).toHaveCount(1);
  await expect(lateEmergencyRow).toContainText("Deadline");
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-11T08:00:00Z"]')).toHaveCount(1);
  await expect(lateEmergencyRow.locator('time[datetime="2026-12-08T08:00:00Z"]')).toHaveCount(1);

  await expectAccessible(page);
});

test("routes Linear access-request overlap, single-check or dual-check unset notices, and fails closed on invalid access payloads", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  // 1. Access-request overlap only -> change check stays Passed while access row & banner report overlap on granted_states.
  let state: unknown = passedConnection({
    accessRequestParameters: {
      teamKeys: ["sec"],
      ticketLabels: ["access-request"],
      approvedStates: ["Approved", "Access Granted"],
      grantedStates: ["Access Granted"],
      lookbackDays: 30,
    },
    latestRun: {
      ...passedConnection().latestRun!,
      accessRequests: {
        outcome: "insufficient_evidence",
        checkId: "chk-linear-access-overlap",
        assessment: {
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["overlapping_settings"],
          missingParameters: [],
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

  await page.goto("/linear");
  const testsTable = page.getByRole("table", { name: "Linear tests" });
  const changeRow = testsTable.getByRole("row").filter({ hasText: RULE_TITLE });
  const accessRow = testsTable.getByRole("row").filter({ hasText: ACCESS_RULE_TITLE });
  await expect(changeRow.locator('[data-status-form="done"]', { hasText: "Passed" })).toHaveCount(1);
  await expect(accessRow.locator('[data-status-form="badge"]')).toContainText("Insufficient evidence");
  await expect(accessRow).toContainText("Approved workflow states and Access granted workflow states overlap");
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
        checkId: "chk-linear-access-unset",
        assessment: {
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["setting_not_set"],
          missingParameters: ["team_keys", "granted_states"],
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
  await expect(accessRow).toContainText("Linear access request team keys");
  await expect(accessRow).toContainText("Access granted workflow states");
  await expect(pageMainStatuses(page).first()).toContainText(
    "Linear access request team keys and Access granted workflow states",
  );
  await expect(page.getByRole("link", { name: "the access-request test's Settings page" }))
    .toHaveAttribute("href", ACCESS_SETTINGS_HREF);

  // 3. Both checks missing settings -> single prioritized notice links to BOTH Settings pages.
  state = passedConnection({
    parameters: {
      teamKeys: null,
      ticketLabels: null,
      approvedStates: null,
      implementedStates: null,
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
        missingParameters: ["team_keys", "implemented_states"],
        sampledTickets: 0,
        approved: 0,
        tickets: [],
      },
      accessRequests: {
        outcome: "insufficient_evidence",
        checkId: "chk-linear-access-unset-both",
        assessment: {
          outcome: "insufficient_evidence",
          coverage: "partial",
          coverageReasons: ["setting_not_set"],
          missingParameters: ["team_keys", "granted_states"],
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
  await expectAccessible(page);

  // 4. Malformed accessRequestParameters fails closed in the transport decoder.
  state = {
    ...passedConnection(),
    accessRequestParameters: {
      teamKeys: ["sec"],
      ticketLabels: null,
      approvedStates: null,
      grantedStates: "Access Granted",
      lookbackDays: 30,
    },
  };
  await page.reload();
  await expect(page.getByRole("heading", { name: "Could not load the Linear connection" })).toBeVisible();
});
