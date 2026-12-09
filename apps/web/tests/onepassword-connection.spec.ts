import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { OnepasswordConnection } from "../src/onepassword-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "elena-vargas", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/onepassword";
const runPath = "**/api/connectors/onepassword/runs";
const schedulePath = "**/api/connectors/onepassword/schedule";
const disconnectPath = "**/api/connectors/inventory/onepassword/disconnect";
const reconnectPath = "**/api/connectors/inventory/onepassword/reconnect";
const catalogPath = /\/api\/test-catalog(?:\?|$)/;

const defaultAccountId = "WX52YXL2MVEPBK43P3R4XMWKXI";

const defaultScopes: OnepasswordConnection["scopes"] = [
  {
    scope: "users.view",
    purpose: "List active and suspended 1Password users to match active workforce enrolment and confirm leaver suspension against the HR people roster.",
    granted: null,
  },
  {
    scope: "audit-events.view",
    purpose: "Read 1Password audit events (120-day lookback) for per-person MFA and sign-in event metadata; no vault item contents or secrets are read or stored.",
    granted: null,
  },
];

const emptyEvents = {
  signInCount: 0,
  mfaSignInCount: 0,
  failedMfaSignInCount: 0,
  lastSignInAt: null,
  lastMfaSignInAt: null,
  mfaEventCount: 0,
  lastMfaEventAction: null,
  lastMfaEventAt: null,
};

function baseConnection(overrides: Partial<OnepasswordConnection> = {}): OnepasswordConnection {
  return {
    access: operator,
    configured: true,
    accountId: defaultAccountId,
    baseUrl: "https://api.1password.com",
    health: "configured",
    disconnected: false,
    schedule: null,
    nextRunAt: null,
    running: false,
    scopes: defaultScopes,
    parameters: { leaverGraceDays: 7 },
    latestRun: null,
    ...overrides,
  };
}

function completedConnection(overrides: Partial<OnepasswordConnection> = {}): OnepasswordConnection {
  return baseConnection({
    health: "verified",
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    scopes: defaultScopes.map((scope) => ({ ...scope, granted: true })),
    latestRun: {
      trigger: "scheduled",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      outcome: "failed",
      failure: null,
      checkId: "chk-1p-latest",
      assessment: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        rosterSource: "Rippling",
        rosterComplete: true,
        scimUnsupported: false,
        lookbackDays: 120,
        eventsScanned: 42,
        mfaEventsTotal: 6,
        signInEventsTotal: 36,
        accountMfaDisabledEvents: 0,
        activePeople: 2,
        activeEnrolled: 1,
        activeMissingOrSuspended: 1,
        leaversTotal: 3,
        leaversSatisfied: 1,
        leaversActivePastGrace: 1,
        leaversWithinGrace: 1,
        undecided: 0,
        unmatchedAccountsCount: 1,
        people: [
          {
            personId: "hr-1",
            workEmail: "wendy@northwind.example",
            hrStatus: "active",
            endDate: null,
            matchedUserId: "OPUSER00000000000000000001",
            vaultEmail: "wendy@northwind.example",
            vaultDisplayName: "Wendy Appleseed",
            vaultState: "active",
            vaultRawState: null,
            standing: "active_enrolled",
            reason: "Active person holds an active 1Password account.",
            events: {
              signInCount: 18,
              mfaSignInCount: 12,
              failedMfaSignInCount: 0,
              lastSignInAt: "2026-12-08T08:15:00Z",
              lastMfaSignInAt: "2026-12-08T08:15:00Z",
              mfaEventCount: 1,
              lastMfaEventAction: "user.mfa.create",
              lastMfaEventAt: "2026-10-01T10:00:00Z",
            },
          },
          {
            personId: "hr-2",
            workEmail: "omar@northwind.example",
            hrStatus: "active",
            endDate: null,
            matchedUserId: null,
            vaultEmail: null,
            vaultDisplayName: null,
            vaultState: null,
            vaultRawState: null,
            standing: "active_no_vault_account",
            reason: "Active person has no matching 1Password account.",
            events: emptyEvents,
          },
          {
            personId: "hr-3",
            workEmail: "former-active@northwind.example",
            hrStatus: "leaver",
            endDate: "2026-11-20",
            matchedUserId: "OPUSER00000000000000000003",
            vaultEmail: "former-active@northwind.example",
            vaultDisplayName: "Alex Mercer",
            vaultState: "active",
            vaultRawState: null,
            standing: "leaver_active_after_grace",
            reason: "Leaver remains active past the 7-day grace period.",
            events: {
              signInCount: 2,
              mfaSignInCount: 1,
              failedMfaSignInCount: 1,
              lastSignInAt: "2026-12-02T11:00:00Z",
              lastMfaSignInAt: "2026-11-25T09:00:00Z",
              mfaEventCount: 0,
              lastMfaEventAction: null,
              lastMfaEventAt: null,
            },
          },
          {
            personId: "hr-4",
            workEmail: "former-suspended@northwind.example",
            hrStatus: "leaver",
            endDate: "2026-11-10",
            matchedUserId: "OPUSER00000000000000000004",
            vaultEmail: "former-suspended@northwind.example",
            vaultDisplayName: "Nora Lin",
            vaultState: "suspended",
            vaultRawState: null,
            standing: "leaver_suspended",
            reason: "Leaver account is suspended in 1Password.",
            events: emptyEvents,
          },
          {
            personId: "hr-5",
            workEmail: "recent-leaver@northwind.example",
            hrStatus: "leaver",
            endDate: "2026-12-06",
            matchedUserId: "OPUSER00000000000000000005",
            vaultEmail: "recent-leaver@northwind.example",
            vaultDisplayName: "Devon Brooks",
            vaultState: "active",
            vaultRawState: null,
            standing: "leaver_within_grace",
            reason: "Leaver is within the 7-day grace period.",
            events: emptyEvents,
          },
        ],
        unmatchedAccounts: [
          {
            userId: "OPUSER00000000000000000099",
            email: "breakglass@northwind.example",
            displayName: "Break-glass Admin",
            state: "active",
            rawState: null,
            createTime: "2024-01-15T10:30:00Z",
            events: {
              signInCount: 1,
              mfaSignInCount: 1,
              failedMfaSignInCount: 0,
              lastSignInAt: "2026-12-01T10:00:00Z",
              lastMfaSignInAt: "2026-12-01T10:00:00Z",
              mfaEventCount: 0,
              lastMfaEventAction: null,
              lastMfaEventAt: null,
            },
          },
        ],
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

test("shows the unconfigured state with both required scopes, plan requirement, SCIM note, and never asks for credentials", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({ configured: false, accountId: null, baseUrl: null, health: "not_configured" }),
  }));

  await page.goto("/onepassword");
  await expect(page.getByRole("heading", { name: "1Password", level: 1 })).toBeVisible();
  const group = page.getByRole("group", { name: "1Password", exact: true });
  await expectNotSetUp(group, { isOperator: true });
  await expect(group).toContainText(/Business or Enterprise/i);

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("users.view");
  await expect(accessRegion).toContainText("audit-events.view");
  await expect(accessRegion).toContainText(/SCIM/i);
  await expect(accessRegion).toContainText(/Business or Enterprise/i);
  await expect(accessRegion).toContainText(/vault item/i);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expectAccessible(page);
});

test("renders tests, enrolled/missing/leaver workforce results, unmatched accounts, 120-day event metadata, and scope status", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, [{
    ruleId: "onepassword-enrolment-and-leavers",
    title: "1Password workforce enrolment and leaver suspension",
    provider: "onepassword",
    version: "onepassword-enrolment-and-leavers@1",
    permissions: ["users.view", "audit-events.view"],
    resourceScope: "HR people roster matched against 1Password users and 120-day audit events.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Enrol active people and suspend leavers past the grace period.",
    versions: [{
      version: "onepassword-enrolment-and-leavers@1",
      checks: "-",
      passesWhen: "-",
      failsWhen: "-",
      insufficientWhen: "-",
    }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: defaultAccountId,
      targetName: "1Password (1Password.com (US))",
      result: "passed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-07T09:00:00Z",
      checkId: "chk-1p-older",
    }],
  }]);
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection() }));

  await page.goto("/onepassword");
  await expect(page.getByRole("heading", { name: "1Password", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  // Connection facts follow DESIGN.md pattern 18 order with Account ID last.
  const connectionFacts = page.getByRole("region", { name: "Connection" });
  await expect(connectionFacts).toContainText("1Password.com (US)");
  await expect(connectionFacts).toContainText(defaultAccountId);

  // Tests region uses the fresher run checkId rather than the stale catalog checkId.
  const testsTable = page.getByRole("table", { name: "1Password tests" });
  await expect(testsTable.getByRole("link", { name: "1Password workforce enrolment and leaver suspension" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-enrolment-and-leavers");
  await expect(testsTable.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-1p-latest");
  await expect(testsTable.locator('[data-status-form="badge"]')).toHaveCount(1);

  // Workforce region shows enrolled, missing vault, active past grace, suspended, within grace, and unmatched accounts.
  const workforceRegion = page.getByRole("region", { name: "Workforce enrolment and leavers" });
  await expect(workforceRegion.getByRole("link", { name: "Test settings" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-enrolment-and-leavers");
  const peopleTable = page.getByRole("table", { name: "1Password workforce enrolment and leavers" });
  await expect(peopleTable).toContainText("wendy@northwind.example");
  await expect(peopleTable).toContainText("Enrolled");
  await expect(peopleTable).toContainText("18 sign-ins");
  await expect(peopleTable).toContainText("12 MFA");
  await expect(peopleTable).toContainText("omar@northwind.example");
  await expect(peopleTable).toContainText("No vault account");
  await expect(peopleTable).toContainText("former-active@northwind.example");
  await expect(peopleTable).toContainText("Active past grace");
  await expect(peopleTable).toContainText("former-suspended@northwind.example");
  await expect(peopleTable).toContainText("Suspended");
  await expect(peopleTable).toContainText("recent-leaver@northwind.example");
  await expect(peopleTable).toContainText("Within grace");

  const unmatchedTable = page.getByRole("table", { name: "Accounts with no HR roster match" });
  await expect(unmatchedTable).toContainText("Break-glass Admin");
  await expect(unmatchedTable).toContainText("breakglass@northwind.example");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("users.view");
  await expect(accessRegion).toContainText("audit-events.view");
  await expect(accessRegion.locator('[data-status-form="on"]')).toHaveCount(2);
  await expectAccessible(page);
});

test("starts a manual run with the signed-in member payload and handles 409, 404, and 500 errors", async ({ page }) => {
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

  await page.goto("/onepassword");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => requests).toEqual([{ workspaceId: "northwind", memberId: "priya-shah" }]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Conflict: run already in progress.
  state = baseConnection({ running: false });
  await page.reload();
  nextStatus = 409;
  nextError = "onepassword_run_in_progress";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/already in progress/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Conflict: connector disconnected.
  nextStatus = 409;
  nextError = "connector_disconnected";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/disconnected/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Conflict: collection paused on a restored installation refreshes state without Retry.
  const readsBeforePaused = connectionReads;
  nextStatus = 409;
  nextError = "collection_paused";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforePaused);
  await expect(notifications(page)).toContainText(/paused/i);
  await expect(notifications(page)).not.toContainText("collection_paused");
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Not found: connector no longer configured.
  nextStatus = 404;
  nextError = "not_found";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/not configured/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await dismissToasts(page);

  // Transient server error offers Retry.
  nextStatus = 500;
  nextError = "internal";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toBeVisible();
});

test("enables, edits, disables, and validates the recurring schedule", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = baseConnection();
  const payloads: unknown[] = [];
  let failCode: string | null = null;

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(schedulePath, (route) => {
    const body = route.request().postDataJSON() as {
      workspaceId: string;
      memberId: string;
      intervalHours: number;
      enabled: boolean;
    };
    payloads.push(body);
    if (failCode) {
      const code = failCode;
      failCode = null;
      return route.fulfill({ status: code === "connector_disconnected" ? 409 : 400, json: { error: code } });
    }
    state = baseConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-09T09:00:00Z" : null,
    });
    return route.fulfill({ json: state });
  });

  await page.goto("/onepassword");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();

  // Server 400 keeps dialog open with error feedback.
  failCode = "invalid_schedule_interval";
  await dialog.getByRole("textbox").fill("12");
  await dialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(/1 to 168/i);

  // Valid save succeeds and updates header actions.
  await dialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(dialog).toBeHidden();
  expect(payloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 12,
    enabled: true,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  // Disable schedule via action menu.
  await page.getByRole("button", { name: "1Password connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect.poll(() => payloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 12,
    enabled: false,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
});

test("disconnects through confirmation dialog and reconnects via connector inventory", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = completedConnection();
  const called: string[] = [];

  const inventoryConnector = (disconnected: boolean) => ({
    provider: "onepassword",
    collection: disconnected ? "disconnected" : "connected",
    health: disconnected ? "disconnected" : "healthy",
    healthReason: null,
    resources: [defaultAccountId],
    secretReference: { source: "file", reference: "/run/secrets/onepassword_client_secret" },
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
  await page.route(disconnectPath, (route) => {
    called.push("disconnect");
    state = completedConnection({ disconnected: true, nextRunAt: null });
    return route.fulfill({ json: { access: operator, connector: inventoryConnector(true) } });
  });
  await page.route(reconnectPath, (route) => {
    called.push("reconnect");
    state = completedConnection({ disconnected: false });
    return route.fulfill({ json: { access: operator, connector: inventoryConnector(false) } });
  });

  await page.goto("/onepassword");
  await page.getByRole("button", { name: "1Password connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect 1Password?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(called).toEqual(["disconnect"]);
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await page.getByRole("button", { name: "1Password connection actions" }).click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => called).toEqual(["disconnect", "reconnect"]);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
});

test("surfaces SCIM unsupported, missing scope, missing/incomplete roster, unset grace period, and load errors", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let state: OnepasswordConnection | null = null;
  let loadStatus = 500;
  await page.route(connectionPath, (route) => {
    if (loadStatus !== 200 || !state) return route.fulfill({ status: loadStatus, json: { error: "internal" } });
    return route.fulfill({ json: state });
  });

  // Initial load error with Retry -> secret_unreadable notice.
  await page.goto("/onepassword");
  await expect(page.getByRole("alert")).toBeVisible();
  loadStatus = 200;
  state = completedConnection({
    health: "revoked",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: "secret_unreadable",
    },
  });
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("alert")).toContainText("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE");

  // SCIM automated provisioning unsupported: banner names SCIM and Users API; does not claim 0 of 0 evaluated.
  state = completedConnection({
    health: "degraded",
    scopes: [
      { ...defaultScopes[0]!, granted: null },
      { ...defaultScopes[1]!, granted: true },
    ],
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        scimUnsupported: true,
        activePeople: 0,
        activeEnrolled: 0,
        leaversTotal: 0,
        leaversSatisfied: 0,
        people: [],
        unmatchedAccounts: [],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("alert")).toContainText(/SCIM/i);
  const workforceRegion = page.getByRole("region", { name: "Workforce enrolment and leavers" });
  await expect(workforceRegion.locator("dl dt", { hasText: /^Active enrolled$/ })).toHaveCount(0);
  await expect(workforceRegion).toContainText(/SCIM/i);

  // Revoked credentials take precedence over rate_limit / pagination_gap / source_unavailable
  // (e.g., 429 on users() combined with empty-body 403 auth failure on audit_events()).
  state = completedConnection({
    health: "revoked",
    scopes: defaultScopes.map((scope) => ({ ...scope, granted: null })),
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["rate_limit", "source_unavailable"],
        scimUnsupported: false,
        people: [],
        unmatchedAccounts: [],
      },
    },
  });
  await page.reload();
  const revokedAlert = page.getByRole("alert");
  await expect(revokedAlert).toContainText(/refused|credentials/i);
  await expect(revokedAlert).toContainText("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE");
  await expect(revokedAlert).not.toContainText(/rate-limit/i);
  await expect(workforceRegion).toContainText(/credentials/i);
  await expect(workforceRegion).not.toContainText(/rate-limit/i);

  // Refused audit-events.view scope.
  state = completedConnection({
    health: "degraded",
    scopes: [
      { ...defaultScopes[0]!, granted: true },
      { ...defaultScopes[1]!, granted: false },
    ],
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        scimUnsupported: false,
        people: [],
        unmatchedAccounts: [],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("alert")).toContainText("audit-events.view");

  // Missing HR people roster links to Connectors.
  state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        rosterSource: null,
        rosterComplete: false,
        scimUnsupported: false,
        activePeople: 0,
        activeEnrolled: 0,
        leaversTotal: 0,
        leaversSatisfied: 0,
        people: [],
        unmatchedAccounts: [],
      },
    },
  });
  await page.reload();
  const missingRosterBanner = pageMainStatuses(page).first();
  await expect(missingRosterBanner).toContainText(/HR people roster/i);
  await expect(missingRosterBanner.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");

  // Incomplete HR people roster names the roster source and links to Connectors.
  state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        rosterSource: "Rippling",
        rosterComplete: false,
        scimUnsupported: false,
        activePeople: 0,
        activeEnrolled: 0,
        leaversTotal: 0,
        leaversSatisfied: 0,
        people: [],
        unmatchedAccounts: [],
      },
    },
  });
  await page.reload();
  const incompleteRosterBanner = pageMainStatuses(page).first();
  await expect(incompleteRosterBanner).toContainText(/Rippling/i);
  await expect(incompleteRosterBanner).toContainText(/incomplete/i);
  await expect(incompleteRosterBanner.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");

  // Unset leaver grace period links to test settings and keeps the workforce table visible.
  state = completedConnection({
    parameters: { leaverGraceDays: null },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["leaverGraceDays"],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("link", { name: "the test's Settings page" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-enrolment-and-leavers");
  await expect(page.getByRole("table", { name: "1Password tests" })).toContainText(/Leaver grace period/i);
  await expect(page.getByRole("table", { name: "1Password workforce enrolment and leavers" }))
    .toContainText("wendy@northwind.example");
});

test("enforces 401 session expiry, 403 refusal, and hides the page from non-operator roles", async ({ page }) => {
  // 403 on the connection endpoint shows unavailable banner.
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.goto("/onepassword");
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);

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
  await page.goto("/onepassword");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // Reviewer, tester, and participant never fetch the 1Password endpoint.
  for (const role of [reviewer, tester, participant]) {
    let reads = 0;
    await page.unroute("**/api/session");
    await mockSession(page, role);
    await page.unroute(connectionPath);
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/onepassword");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    expect(reads).toBe(0);
  }
});
