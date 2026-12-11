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
    parameters: { leaverGraceDays: 7, approvedUnmatchedAccounts: [] },
    mfaParameters: { ssoEnforced: false },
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
        unmatchedActiveApproved: 0,
        unmatchedActiveUnapproved: 1,
        unmatchedWaitingApproval: 0,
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
            standing: "unapproved_active",
            reason: "ACTIVE 1Password account has no HR roster match and is not listed in Approved unmatched accounts.",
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
      mfaCheckId: "chk-1p-mfa-latest",
      mfaAssessment: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        scimUnsupported: false,
        lookbackDays: 120,
        eventsScanned: 42,
        mfaEventsTotal: 6,
        accountMfaDisabledEvents: 0,
        unattributedUserMfaDisableEvents: 0,
        activeAccounts: 3,
        suspendedAccounts: 1,
        activeClean: 1,
        activeReenrolled: 1,
        activeMfaDisabled: 1,
        undecided: 0,
        accounts: [
          {
            userId: "OPUSER00000000000000000003",
            email: "former-active@northwind.example",
            displayName: "Alex Mercer",
            state: "active",
            rawState: null,
            standing: "mfa_disabled",
            reason: "ACTIVE account had user.mfa.disable with no later user.mfa.create in the last 120 days.",
            mfaDisableCount: 1,
            lastMfaDisableAt: "2026-12-02T10:00:00Z",
            mfaCreateCount: 0,
            lastMfaCreateAt: null,
            accountMfaDisableApplied: false,
          },
          {
            userId: "OPUSER00000000000000000001",
            email: "wendy@northwind.example",
            displayName: "Wendy Appleseed",
            state: "active",
            rawState: null,
            standing: "reenrolled",
            reason: "ACTIVE account had user.mfa.disable followed by a later user.mfa.create.",
            mfaDisableCount: 1,
            lastMfaDisableAt: "2026-09-30T10:00:00Z",
            mfaCreateCount: 1,
            lastMfaCreateAt: "2026-10-01T10:00:00Z",
            accountMfaDisableApplied: false,
          },
          {
            userId: "OPUSER00000000000000000004",
            email: "former-suspended@northwind.example",
            displayName: "Nora Lin",
            state: "suspended",
            rawState: null,
            standing: "inactive_suspended",
            reason: "Account is SUSPENDED and out of scope for active-account MFA failure.",
            mfaDisableCount: 0,
            lastMfaDisableAt: null,
            mfaCreateCount: 0,
            lastMfaCreateAt: null,
            accountMfaDisableApplied: false,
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

test("shows the unconfigured state with both required scopes and never asks for credentials", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({ configured: false, accountId: null, baseUrl: null, health: "not_configured" }),
  }));

  await page.goto("/onepassword");
  await expect(page.getByRole("heading", { name: "1Password", level: 1 })).toBeVisible();
  const group = page.getByRole("group", { name: "1Password", exact: true });
  await expectNotSetUp(group, { isOperator: true });

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("users.view");
  await expect(accessRegion).toContainText("audit-events.view");
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expectAccessible(page);
});

test("renders tests, workforce and unresolved rows, MFA-disable events, unmatched accounts, and scope status", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, [
    {
      ruleId: "onepassword-enrolment-and-leavers",
      title: "1Password workforce enrolment and leaver suspension",
      provider: "onepassword",
      version: "onepassword-enrolment-and-leavers@2",
      permissions: ["users.view", "audit-events.view"],
      resourceScope: "HR people roster matched against 1Password users and 120-day audit events.",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [],
      howToFix: "Enrol active people, suspend leavers past grace, and approve unmatched accounts.",
      versions: [{
        version: "onepassword-enrolment-and-leavers@2",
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
    },
    {
      ruleId: "onepassword-mfa-not-disabled",
      title: "1Password active accounts have no unremediated MFA disable events",
      provider: "onepassword",
      version: "onepassword-mfa-not-disabled@1",
      permissions: ["users.view", "audit-events.view"],
      resourceScope: "Active 1Password accounts and 120-day MFA audit events.",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [],
      howToFix: "Re-enrol MFA or confirm Unlock with SSO is enforced.",
      versions: [{
        version: "onepassword-mfa-not-disabled@1",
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
        checkId: "chk-1p-mfa-older",
      }],
    },
  ]);

  const base = completedConnection();
  let state: OnepasswordConnection = {
    ...base,
    latestRun: {
      ...base.latestRun!,
      assessment: {
        ...base.latestRun!.assessment,
        accountMfaDisabledEvents: 2,
        activePeople: 4,
        activeEnrolled: 1,
        activeMissingOrSuspended: 1,
        leaversTotal: 3,
        leaversSatisfied: 1,
        leaversActivePastGrace: 1,
        leaversWithinGrace: 1,
        undecided: 3,
        people: [
          ...base.latestRun!.assessment.people,
          {
            personId: "hr-6",
            workEmail: "alice@northwind.example",
            hrStatus: "active",
            endDate: null,
            matchedUserId: null,
            vaultEmail: null,
            vaultDisplayName: null,
            vaultState: null,
            vaultRawState: null,
            standing: "ambiguous",
            reason: "Multiple 1Password users share this work email, so enrolment is ambiguous.",
            events: emptyEvents,
          },
          {
            personId: "hr-7",
            workEmail: null,
            hrStatus: "active",
            endDate: null,
            matchedUserId: null,
            vaultEmail: null,
            vaultDisplayName: null,
            vaultState: null,
            vaultRawState: null,
            standing: "no_work_email",
            reason: "Active person has no work email on the HR roster to match against 1Password.",
            events: emptyEvents,
          },
          {
            personId: "hr-8",
            workEmail: "contractor@northwind.example",
            hrStatus: "other",
            endDate: null,
            matchedUserId: null,
            vaultEmail: null,
            vaultDisplayName: null,
            vaultState: null,
            vaultRawState: null,
            standing: "roster_status_unknown",
            reason: "HR roster status 'contractor' is not mapped to active, leaver, or not started.",
            events: emptyEvents,
          },
        ],
      },
      mfaAssessment: {
        ...base.latestRun!.mfaAssessment!,
        accountMfaDisabledEvents: 2,
      },
    },
  };
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/onepassword");
  await expect(page.getByRole("heading", { name: "1Password", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  // Connection facts follow DESIGN.md pattern 18 order with truncated Account ID and copy control.
  const connectionFacts = page.getByRole("region", { name: "Connection" });
  await expect(connectionFacts).toContainText("1Password.com (US)");
  await expect(connectionFacts).toContainText("WX52YX…WKXI");
  await expect(connectionFacts.getByRole("button", { name: "Copy account ID" })).toBeVisible();

  // Tests region uses the fresher run checkIds for both rules and shows summaries beside Failed.
  const testsTable = page.getByRole("table", { name: "1Password tests" });
  const enrolmentRow = testsTable.getByRole("row").filter({ hasText: "1Password workforce enrolment and leaver suspension" });
  await expect(enrolmentRow.getByRole("link", { name: "1Password workforce enrolment and leaver suspension" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-enrolment-and-leavers");
  await expect(enrolmentRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-1p-latest");
  await expect(enrolmentRow).toContainText("Failed");
  await expect(enrolmentRow).not.toContainText("Insufficient evidence");
  await expect(enrolmentRow).toContainText("1 of 4 active enrolled");
  await expect(enrolmentRow).toContainText("1 of 3 leavers suspended or absent");
  await expect(enrolmentRow).toContainText("1 unapproved unmatched account");

  const mfaRow = testsTable.getByRole("row").filter({ hasText: "1Password active accounts have no unremediated MFA disable events" });
  await expect(mfaRow.getByRole("link", { name: "1Password active accounts have no unremediated MFA disable events" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-mfa-not-disabled");
  await expect(mfaRow.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-1p-mfa-latest");
  await expect(mfaRow).toContainText("Failed");
  await expect(mfaRow).toContainText("1 active account with unremediated MFA disable");

  // Workforce region shows facts, enrolled/missing/leaver/unresolved rows, MFA-disable events, and unmatched accounts.
  const workforceRegion = page.getByRole("region", { name: "Workforce enrollment and leavers" });
  await expect(workforceRegion.getByRole("link", { name: "Test settings" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-enrolment-and-leavers&tab=settings");
  const workforceFacts = workforceRegion.locator("dl");
  await expect(workforceFacts).toContainText("Leavers suspended or absent");
  await expect(workforceFacts).toContainText("1 of 3");
  await expect(workforceFacts).not.toContainText("Leavers checked");

  const peopleTable = page.getByRole("table", { name: "1Password workforce enrollment and leavers" });
  await expect(peopleTable).toContainText("wendy@northwind.example");
  await expect(peopleTable).toContainText("Enrolled");
  await expect(peopleTable).toContainText("18 sign-ins");
  await expect(peopleTable).toContainText("12 MFA");
  const missingVaultRow = peopleTable.getByRole("row").filter({ hasText: "omar@northwind.example" });
  await expect(missingVaultRow).toContainText("No vault account");
  await expect(peopleTable).toContainText("former-active@northwind.example");
  await expect(peopleTable).toContainText("Active past grace");
  await expect(peopleTable).toContainText("former-suspended@northwind.example");
  await expect(peopleTable).toContainText("Suspended");
  await expect(peopleTable).toContainText("recent-leaver@northwind.example");
  await expect(peopleTable).toContainText("Within grace");

  const ambiguousRow = peopleTable.getByRole("row").filter({ hasText: "alice@northwind.example" });
  await expect(ambiguousRow).toContainText("Match ambiguous");
  await expect(ambiguousRow).toContainText("Ambiguous match");
  await expect(ambiguousRow).not.toContainText("No vault account");

  const noEmailRow = peopleTable.getByRole("row").filter({ hasText: "hr-7" });
  await expect(noEmailRow).toContainText("Not matched (no work email)");
  await expect(noEmailRow).toContainText("No work email");
  await expect(noEmailRow).not.toContainText("No vault account");

  const unknownStatusRow = peopleTable.getByRole("row").filter({ hasText: "contractor@northwind.example" });
  await expect(unknownStatusRow).toContainText("Not checked (unknown HR status)");
  await expect(unknownStatusRow).toContainText("Roster status unknown");
  await expect(unknownStatusRow).not.toContainText("No vault account");

  const unmatchedTable = page.getByRole("table", { name: "Accounts with no HR roster match" });
  await expect(unmatchedTable).toContainText("Break-glass Admin");
  await expect(unmatchedTable).toContainText("breakglass@northwind.example");
  await expect(unmatchedTable).toContainText("Unapproved active");

  // MFA disable events region shows SSO fact, account-level disables, and per-account MFA status.
  const mfaRegion = page.getByRole("region", { name: "MFA disable events" });
  await expect(mfaRegion.getByRole("link", { name: "Test settings" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-mfa-not-disabled&tab=settings");
  await expect(mfaRegion.locator("dl")).toContainText("Not enforced");
  const mfaDisabledRegion = mfaRegion.getByRole("region", { name: "Account-wide MFA disabled" });
  await expect(mfaDisabledRegion).toBeVisible();
  await expect(mfaDisabledRegion).toContainText("2");
  await expect(mfaDisabledRegion).not.toContainText("account.mfa.disable");
  const mfaAccountsTable = page.getByRole("table", { name: "1Password active-account MFA events" });
  await expect(mfaAccountsTable).toContainText("Alex Mercer");
  await expect(mfaAccountsTable).toContainText("MFA disabled");
  await expect(mfaAccountsTable).toContainText("Wendy Appleseed");
  await expect(mfaAccountsTable).toContainText("Re-enrolled");
  await expect(mfaAccountsTable).toContainText("Nora Lin");
  await expect(mfaAccountsTable).toContainText("Suspended");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion.getByRole("listitem").filter({ hasText: "users.view" })).toContainText("Granted");
  await expect(accessRegion.getByRole("listitem").filter({ hasText: "audit-events.view" })).toContainText("Granted");
  await expectAccessible(page);

  // Account-wide MFA disabled sub-region is omitted when the count is zero.
  state = completedConnection();
  await page.reload();
  await expect(peopleTable).toBeVisible();
  await expect(page.getByRole("region", { name: "Account-wide MFA disabled" })).toHaveCount(0);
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

  // Edit active schedule via action menu; 409 connector_disconnected keeps dialog open with feedback.
  await page.getByRole("button", { name: "1Password connection actions" }).click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("textbox")).toHaveValue("12");
  failCode = "connector_disconnected";
  await dialog.getByRole("textbox").fill("6");
  await dialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(/disconnected/i);

  // Saving the edited interval succeeds and updates the schedule payload and facts strip.
  await dialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(dialog).toBeHidden();
  expect(payloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 6,
    enabled: true,
  });
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 6 hours");

  // Disable schedule via action menu.
  await page.getByRole("button", { name: "1Password connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect.poll(() => payloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 6,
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
  const workforceRegion = page.getByRole("region", { name: "Workforce enrollment and leavers" });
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
    parameters: { leaverGraceDays: null, approvedUnmatchedAccounts: [] },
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
    .toHaveAttribute("href", "/tests?rule=onepassword-enrolment-and-leavers&tab=settings");
  await expect(page.getByRole("table", { name: "1Password tests" })).toContainText(/Leaver grace period/i);
  await expect(page.getByRole("table", { name: "1Password workforce enrollment and leavers" }))
    .toContainText("wendy@northwind.example");

  // Malformed non-calendar endDate fails strict transport decoding and renders the error banner with Retry.
  const malformedBase = completedConnection();
  state = {
    ...malformedBase,
    latestRun: {
      ...malformedBase.latestRun!,
      assessment: {
        ...malformedBase.latestRun!.assessment,
        people: malformedBase.latestRun!.assessment.people.map((person, index) => (
          index === 2 ? { ...person, endDate: "2026-02-30" } : person
        )),
      },
    },
  };
  await page.reload();
  await expect(page.getByRole("alert")).toContainText(/Could not load the 1Password connection/i);
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
});

test("handles unmatched approval states, SSO-enforced MFA not applicable, and unset SSO setting", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  // 1. Unset approvedUnmatchedAccounts -> warning banner links to enrolment settings, unmatched row shows Approval not set.
  let state = completedConnection({
    parameters: { leaverGraceDays: 7, approvedUnmatchedAccounts: null },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["approvedUnmatchedAccounts"],
        unmatchedActiveApproved: 0,
        unmatchedActiveUnapproved: 0,
        unmatchedWaitingApproval: 1,
        unmatchedAccounts: [{
          ...completedConnection().latestRun!.assessment.unmatchedAccounts[0]!,
          standing: "approval_not_set",
        }],
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/onepassword");
  await expect(page.getByRole("link", { name: "the test's Settings page" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-enrolment-and-leavers&tab=settings");
  await expect(page.getByRole("table", { name: "1Password tests" })).toContainText(/Approved unmatched accounts/i);
  await expect(page.getByRole("table", { name: "Accounts with no HR roster match" })).toContainText("Approval not set");
  await expect(page.getByRole("region", { name: "Workforce enrollment and leavers" }).locator("dl"))
    .toContainText("Not set");

  // 2. Approved unmatched account + SSO-enforced tenant -> Approved status and Not applicable MFA check.
  state = completedConnection({
    parameters: { leaverGraceDays: 7, approvedUnmatchedAccounts: ["breakglass@northwind.example"] },
    mfaParameters: { ssoEnforced: true },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "passed",
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "passed",
        activeMissingOrSuspended: 0,
        leaversActivePastGrace: 0,
        unmatchedActiveApproved: 1,
        unmatchedActiveUnapproved: 0,
        unmatchedAccounts: [{
          ...completedConnection().latestRun!.assessment.unmatchedAccounts[0]!,
          standing: "approved",
        }],
      },
      mfaAssessment: {
        ...completedConnection().latestRun!.mfaAssessment!,
        outcome: "not_applicable",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("table", { name: "Accounts with no HR roster match" })).toContainText("Approved");
  await expect(page.getByRole("region", { name: "Workforce enrollment and leavers" }).locator("dl"))
    .toContainText("1 account");
  const testsTable = page.getByRole("table", { name: "1Password tests" });
  const mfaRow = testsTable.getByRole("row").filter({ hasText: "1Password active accounts have no unremediated MFA disable events" });
  await expect(mfaRow).toContainText("Not applicable");
  await expect(mfaRow).toContainText("Unlock with SSO enforced");
  const mfaRegion = page.getByRole("region", { name: "MFA disable events" });
  await expect(mfaRegion.locator("dl")).toContainText("Enforced");
  await expect(mfaRegion.getByRole("table", { name: "1Password active-account MFA events" })).toHaveCount(0);
  await expectAccessible(page);

  // 3. Unset ssoEnforced -> warning banner links to MFA test settings and tests table names Unlock with SSO enforced.
  state = completedConnection({
    parameters: { leaverGraceDays: 7, approvedUnmatchedAccounts: ["breakglass@northwind.example"] },
    mfaParameters: { ssoEnforced: null },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "passed",
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "passed",
        missingParameters: [],
      },
      mfaAssessment: {
        ...completedConnection().latestRun!.mfaAssessment!,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["ssoEnforced"],
        accounts: completedConnection().latestRun!.mfaAssessment!.accounts.map((account) => (
          account.state === "active"
            ? { ...account, standing: "sso_setting_not_set" as const }
            : account
        )),
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("link", { name: "the MFA test's Settings page" }))
    .toHaveAttribute("href", "/tests?rule=onepassword-mfa-not-disabled&tab=settings");
  await expect(testsTable).toContainText(/Unlock with SSO enforced/i);
  await expect(mfaRegion.getByRole("table", { name: "1Password active-account MFA events" }))
    .toContainText("SSO setting not set");

  // 4. Unattributed MFA-disable event when all active accounts look clean -> Insufficient evidence
  //    never claims "3 of 3 active clean", and explains why the check is undecided.
  state = completedConnection({
    parameters: { leaverGraceDays: 7, approvedUnmatchedAccounts: ["breakglass@northwind.example"] },
    mfaParameters: { ssoEnforced: false },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "passed",
      mfaAssessment: {
        ...completedConnection().latestRun!.mfaAssessment!,
        outcome: "insufficient_evidence",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        unattributedUserMfaDisableEvents: 1,
        activeAccounts: 3,
        activeClean: 3,
        activeReenrolled: 0,
        activeMfaDisabled: 0,
        undecided: 1,
      },
    },
  });
  await page.reload();
  await expect(mfaRow).toContainText("Insufficient evidence");
  await expect(mfaRow).not.toContainText("3 of 3 active clean");
  await expect(mfaRow).toContainText(/1 unattributed/i);
  await expect(mfaRegion).toContainText(/left this check undecided/i);

  // 5. Unattributed MFA-disable event when SSO is enforced (not_applicable) or an active account
  //    already failed (failed) must NOT claim the event left the check undecided.
  state = completedConnection({
    parameters: { leaverGraceDays: 7, approvedUnmatchedAccounts: ["breakglass@northwind.example"] },
    mfaParameters: { ssoEnforced: true },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "passed",
      mfaAssessment: {
        ...completedConnection().latestRun!.mfaAssessment!,
        outcome: "not_applicable",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        unattributedUserMfaDisableEvents: 1,
      },
    },
  });
  await page.reload();
  await expect(mfaRow).toContainText("Not applicable");
  await expect(mfaRegion).not.toContainText(/left this check undecided/i);

  state = completedConnection({
    parameters: { leaverGraceDays: 7, approvedUnmatchedAccounts: ["breakglass@northwind.example"] },
    mfaParameters: { ssoEnforced: false },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "passed",
      mfaAssessment: {
        ...completedConnection().latestRun!.mfaAssessment!,
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        unattributedUserMfaDisableEvents: 1,
        activeMfaDisabled: 1,
        undecided: 1,
      },
    },
  });
  await page.reload();
  await expect(mfaRow).toContainText("Failed");
  await expect(mfaRegion).not.toContainText(/left this check undecided/i);
});

test("enforces 401 session expiry, 403 refusal, and hides the page from non-operator roles", async ({ page }) => {
  // 403 on the connection endpoint settles into the unavailable refusal state with no Retry or actions.
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  const refused = page.waitForResponse((response) =>
    response.url().includes("/api/connectors/onepassword") && response.status() === 403);
  await page.goto("/onepassword");
  await refused;
  await expect(page.getByRole("heading", { name: /unavailable/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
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
