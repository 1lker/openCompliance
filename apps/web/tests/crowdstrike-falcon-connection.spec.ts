import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { CrowdstrikeFalconConnection } from "../src/crowdstrike-falcon-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "elena-vargas", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/crowdstrike-falcon";
const runPath = "**/api/connectors/crowdstrike-falcon/runs";
const schedulePath = "**/api/connectors/crowdstrike-falcon/schedule";
const disconnectPath = "**/api/connectors/inventory/crowdstrike_falcon/disconnect";
const reconnectPath = "**/api/connectors/inventory/crowdstrike_falcon/reconnect";
const catalogPath = /\/api\/test-catalog(?:\?|$)/;

const defaultScopes: CrowdstrikeFalconConnection["scopes"] = [
  {
    scope: "Hosts: READ",
    purpose: "List every host in the Falcon tenant with its serial number, hostname, agent version and last_seen timestamp.",
    granted: null,
  },
];

function baseConnection(overrides: Partial<CrowdstrikeFalconConnection> = {}): CrowdstrikeFalconConnection {
  return {
    access: operator,
    configured: true,
    baseUrl: "https://api.crowdstrike.com",
    health: "configured",
    disconnected: false,
    schedule: null,
    nextRunAt: null,
    running: false,
    scopes: defaultScopes,
    parameters: {
      maxDaysSinceLastSeen: 7,
      maxComputersWithoutSerial: 0,
      excludedSerialNumbers: [],
    },
    latestRun: null,
    ...overrides,
  };
}

function completedConnection(overrides: Partial<CrowdstrikeFalconConnection> = {}): CrowdstrikeFalconConnection {
  return baseConnection({
    health: "verified",
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    scopes: [{ ...defaultScopes[0]!, granted: true }],
    latestRun: {
      trigger: "scheduled",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      outcome: "failed",
      failure: null,
      checkId: "chk-falcon-latest",
      assessment: {
        outcome: "failed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        rosterSource: "Microsoft Intune",
        rosterComplete: true,
        inScope: 3,
        covered: 1,
        stale: 1,
        unmatched: 1,
        undecided: 0,
        excluded: 1,
        withoutSerial: 0,
        computers: [
          {
            deviceId: "dev-1",
            serialNumber: "C02FALCON001",
            hostname: "laptop-eng-01.corp.northwind.example",
            platform: "macos",
            matchedFalconDeviceId: "aid-001",
            matchedBy: "serial",
            agentVersion: "7.18.18704.0",
            lastSeen: "2026-12-08T08:45:00Z",
            standing: "covered",
            reason: "Matched Falcon host aid-001 seen within 7 days.",
          },
          {
            deviceId: "dev-2",
            serialNumber: "C02FALCON002",
            hostname: "workstation-fin-02.corp.northwind.example",
            platform: "windows",
            matchedFalconDeviceId: "aid-002",
            matchedBy: "hostname",
            agentVersion: "7.16.18501.0",
            lastSeen: "2026-11-20T09:00:00Z",
            standing: "stale",
            reason: "Matched Falcon host last_seen is older than 7 days.",
          },
          {
            deviceId: "dev-3",
            serialNumber: "C02FALCON003",
            hostname: "linux-build-03.corp.northwind.example",
            platform: "linux",
            matchedFalconDeviceId: null,
            matchedBy: null,
            agentVersion: null,
            lastSeen: null,
            standing: "unmatched",
            reason: "No Falcon host matched serial number or hostname.",
          },
          {
            deviceId: "dev-4",
            serialNumber: "C02EXEMPT004",
            hostname: "kiosk-04",
            platform: "windows",
            matchedFalconDeviceId: null,
            matchedBy: null,
            agentVersion: null,
            lastSeen: null,
            standing: "excluded",
            reason: "Excluded by operator setting.",
          },
        ],
        unmatchedComputers: ["dev-3"],
        unmatchedHosts: [
          {
            deviceId: "aid-unmatched-99",
            serialNumber: "SN-UNTRACKED-99",
            hostname: "orphan-host-99.corp.northwind.example",
            platformName: "Linux",
            agentVersion: "7.18.18704.0",
            lastSeen: "2026-12-08T08:30:00Z",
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

test("shows the unconfigured state with required scope and never asks for credentials", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({ configured: false, baseUrl: null, health: "not_configured" }),
  }));

  await page.goto("/crowdstrike-falcon");
  await expect(page.getByRole("heading", { name: "CrowdStrike Falcon", level: 1 })).toBeVisible();
  await expectNotSetUp(page.getByRole("group", { name: "CrowdStrike Falcon", exact: true }), { isOperator: true });
  await expect(page.getByRole("region", { name: "Access" })).toContainText("Hosts: READ");
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expectAccessible(page);
});

test("renders tests, managed computer coverage, unmatched Falcon hosts, scope status, and links without credential inputs", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, [{
    ruleId: "crowdstrike-falcon-sensor-coverage",
    title: "CrowdStrike Falcon sensor coverage of managed computers",
    provider: "crowdstrike_falcon",
    version: "crowdstrike-falcon-sensor-coverage@1",
    permissions: ["Hosts: READ"],
    resourceScope: "Managed computers matched against CrowdStrike Falcon hosts.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Install the Falcon sensor.",
    versions: [{ version: "crowdstrike-falcon-sensor-coverage@1", checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: "https://api.crowdstrike.com",
      targetName: "CrowdStrike Falcon (us-1)",
      result: "passed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-07T09:00:00Z",
      checkId: "chk-falcon-older",
    }],
  }]);
  await page.route(connectionPath, (route) => route.fulfill({ json: completedConnection() }));

  await page.goto("/crowdstrike-falcon");
  await expect(page.getByRole("heading", { name: "CrowdStrike Falcon", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  // Tests region uses the fresher run checkId rather than a stale catalog checkId.
  const testsTable = page.getByRole("table", { name: "CrowdStrike Falcon tests" });
  await expect(testsTable.getByRole("link", { name: "CrowdStrike Falcon sensor coverage of managed computers" }))
    .toHaveAttribute("href", "/tests?rule=crowdstrike-falcon-sensor-coverage");
  await expect(testsTable.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-falcon-latest");
  await expect(testsTable.locator('[data-status-form="badge"]')).toHaveCount(1);

  // Managed computers region links to Test settings in its region header and lists in-scope & excluded computers.
  const computersRegion = page.getByRole("region", { name: "Managed computers" });
  await expect(computersRegion.getByRole("link", { name: "Test settings" }))
    .toHaveAttribute("href", "/tests?rule=crowdstrike-falcon-sensor-coverage");
  const computersTable = page.getByRole("table", { name: "CrowdStrike Falcon managed computers" });
  await expect(computersTable).toContainText("laptop-eng-01.corp.northwind.example");
  await expect(computersTable).toContainText("workstation-fin-02.corp.northwind.example");
  await expect(computersTable).toContainText("linux-build-03.corp.northwind.example");
  await expect(computersTable).toContainText("kiosk-04");

  const unmatchedTable = page.getByRole("table", { name: "Unmatched Falcon hosts" });
  await expect(unmatchedTable).toContainText("orphan-host-99.corp.northwind.example");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("Hosts: READ");
  await expect(accessRegion.locator('[data-status-form="on"]')).toHaveCount(1);
  await expectAccessible(page);
});

function pageMainStatuses(page: Page) {
  return page.getByRole("main").getByRole("status").filter({ hasText: /\S/ }).filter({ hasNotText: /^Loading / });
}

test("starts a manual run with the signed-in member payload and handles 409/404/500 errors", async ({ page }) => {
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

  await page.goto("/crowdstrike-falcon");
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => requests).toEqual([{ workspaceId: "northwind", memberId: "priya-shah" }]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Conflict: run already in progress.
  state = baseConnection({ running: false });
  await page.reload();
  nextStatus = 409;
  nextError = "crowdstrike_falcon_run_in_progress";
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

  await page.goto("/crowdstrike-falcon");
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
  await page.getByRole("button", { name: "CrowdStrike Falcon connection actions" }).click();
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
    provider: "crowdstrike_falcon",
    collection: disconnected ? "disconnected" : "connected",
    health: disconnected ? "disconnected" : "healthy",
    healthReason: null,
    resources: ["https://api.crowdstrike.com"],
    secretReference: { source: "file", reference: "/run/secrets/crowdstrike_falcon_client_secret" },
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

  await page.goto("/crowdstrike-falcon");
  await page.getByRole("button", { name: "CrowdStrike Falcon connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect CrowdStrike Falcon?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(called).toEqual(["disconnect"]);
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await page.getByRole("button", { name: "CrowdStrike Falcon connection actions" }).click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => called).toEqual(["disconnect", "reconnect"]);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
});

test("surfaces token failure, missing scope, missing roster, missing settings, and load errors", async ({ page }) => {
  await mockSession(page, operator);
  let catalogEntries: unknown[] = [];
  await page.route(catalogPath, (route) => route.fulfill({
    json: { access: operator, entries: catalogEntries, unknown: [] },
  }));

  let state: CrowdstrikeFalconConnection | null = null;
  let loadStatus = 500;
  await page.route(connectionPath, (route) => {
    if (loadStatus !== 200 || !state) return route.fulfill({ status: loadStatus, json: { error: "internal" } });
    return route.fulfill({ json: state });
  });

  // Initial load error with Retry.
  await page.goto("/crowdstrike-falcon");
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
  await expect(page.getByRole("alert")).toContainText("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE");

  // Refused Hosts: READ scope.
  state = completedConnection({
    health: "degraded",
    scopes: [{ ...defaultScopes[0]!, granted: false }],
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("alert")).toContainText("Hosts: READ");

  // Missing device roster with real API shape (health: verified, failure: null, coverageReasons: ["source_unavailable"]).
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
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.reload();
  const missingRosterBanner = pageMainStatuses(page).first();
  await expect(missingRosterBanner).toContainText(/device roster/i);
  await expect(missingRosterBanner.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");
  const missingRosterText = (await missingRosterBanner.innerText()).trim();

  // Incomplete device roster with real API shape names the roster provider and links to Connectors.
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
        rosterSource: "Microsoft Intune",
        rosterComplete: false,
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.reload();
  const incompleteRosterBanner = pageMainStatuses(page).first();
  await expect(incompleteRosterBanner).toContainText(/Microsoft Intune/i);
  await expect(incompleteRosterBanner).toContainText(/incomplete/i);
  await expect(incompleteRosterBanner.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");
  const incompleteRosterText = (await incompleteRosterBanner.innerText()).trim();

  // Revoked credentials on the hosts endpoint (HTTP 401 -> health: revoked, failure: null, coverageReasons: ["source_unavailable"]).
  state = completedConnection({
    health: "revoked",
    scopes: [{ ...defaultScopes[0]!, granted: null }],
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
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.reload();
  const revokedAlert = page.getByRole("main").getByRole("alert").filter({ hasText: /\S/ }).first();
  await expect(revokedAlert).toContainText("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE");
  const revokedText = (await revokedAlert.innerText()).trim();

  // Degraded Falcon host-read failure (5xx / invalid response) falls back to the Falcon hosts notice, not missing roster.
  state = completedConnection({
    health: "degraded",
    scopes: [{ ...defaultScopes[0]!, granted: null }],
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
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.reload();
  const degradedHostsBanner = pageMainStatuses(page).first();
  await expect(degradedHostsBanner).toContainText(/hosts/i);
  await expect(degradedHostsBanner.getByRole("link", { name: "Connectors" })).toHaveCount(0);
  const degradedHostsText = (await degradedHostsBanner.innerText()).trim();

  expect(new Set([missingRosterText, incompleteRosterText, revokedText, degradedHostsText]).size).toBe(4);

  // Missing operator settings links to test settings, names unset settings on both run-backed
  // and catalog-backed rows, and keeps the Managed computers table visible.
  catalogEntries = [{
    ruleId: "crowdstrike-falcon-policy-check",
    title: "CrowdStrike Falcon sensor policy",
    provider: "crowdstrike_falcon",
    version: "crowdstrike-falcon-policy-check@1",
    permissions: ["Hosts: READ"],
    resourceScope: "Connected CrowdStrike Falcon tenant.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Configure the approved Falcon sensor policy.",
    versions: [{
      version: "crowdstrike-falcon-policy-check@1",
      checks: "CrowdStrike Falcon sensor policy",
      passesWhen: "Policy matches approved configuration.",
      failsWhen: "Policy deviates.",
      insufficientWhen: "Approved Falcon policy is not set.",
    }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: "https://api.crowdstrike.com",
      targetName: "CrowdStrike Falcon (us-1)",
      result: "insufficient_evidence",
      ruleVersion: "crowdstrike-falcon-policy-check@1",
      versionKnown: true,
      checkId: "chk-falcon-policy",
      checkedAt: "2026-12-08T09:00:00Z",
      coverage: "partial",
      coverageReasons: ["setting_not_set"],
      unsetSettings: ["Approved Falcon policy"],
      runReason: null,
      lastCompleteRunAt: null,
    }],
  }];
  state = completedConnection({
    parameters: { maxDaysSinceLastSeen: null, maxComputersWithoutSerial: null, excludedSerialNumbers: null },
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["maxDaysSinceLastSeen", "maxComputersWithoutSerial"],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("link", { name: "the test's Settings page" }))
    .toHaveAttribute("href", "/tests?rule=crowdstrike-falcon-sensor-coverage");
  const testsTable = page.getByRole("table", { name: "CrowdStrike Falcon tests" });
  const sensorRow = testsTable.getByRole("row").filter({
    hasText: "CrowdStrike Falcon sensor coverage of managed computers",
  });
  await expect(sensorRow).toContainText("1 of 3 covered");
  await expect(sensorRow).toContainText(
    "Last-seen window and Computers without a serial number allowed are not set",
  );
  const catalogRow = testsTable.getByRole("row").filter({ hasText: "CrowdStrike Falcon sensor policy" });
  await expect(catalogRow).toContainText("Approved Falcon policy is not set");
  const computersTable = page.getByRole("table", { name: "CrowdStrike Falcon managed computers" });
  await expect(computersTable).toBeVisible();
  await expect(computersTable).toContainText("laptop-eng-01.corp.northwind.example");
  await expect(page.locator('[aria-label="Sensor coverage parameters"]')).toContainText("1 of 3");
});

test("does not claim zero computers in scope when a run with failure: null did not complete", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let state = completedConnection({
    health: "degraded",
    scopes: [{ ...defaultScopes[0]!, granted: false }],
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        rosterSource: "Microsoft Intune",
        rosterComplete: true,
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/crowdstrike-falcon");
  const computersRegion = page.getByRole("region", { name: "Managed computers" });
  await expect(computersRegion).toBeVisible();
  await expect(computersRegion.locator("dl dt", { hasText: /^Covered$/ })).toHaveCount(0);
  await expect(computersRegion).not.toContainText(/0 of 0|no managed computers in scope/i);
  await expect(computersRegion).toContainText(/evaluated/i);

  // Incomplete device roster also withholds Covered and explains computers were not evaluated.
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
        rosterSource: "Microsoft Intune",
        rosterComplete: false,
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.reload();
  await expect(computersRegion.locator("dl dt", { hasText: /^Covered$/ })).toHaveCount(0);
  await expect(computersRegion).toContainText(/Microsoft Intune.*incomplete/i);
  await expect(computersRegion).not.toContainText(/0 of 0|no managed computers in scope/i);
  await expect(computersRegion).toContainText(/evaluated/i);

  // Completed run with zero in-scope computers DOES show Covered and zero in scope.
  state = completedConnection({
    health: "verified",
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "complete",
        coverageReasons: [],
        rosterSource: "Microsoft Intune",
        rosterComplete: true,
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.reload();
  await expect(computersRegion.locator("dl dt", { hasText: /^Covered$/ })).toHaveCount(1);
  await expect(computersRegion).toContainText("0 of 0");
  await expect(computersRegion).toContainText(/in scope/i);
});

test("enforces 401 session expiry, 403 refusal, and hides the page from non-operator roles", async ({ page }) => {
  // 403 on the connection endpoint shows unavailable banner.
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.goto("/crowdstrike-falcon");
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
  await page.goto("/crowdstrike-falcon");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();

  // Reviewer, tester, and participant never fetch the Falcon endpoint.
  for (const role of [reviewer, tester, participant]) {
    let reads = 0;
    await page.unroute("**/api/session");
    await mockSession(page, role);
    await page.unroute(connectionPath);
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/crowdstrike-falcon");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    expect(reads).toBe(0);
  }
});

test("scopes managed-computer errors and roster notices to Hosts: READ and lists all six shipped tests", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, []);

  const multiScopes = (
    overrides: Partial<Record<string, boolean | null>> = {},
  ): CrowdstrikeFalconConnection["scopes"] => {
    const granted = (scope: string, fallback: boolean | null): boolean | null => {
      const value = overrides[scope];
      return value === undefined ? fallback : value;
    };
    return [
      { scope: "Hosts: READ", purpose: "List every host in the Falcon tenant.", granted: granted("Hosts: READ", true) },
      { scope: "Alerts: READ", purpose: "Query non-closed Falcon alerts.", granted: granted("Alerts: READ", true) },
      { scope: "Assets: READ", purpose: "List Falcon Discover host discovery entities.", granted: granted("Assets: READ", true) },
      {
        scope: "Network scanning: READ",
        purpose: "Optional scope to read Falcon Network Scan configurations and runs.",
        granted: granted("Network scanning: READ", null),
      },
      {
        scope: "Sensor update policies: READ",
        purpose: "Read Falcon sensor update policies.",
        granted: granted("Sensor update policies: READ", true),
      },
      {
        scope: "Vulnerabilities: READ",
        purpose: "List Falcon Spotlight vulnerability evaluations.",
        granted: granted("Vulnerabilities: READ", true),
      },
    ];
  };

  // (a) Hosts: READ granted + secondary scope (Vulnerabilities: READ) refused + missing device roster:
  // Managed computers explains the missing roster rather than blaming a refused host-listing scope,
  // and the empty catalog fallback still renders links for all six CrowdStrike Falcon rules.
  let state = completedConnection({
    health: "degraded",
    scopes: multiScopes({ "Vulnerabilities: READ": false }),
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
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  await page.goto("/crowdstrike-falcon");
  const computersRegion = page.getByRole("region", { name: "Managed computers" });
  await expect(computersRegion.locator("dl dt", { hasText: /^Covered$/ })).toHaveCount(0);
  await expect(computersRegion).toContainText(/no device roster/i);
  await expect(computersRegion).not.toContainText(/refused.*scope/i);
  await expect(page.getByRole("main").getByRole("alert").first()).toContainText("Vulnerabilities: READ");

  // (c) Empty catalog fallback lists all six CrowdStrike Falcon rule links.
  const testsTable = page.getByRole("table", { name: "CrowdStrike Falcon tests" });
  const expectedRuleIds = [
    "crowdstrike-falcon-sensor-coverage",
    "crowdstrike-falcon-alerts-triaged",
    "crowdstrike-falcon-discover-asset-discovery",
    "crowdstrike-falcon-edr-telemetry-coverage",
    "crowdstrike-falcon-sensor-uninstall-protection",
    "crowdstrike-falcon-spotlight-scanner-active",
  ];
  for (const ruleId of expectedRuleIds) {
    await expect(testsTable.locator(`a[href="/tests?rule=${ruleId}"]`)).toHaveCount(1);
  }

  // (b1) Hosts: READ granted + degraded health from a secondary endpoint error (coverageReasons: ["source_unavailable"])
  // + missing roster: top notice links to /connectors rather than claiming hosts could not be read completely.
  state = completedConnection({
    health: "degraded",
    scopes: multiScopes({ "Alerts: READ": null }),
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
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.reload();
  const missingRosterNotice = pageMainStatuses(page).first();
  await expect(missingRosterNotice.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");
  await expect(missingRosterNotice).not.toContainText(/hosts could not be read completely/i);
  await expect(computersRegion).toContainText(/no device roster/i);
  await expect(computersRegion).not.toContainText(/did not read.*hosts in full/i);

  // (b2) Hosts: READ granted + degraded health + incomplete roster (coverageReasons: []):
  // top notice links to /connectors and names the incomplete roster provider.
  state = completedConnection({
    health: "degraded",
    scopes: multiScopes({ "Alerts: READ": null }),
    latestRun: {
      ...completedConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: null,
      assessment: {
        ...completedConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: [],
        rosterSource: "Microsoft Intune",
        rosterComplete: false,
        inScope: 0,
        covered: 0,
        stale: 0,
        unmatched: 0,
        excluded: 0,
        computers: [],
        unmatchedComputers: [],
        unmatchedHosts: [],
      },
    },
  });
  await page.reload();
  const incompleteRosterNotice = pageMainStatuses(page).first();
  await expect(incompleteRosterNotice.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");
  await expect(incompleteRosterNotice).toContainText(/Microsoft Intune/i);
  await expect(computersRegion).toContainText(/Microsoft Intune.*incomplete/i);
});
