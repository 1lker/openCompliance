import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { setAppearance } from "./support/marks";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

type KandjiConnection = components["schemas"]["KandjiConnection"];
type KandjiRun = components["schemas"]["KandjiRun"];
type KandjiFileVaultComputerResult = components["schemas"]["KandjiFileVaultComputerResult"];
type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "amara-okafor", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/kandji";
const catalogPath = "**/api/test-catalog";
const finishedAt = "2026-12-09T09:00:00Z";
const apiHost = "northwind.api.kandji.io";

const defaultPermissions: KandjiConnection["permissions"] = [
  {
    permission: "Device information",
    purpose: "Read managed device inventory via GET /api/v1/prism/device_information.",
    granted: true,
  },
  {
    permission: "FileVault",
    purpose: "Read macOS FileVault encryption and escrow status via GET /api/v1/prism/filevault.",
    granted: true,
  },
];

const computersFixture: KandjiFileVaultComputerResult[] = [
  {
    deviceId: "dev-01",
    name: "Northwind-Mac-01",
    serialNumber: "C02KANDJI01",
    deviceFamily: "Mac",
    osVersion: "15.1",
    userEmail: "ana@northwind.example",
    blueprintId: "bp-prod",
    blueprintName: "Production Macs",
    filevaultEnabled: true,
    keyEscrowed: true,
    keyType: "Personal",
    lastCheckin: "2026-12-09T08:15:00Z",
    standing: "encrypted",
    outcome: "passed",
    reason: "FileVault enabled with recovery key escrowed.",
  },
  {
    deviceId: "dev-02",
    name: "Northwind-Mac-02",
    serialNumber: "C02KANDJI02",
    deviceFamily: "Mac",
    osVersion: "15.1",
    userEmail: "ben@northwind.example",
    blueprintId: "bp-prod",
    blueprintName: "Production Macs",
    filevaultEnabled: false,
    keyEscrowed: null,
    keyType: null,
    lastCheckin: "2026-12-09T08:10:00Z",
    standing: "not_encrypted",
    outcome: "failed",
    reason: "FileVault is off.",
  },
  {
    deviceId: "dev-03",
    name: "Northwind-Mac-03",
    serialNumber: "C02KANDJI03",
    deviceFamily: "Mac",
    osVersion: "15.0",
    userEmail: "cleo@northwind.example",
    blueprintId: "bp-prod",
    blueprintName: "Production Macs",
    filevaultEnabled: true,
    keyEscrowed: false,
    keyType: "Personal",
    lastCheckin: "2026-12-09T08:05:00Z",
    standing: "key_not_escrowed",
    outcome: "failed",
    reason: "FileVault recovery key is not escrowed.",
  },
  {
    deviceId: "dev-04",
    name: "Orphan-Mac-04",
    serialNumber: "C02ORPHAN04",
    deviceFamily: "Mac",
    osVersion: null,
    userEmail: null,
    blueprintId: null,
    blueprintName: null,
    filevaultEnabled: true,
    keyEscrowed: true,
    keyType: "Personal",
    lastCheckin: "2026-12-09T08:00:00Z",
    standing: "missing_from_roster",
    outcome: "failed",
    reason: "Device reported by Prism FileVault is absent from managed device_information roster.",
  },
  {
    deviceId: "dev-05",
    name: "NoSerial-Mac-05",
    serialNumber: null,
    deviceFamily: "Mac",
    osVersion: "14.7",
    userEmail: "dev@northwind.example",
    blueprintId: "bp-prod",
    blueprintName: "Production Macs",
    filevaultEnabled: true,
    keyEscrowed: true,
    keyType: "Personal",
    lastCheckin: "2026-12-09T08:00:00Z",
    standing: "missing_serial",
    outcome: "insufficient_evidence",
    reason: "Serial number is missing.",
  },
  {
    deviceId: "dev-06",
    name: "Lab-Mac-Excluded",
    serialNumber: "C02EXCLUD06",
    deviceFamily: "Mac",
    osVersion: "15.1",
    userEmail: "lab@northwind.example",
    blueprintId: "bp-lab",
    blueprintName: "Lab Macs",
    filevaultEnabled: false,
    keyEscrowed: false,
    keyType: null,
    lastCheckin: "2026-12-09T08:00:00Z",
    standing: "out_of_scope",
    outcome: null,
    reason: "Blueprint is excluded.",
  },
];

function makeRun(overrides: Partial<KandjiRun> = {}): KandjiRun {
  return {
    checkId: "kandji-filevault-01",
    startedAt: "2026-12-09T08:59:30Z",
    finishedAt,
    trigger: "manual",
    outcome: "failed",
    failure: null,
    filevault: {
      outcome: "failed",
      coverage: "complete",
      coverageReasons: [],
      missingParameters: [],
      inScope: 5,
      encrypted: 1,
      notEncrypted: 1,
      keyNotEscrowed: 1,
      missingEncryptionReport: 0,
      missingFromRoster: 1,
      undecided: 1,
      reason: "3 managed Macs failed FileVault checks and 1 is missing a serial number.",
      computers: computersFixture,
    },
    ...overrides,
  };
}

function makeConnection(overrides: Partial<KandjiConnection> = {}): KandjiConnection {
  return {
    access: operator,
    configured: true,
    apiHost,
    health: "verified",
    healthReason: null,
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-10T09:00:00Z",
    running: false,
    permissions: defaultPermissions.map((item) => ({ ...item })),
    parameters: {
      excludedBlueprintIds: ["bp-lab"],
      maxDaysSinceLastCheckin: 7,
    },
    latestRun: makeRun(),
    ...overrides,
  };
}

function makeCatalog(entries?: TestCatalogEntry[]): TestCatalog {
  return {
    access: operator,
    entries: entries ?? [{
      ruleId: "kandji.filevault-enabled",
      title: "FileVault disk encryption enabled on managed Macs",
      provider: "kandji",
      version: "kandji.filevault-enabled@1",
      permissions: ["Device information", "FileVault"],
      resourceScope: "Managed Macs in Kandji (Iru).",
      cadence: { kind: "scheduled", intervalHours: 24 },
      requirements: [],
      howToFix: "Enable FileVault on managed Macs.",
      versions: [{
        version: "kandji.filevault-enabled@1",
        checks: "Reads managed devices and FileVault status.",
        passesWhen: "All managed Macs are encrypted.",
        failsWhen: "Any managed Mac is not encrypted.",
        insufficientWhen: "Listings failed or check-in window is unset.",
      }],
      connectorHealth: "verified",
      state: "run",
      scopes: [{
        targetId: apiHost,
        targetName: apiHost,
        result: "failed",
        ruleVersion: "kandji.filevault-enabled@1",
        versionKnown: true,
        checkId: "kandji-filevault-01",
        checkedAt: finishedAt,
        coverage: "complete",
        coverageReasons: [],
        runReason: null,
        lastCompleteRunAt: finishedAt,
      }],
    }],
    unknown: [],
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
}

async function openActionsMenu(page: Page) {
  await page.getByRole("button", { name: "Kandji (Iru) connection actions" }).click();
}

test("shows not-set-up guidance with read-only permissions and without server env vars or HTTP status codes", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(connectionPath, (route) => route.fulfill({
    json: makeConnection({
      configured: false,
      apiHost: null,
      health: "not_configured",
      schedule: null,
      nextRunAt: null,
      permissions: defaultPermissions.map((p) => ({ ...p, granted: null })),
      parameters: { excludedBlueprintIds: [], maxDaysSinceLastCheckin: null },
      latestRun: null,
    }),
  }));

  await page.goto("/kandji");
  const group = page.getByRole("group", { name: "Kandji (Iru)", exact: true });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /Run (now|again)/ })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Server configuration" })).toHaveCount(0);
  await expect(page.getByText(/OPEN_COMPLIANCE_KANDJI_/)).toHaveCount(0);
  await expect(page.getByText(/HTTP 404/i)).toHaveCount(0);

  const access = page.getByRole("region", { name: "Access" });
  await expect(access).toContainText("Device information");
  await expect(access).toContainText("FileVault");

  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
});

test("renders connected facts, test row, managed Mac standings, and omits out-of-scope devices", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await setAppearance(page, "light");
  await page.route(connectionPath, (route) => route.fulfill({ json: makeConnection() }));
  await page.route(catalogPath, (route) => route.fulfill({ json: makeCatalog() }));

  await page.goto("/kandji");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText(apiHost);
  await expect(facts).toContainText("Every 24 hours");

  const testsRegion = page.getByRole("region", { name: "Tests" });
  await expect(testsRegion.locator('a[href="/tests?rule=kandji.filevault-enabled"]')).toBeVisible();
  await expect(testsRegion.locator('a[href="/evidence?check=kandji-filevault-01"]')).toBeVisible();
  await expect(testsRegion).toContainText("1 of 5 encrypted");

  const macsRegion = page.getByRole("region", { name: "Managed Macs" });
  await expect(macsRegion.locator('a[href="/tests?rule=kandji.filevault-enabled&tab=settings"]')).toBeVisible();
  await expect(macsRegion).toContainText("7 days");
  await expect(macsRegion).toContainText("bp-lab");
  await expect(macsRegion).toContainText("1 of 5");

  const table = macsRegion.getByRole("table", { name: "Kandji (Iru) FileVault computers" });
  await expect(table.getByRole("row")).toHaveCount(6);
  await expect(table).toContainText("Northwind-Mac-01");
  await expect(table).toContainText("Encrypted");
  await expect(table).toContainText("Northwind-Mac-02");
  await expect(table).toContainText("Not encrypted");
  await expect(table).toContainText("Northwind-Mac-03");
  await expect(table).toContainText("Key not escrowed");
  await expect(table).toContainText("Orphan-Mac-04");
  await expect(table).toContainText("Missing from roster");
  await expect(table).toContainText("NoSerial-Mac-05");
  await expect(table).toContainText("Missing serial");
  await expect(table).not.toContainText("Lab-Mac-Excluded");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion.getByRole("list", { name: "Kandji (Iru) permissions" }).getByRole("listitem")).toHaveCount(2);

  // Zero horizontal overflow at desktop and narrow viewports.
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);

  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
});

test("displays unreadable token, refused token, missing permission, and unset check-in window notices", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection({
    health: "degraded",
    healthReason: null,
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: "secret_unreadable",
      filevault: {
        ...makeRun().filevault,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        computers: [],
        inScope: 0,
        encrypted: 0,
      },
    }),
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(catalogPath, (route) => route.fulfill({ json: makeCatalog([]) }));

  await page.goto("/kandji");
  await expect(page.getByRole("alert")).toContainText("OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE");
  await expect(page.getByText("secret_unreadable")).toHaveCount(0);

  // Refused token (HTTP 401).
  state = makeConnection({
    health: "revoked",
    latestRun: makeRun({ outcome: "insufficient_evidence", failure: "token_refused" }),
  });
  await page.goto("/kandji");
  await expect(page.getByRole("alert")).toContainText(/refused the API token/i);
  await expect(page.getByText("token_refused")).toHaveCount(0);

  // Missing permission (HTTP 403).
  state = makeConnection({
    health: "degraded",
    permissions: [
      { ...defaultPermissions[0]!, granted: true },
      { ...defaultPermissions[1]!, granted: false },
    ],
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: null,
      filevault: {
        ...makeRun().filevault,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["missing_permission"],
      },
    }),
  });
  await page.goto("/kandji");
  await expect(page.getByRole("status").filter({ hasText: "FileVault" })).toBeVisible();
  await expect(page.getByRole("list", { name: "Kandji (Iru) permissions" }).getByRole("listitem").filter({ hasText: "FileVault" })).toContainText("Missing");

  // Unset required parameter (`maxDaysSinceLastCheckin`).
  state = makeConnection({
    health: "verified",
    parameters: { excludedBlueprintIds: [], maxDaysSinceLastCheckin: null },
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: null,
      filevault: {
        ...makeRun().filevault,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["maxDaysSinceLastCheckin"],
      },
    }),
  });
  await page.goto("/kandji");
  const settingBanner = page.getByRole("status").filter({ hasText: "Check-in age window not set" });
  await expect(settingBanner).toBeVisible();
  await expect(settingBanner.locator('a[href="/tests?rule=kandji.filevault-enabled&tab=settings"]')).toBeVisible();
});

test("omits 0 of 0 counts and empty-fleet copy when a run with failure null could not read managed Macs", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection({
    health: "degraded",
    healthReason: null,
    permissions: [
      { ...defaultPermissions[0]!, granted: false },
      { ...defaultPermissions[1]!, granted: true },
    ],
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: null,
      filevault: {
        ...makeRun().filevault,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
        missingParameters: [],
        inScope: 0,
        encrypted: 0,
        notEncrypted: 0,
        keyNotEscrowed: 0,
        missingEncryptionReport: 0,
        missingFromRoster: 0,
        undecided: 0,
        reason: "Kandji (Iru) denied Device information when reading managed Macs.",
        computers: [],
      },
    }),
  });
  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(catalogPath, (route) => route.fulfill({ json: makeCatalog([]) }));

  await page.goto("/kandji");
  const testsRegion = page.getByRole("region", { name: "Tests" });
  const macsRegion = page.getByRole("region", { name: "Managed Macs" });
  await expect(testsRegion).not.toContainText("0 of 0 encrypted");
  await expect(testsRegion).not.toContainText("0 of 0");
  await expect(macsRegion).toContainText("Kandji (Iru) denied Device information when reading managed Macs.");
  await expect(macsRegion).not.toContainText("0 of 0");
  await expect(macsRegion).not.toContainText("No managed Macs in scope in the latest run.");

  // Partial collection with empty coverageReasons and 0 devices must still be treated as unreadable (no vacuous every()).
  state = makeConnection({
    health: "degraded",
    healthReason: null,
    latestRun: makeRun({
      outcome: "insufficient_evidence",
      failure: null,
      filevault: {
        ...makeRun().filevault,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: [],
        missingParameters: [],
        inScope: 0,
        encrypted: 0,
        notEncrypted: 0,
        keyNotEscrowed: 0,
        missingEncryptionReport: 0,
        missingFromRoster: 0,
        undecided: 0,
        reason: "Kandji (Iru) FileVault collection did not complete.",
        computers: [],
      },
    }),
  });
  await page.goto("/kandji");
  await expect(testsRegion).not.toContainText("0 of 0 encrypted");
  await expect(macsRegion).toContainText("Kandji (Iru) FileVault collection did not complete.");
  await expect(macsRegion).not.toContainText("0 of 0");
  await expect(macsRegion).not.toContainText("No managed Macs in scope in the latest run.");
});

test("handles 500 initial load failure with Retry, 403 unavailable, and 401 sign-in expiry", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(catalogPath, (route) => route.fulfill({ json: makeCatalog() }));
  let status = 500;
  await page.route(connectionPath, (route) => {
    if (status === 500) return route.fulfill({ status: 500, json: { error: "internal" } });
    if (status === 403) return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    if (status === 401) return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    return route.fulfill({ json: makeConnection() });
  });

  await page.goto("/kandji");
  await expect(page.getByRole("alert").first()).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  status = 200;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();

  status = 403;
  await page.goto("/kandji");
  await expect(page.getByRole("heading", { name: /unavailable/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);

  status = 401;
  await page.goto("/kandji");
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("Run now returns 202 while running, polls until complete, and transitions to Run again", async ({ page }) => {
  const interval = 15_000;
  await page.clock.install();
  await mockSession(page, operator);

  let current = makeConnection({ latestRun: null, running: false, health: "configured" });
  let reads = 0;
  const posts: unknown[] = [];
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(catalogPath, (route) => route.fulfill({ json: makeCatalog([]) }));
  await page.route("**/api/connectors/kandji/runs", (route) => {
    expect(route.request().method()).toBe("POST");
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });

  await page.goto("/kandji");
  await expect(page.getByRole("button", { name: "Run now", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: "Run now", exact: true }).click();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
  await expect(page.getByRole("button", { name: "Run now", exact: true })).toBeDisabled();

  current = makeConnection({ running: false, latestRun: makeRun() });
  const beforePoll = reads;
  await page.clock.runFor(interval);
  await expect.poll(() => reads).toBeGreaterThan(beforePoll);
  await expect(page.getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  await expect(page.getByRole("region", { name: "Tests" })).toContainText("1 of 5 encrypted");
});

test("runs now, handles 409 conflicts, recovers from schedule errors, saves and disables schedule, and disconnects/reconnects", async ({ page }) => {
  await mockSession(page, operator);
  let state = makeConnection({ schedule: null, nextRunAt: null, latestRun: null });
  const calls: string[] = [];
  let runAttempts = 0;
  let scheduleAttempts = 0;

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));
  await page.route(catalogPath, (route) => route.fulfill({ json: makeCatalog([]) }));
  await page.route("**/api/connectors/kandji/runs", (route) => {
    runAttempts += 1;
    calls.push("POST /api/connectors/kandji/runs");
    if (runAttempts === 1) {
      return route.fulfill({ status: 409, json: { error: "kandji_run_in_progress" } });
    }
    if (runAttempts === 2) {
      return route.fulfill({ status: 409, json: { error: "collection_paused" } });
    }
    state = makeConnection({ schedule: null, nextRunAt: null, running: false, latestRun: makeRun() });
    return route.fulfill({ json: state });
  });
  await page.route("**/api/connectors/kandji/schedule", (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    scheduleAttempts += 1;
    if (scheduleAttempts === 1) {
      return route.fulfill({ status: 400, json: { error: "invalid_schedule_interval" } });
    }
    if (scheduleAttempts === 2) {
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    calls.push(`POST /api/connectors/kandji/schedule:${body.intervalHours}:${body.enabled}`);
    state = makeConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-10T09:00:00Z" : null,
      latestRun: state.latestRun,
    });
    return route.fulfill({ json: state });
  });
  await page.route(/\/api\/connectors\/inventory\/kandji\/(disconnect|reconnect)$/, (route) => {
    const action = route.request().url().endsWith("/disconnect") ? "disconnect" : "reconnect";
    calls.push(`POST /api/connectors/inventory/kandji/${action}`);
    state = makeConnection({
      disconnected: action === "disconnect",
      nextRunAt: null,
      schedule: state.schedule,
      latestRun: state.latestRun,
    });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "kandji",
          collection: action === "disconnect" ? "disconnected" : "connected",
          health: action === "disconnect" ? "disconnected" : "healthy",
          healthReason: null,
          resources: [apiHost],
          secretReference: { source: "file", reference: "/run/secrets/kandji_api_token" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: action === "disconnect"
            ? { at: "2026-12-09T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } }
            : null,
          lastAttemptAt: finishedAt,
          lastCompleteRunAt: finishedAt,
          lastRunCoverage: "complete",
          nextRunAt: null,
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });

  await page.goto("/kandji");

  // 409 kandji_run_in_progress then 409 collection_paused then success without exposing raw error codes.
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText(/already in progress/i)).toBeVisible();
  await expect(page.getByText("kandji_run_in_progress")).toHaveCount(0);
  await dismissToasts(page);

  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByText(/collection is paused/i)).toBeVisible();
  await expect(page.getByText("collection_paused")).toHaveCount(0);
  await dismissToasts(page);

  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await dismissToasts(page);

  // Enable schedule: recover from 400 invalid_schedule_interval and 500 inside the dialog, then save and disable.
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const scheduleDialog = page.getByRole("dialog", { name: "Enable schedule" });
  const dialogAlert = scheduleDialog.locator('[role="alert"]:not([data-astryx-modal-live-region])');
  await scheduleDialog.getByLabel("Interval (hours)").fill("12");
  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(scheduleDialog).toBeVisible();
  await expect(dialogAlert).toBeVisible();
  await expect(scheduleDialog).not.toContainText("invalid_schedule_interval");

  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(scheduleDialog).toBeVisible();
  await expect(dialogAlert).toBeVisible();
  await expect(scheduleDialog).not.toContainText("internal");

  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(scheduleDialog).toBeHidden();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Every 12 hours");

  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Off");

  // Disconnect and reconnect.
  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const disconnectDialog = page.getByRole("alertdialog", { name: "Disconnect Kandji (Iru)?" });
  await disconnectDialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(disconnectDialog).toBeHidden();
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await openActionsMenu(page);
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();

  expect(calls).toEqual([
    "POST /api/connectors/kandji/runs",
    "POST /api/connectors/kandji/runs",
    "POST /api/connectors/kandji/runs",
    "POST /api/connectors/kandji/schedule:12:true",
    "POST /api/connectors/kandji/schedule:12:false",
    "POST /api/connectors/inventory/kandji/disconnect",
    "POST /api/connectors/inventory/kandji/reconnect",
  ]);
});

test("restricts reviewer, tester, and participant from viewing /kandji without requesting its API", async ({ page }) => {
  for (const denied of [reviewer, tester, participant]) {
    await page.unrouteAll({ behavior: "wait" });
    await mockSession(page, denied);
    let reads = 0;
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/kandji");
    await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
    expect(reads, denied.role).toBe(0);
  }
});
