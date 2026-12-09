import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { DatadogConnection, DatadogEndpointStatuses } from "../src/datadog-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const tester = { workspaceId: "northwind", memberId: "elena-vargas", role: "tester" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "sam-patel", role: "participant" } satisfies WorkspaceAccess;

const connectionPath = "**/api/connectors/datadog";
const runPath = "**/api/connectors/datadog/runs";
const schedulePath = "**/api/connectors/datadog/schedule";
const disconnectPath = "**/api/connectors/inventory/datadog/disconnect";
const reconnectPath = "**/api/connectors/inventory/datadog/reconnect";
const catalogPath = /\/api\/test-catalog(?:\?|$)/;
const ruleId = "datadog-log-retention-archives-and-detection-rules";
const ruleHref = `/tests?rule=${ruleId}`;

const defaultPermissions: DatadogConnection["permissions"] = [
  {
    permission: "logs_read_config",
    purpose: "Read log index names, filters, Standard and Flex Logs retention days, and daily rate-limit status without reading raw log contents.",
    granted: null,
  },
  {
    permission: "logs_read_archives",
    purpose: "Read configured log archive destinations (S3, Azure Blob, GCS), queries, and archive delivery health state (WORKING, FAILING, UNKNOWN).",
    granted: null,
  },
  {
    permission: "security_monitoring_rules_read",
    purpose: "List Cloud SIEM security detection rules, enabled states, rule types, and case severities.",
    granted: null,
  },
  {
    permission: "monitors_read",
    purpose: "List Datadog alerting monitors (including log, audit, and event alert monitors), active/muted status, and overall alert state.",
    granted: null,
  },
];

const allReadable: DatadogEndpointStatuses = {
  indexes: "readable",
  archives: "readable",
  securityRules: "readable",
  monitors: "readable",
};

function grantedPermissions(
  denied: ReadonlySet<string> = new Set(),
  unchecked: ReadonlySet<string> = new Set(),
): DatadogConnection["permissions"] {
  return defaultPermissions.map((item) => ({
    ...item,
    granted: denied.has(item.permission) ? false : unchecked.has(item.permission) ? null : true,
  }));
}

function factValue(container: Locator, label: string): Locator {
  return container
    .locator("dt", { hasText: new RegExp(`^${label}$`) })
    .locator("xpath=following-sibling::dd[1]");
}

function baseConnection(overrides: Partial<DatadogConnection> = {}): DatadogConnection {
  return {
    access: operator,
    configured: true,
    site: "datadoghq.com",
    health: "configured",
    disconnected: false,
    schedule: null,
    nextRunAt: null,
    running: false,
    permissions: defaultPermissions,
    parameters: {
      minLogRetentionDays: 90,
    },
    latestRun: null,
    ...overrides,
  };
}

function passingConnection(overrides: Partial<DatadogConnection> = {}): DatadogConnection {
  return baseConnection({
    health: "verified",
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-09T09:00:00Z",
    permissions: grantedPermissions(),
    parameters: { minLogRetentionDays: 90 },
    latestRun: {
      trigger: "scheduled",
      startedAt: "2026-12-08T08:59:30Z",
      finishedAt: "2026-12-08T09:00:00Z",
      outcome: "passed",
      failure: null,
      checkId: "chk-datadog-latest",
      endpointStatus: allReadable,
      assessment: {
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        missingParameters: [],
        requiredRetentionDays: 90,
        indexesTotal: 2,
        indexesMeetingRetention: 2,
        indexesShortRetention: 0,
        indexesWithoutRetention: 0,
        workingArchives: 2,
        failingArchives: 0,
        unknownArchives: 0,
        enabledSecurityRules: 2,
        activeLogMonitors: 1,
        activeMonitorsTotal: 5,
        enabledDetectionRulesTotal: 3,
        severityCounts: {
          critical: 1,
          high: 1,
          medium: 1,
          low: 0,
          info: 0,
          other: 0,
        },
        indexes: [
          {
            name: "main",
            standardRetentionDays: 15,
            flexRetentionDays: 365,
            effectiveRetentionDays: 365,
            filterQuery: "env:production",
            isRateLimited: false,
            standing: "meets_retention",
          },
          {
            name: "security-audit",
            standardRetentionDays: 90,
            flexRetentionDays: null,
            effectiveRetentionDays: 90,
            filterQuery: "source:cloudtrail",
            isRateLimited: false,
            standing: "meets_retention",
          },
        ],
        archives: [
          {
            id: "arch-s3-1",
            name: "Production S3 Archive",
            destinationType: "s3",
            destinationTarget: "s3://corp-logs/datadog",
            query: "*",
            state: "working",
          },
          {
            id: "arch-gcs-2",
            name: "Disaster Recovery GCS Archive",
            destinationType: "gcs",
            destinationTarget: "gs://corp-logs-dr/datadog",
            query: "env:production",
            state: "working_auth_legacy",
          },
        ],
        detectionRules: [
          {
            id: "rule-iam-001",
            name: "Unauthorized IAM modification",
            ruleType: "log_detection",
            source: "security_monitoring",
            highestSeverity: "critical",
            severities: ["critical", "high"],
          },
          {
            id: "rule-root-002",
            name: "Suspicious root account sign-in",
            ruleType: "log_detection",
            source: "security_monitoring",
            highestSeverity: "high",
            severities: ["high"],
          },
          {
            id: "mon-9001",
            name: "Authentication failure spike",
            ruleType: "log alert",
            source: "monitor",
            highestSeverity: "medium",
            severities: ["medium"],
          },
        ],
        sourcesWithoutRetention: [],
        sourcesWithoutArchive: [],
        missingPermissions: [],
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

test("shows the unconfigured state without server env vars, with custom-role/scoped-key guidance and four permissions without browser key inputs", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  await page.route(connectionPath, (route) => route.fulfill({
    json: baseConnection({
      configured: false,
      site: null,
      health: "not_configured",
      parameters: { minLogRetentionDays: null },
    }),
  }));

  await page.goto("/datadog");
  await expect(page.getByRole("heading", { name: "Datadog", level: 1 })).toBeVisible();
  await expectNotSetUp(page.getByRole("group", { name: "Datadog", exact: true }), { isOperator: true });

  await expect(page.getByRole("region", { name: "Server settings" })).toHaveCount(0);
  await expect(page.getByRole("main")).not.toContainText(/OPEN_COMPLIANCE_DATADOG_/);

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText(/custom role/i);
  await expect(accessRegion).toContainText(/scoped application key|scope the Application Key/i);
  await expect(accessRegion).toContainText("logs_read_data");
  await expect(accessRegion).toContainText("logs_read_index_data");
  for (const item of defaultPermissions) {
    const row = accessRegion.getByRole("listitem").filter({ hasText: item.permission });
    await expect(row).toBeVisible();
    await expect(row).toContainText(item.purpose);
  }

  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await expectAccessible(page);
});

test("renders connected pass state with site, retention, tests, indexes, archives, detection rules, severities, and granted permissions", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page, [{
    ruleId,
    title: "Datadog log retention, archives and detection rules",
    provider: "datadog",
    version: `${ruleId}@1`,
    permissions: defaultPermissions.map((item) => item.permission),
    resourceScope: "All log indexes, log archives, Cloud SIEM security monitoring rules, and alerting monitors in one connected Datadog site.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Ensure retention, working archives, and detection rules are active.",
    versions: [{ version: `${ruleId}@1`, checks: "-", passesWhen: "-", failsWhen: "-", insufficientWhen: "-" }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId: "datadoghq.com",
      targetName: "datadoghq.com",
      result: "failed",
      coverage: "complete",
      coverageReasons: [],
      checkedAt: "2026-12-07T09:00:00Z",
      checkId: "chk-datadog-older",
    }],
  }]);
  await page.route(connectionPath, (route) => route.fulfill({ json: passingConnection() }));

  await page.goto("/datadog");
  await expect(page.getByRole("heading", { name: "Datadog", level: 1 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(page.getByRole("textbox")).toHaveCount(0);
  await expect(page.locator('input[type="password"]')).toHaveCount(0);

  const connectionFacts = page.locator('section[aria-label="Connection"]');
  await expect(connectionFacts).toContainText("US1 (datadoghq.com)");
  await expect(connectionFacts).toContainText("90 days");

  // Tests region uses the fresher run checkId rather than a stale catalog checkId.
  const testsTable = page.getByRole("table", { name: "Datadog tests" });
  await expect(testsTable.getByRole("link", { name: "Datadog log retention, archives and detection rules" }))
    .toHaveAttribute("href", ruleHref);
  await expect(testsTable.getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-datadog-latest");
  await expect(testsTable.locator('[data-status-form="done"]').filter({ hasText: "Passed" })).toHaveCount(1);
  await expect(testsTable.locator('[data-status-form="done"]').filter({ hasText: "Covered" })).toHaveCount(1);

  // Observed log posture: indexes (Standard, Flex Logs, effective), archives, detection rules & severity breakdown.
  const postureRegion = page.getByRole("region", { name: "Observed log posture" });
  await expect(postureRegion.getByRole("link", { name: "Test settings" })).toHaveAttribute("href", ruleHref);

  const indexesTable = page.getByRole("table", { name: "Datadog log indexes" });
  const mainIndexRow = indexesTable.getByRole("row").filter({ hasText: "main" });
  await expect(mainIndexRow).toContainText("15 days");
  await expect(mainIndexRow).toContainText("365 days");
  await expect(mainIndexRow).toContainText("Meets retention");
  const auditIndexRow = indexesTable.getByRole("row").filter({ hasText: "security-audit" });
  await expect(auditIndexRow).toContainText("90 days");
  await expect(auditIndexRow).toContainText("Meets retention");

  const archivesTable = page.getByRole("table", { name: "Datadog log archives" });
  const s3Row = archivesTable.getByRole("row").filter({ hasText: "Production S3 Archive" });
  await expect(s3Row).toContainText("Amazon S3");
  await expect(s3Row).toContainText("s3://corp-logs/datadog");
  await expect(s3Row).toContainText("Working");
  const gcsRow = archivesTable.getByRole("row").filter({ hasText: "Disaster Recovery GCS Archive" });
  await expect(gcsRow).toContainText("Google Cloud Storage");
  await expect(gcsRow).toContainText("Working (legacy auth)");

  const breakdown = page.locator('[aria-label="Detection rule breakdown"]');
  await expect(factValue(breakdown, "Cloud SIEM rules")).toHaveText("2 enabled");
  await expect(factValue(breakdown, "Log, audit, and event monitors")).toHaveText("1 active");
  await expect(breakdown).toContainText("1 critical");
  await expect(breakdown).toContainText("1 high");
  await expect(breakdown).toContainText("1 medium");

  const rulesTable = page.getByRole("table", { name: "Datadog detection rules" });
  await expect(rulesTable).toContainText("Unauthorized IAM modification");
  await expect(rulesTable).toContainText("Suspicious root account sign-in");
  await expect(rulesTable).toContainText("Authentication failure spike");

  // Access region shows all four read-only permissions granted.
  const accessRegion = page.getByRole("region", { name: "Access" });
  for (const item of defaultPermissions) {
    await expect(accessRegion).toContainText(item.permission);
  }
  await expect(accessRegion.locator('[data-status-form="on"]')).toHaveCount(4);
  await expectAccessible(page);
});

test("runs now, polls until completion, invalidates catalog, and handles 401, 404, 409 conflicts, and 500 without silent retries", async ({ page }) => {
  await page.clock.install();
  let signedIn = true;
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) =>
    signedIn ? route.fulfill({ json: operator }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));

  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: { access: operator, entries: [], unknown: [] } });
  });

  let state = baseConnection();
  let connectionReads = 0;
  const runRequests: unknown[] = [];
  let nextStatus = 202;
  let nextError = "";

  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: state });
  });
  await page.route(runPath, (route) => {
    runRequests.push(route.request().postDataJSON());
    if (nextStatus === 401) {
      signedIn = false;
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    }
    if (nextStatus !== 202) {
      return route.fulfill({ status: nextStatus, json: { error: nextError } });
    }
    state = baseConnection({ running: true });
    return route.fulfill({ status: 202, json: state });
  });

  await page.goto("/datadog");
  await expect.poll(() => catalogReads).toBeGreaterThanOrEqual(1);
  await page.getByRole("button", { name: "Run now" }).click();
  await expect.poll(() => runRequests).toEqual([{ workspaceId: "northwind", memberId: "priya-shah" }]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  // Polls while running: once running transitions true -> false, Run again is enabled,
  // updated results render without a page reload, and /api/test-catalog is invalidated.
  const catalogReadsBeforePoll = catalogReads;
  state = passingConnection({ running: false });
  await page.clock.runFor(15_000);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
  await expect(page.getByRole("table", { name: "Datadog tests" }).getByRole("link", { name: "Open check" }))
    .toHaveAttribute("href", "/evidence?check=chk-datadog-latest");
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toBeVisible();
  await expect.poll(() => catalogReads).toBeGreaterThan(catalogReadsBeforePoll);

  // 409 datadog_run_in_progress: single POST, refreshes connection, no Retry, no raw code leak.
  state = baseConnection({ running: false });
  await page.reload();
  const countBeforeConflict = runRequests.length;
  const readsBeforeConflict = connectionReads;
  nextStatus = 409;
  nextError = "datadog_run_in_progress";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/already in progress/i);
  await expect(notifications(page)).not.toContainText("datadog_run_in_progress");
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforeConflict);
  expect(runRequests.length).toBe(countBeforeConflict + 1);
  await dismissToasts(page);

  // 409 connector_disconnected: single POST, no Retry.
  const countBeforeDisconnected = runRequests.length;
  nextStatus = 409;
  nextError = "connector_disconnected";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/disconnected/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  expect(runRequests.length).toBe(countBeforeDisconnected + 1);
  await dismissToasts(page);

  // 409 collection_paused: single POST, no Retry, no raw code leak.
  const countBeforePaused = runRequests.length;
  nextStatus = 409;
  nextError = "collection_paused";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/paused/i);
  await expect(notifications(page)).not.toContainText("collection_paused");
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  expect(runRequests.length).toBe(countBeforePaused + 1);
  await dismissToasts(page);

  // 404 not_found: single POST, no Retry.
  const countBeforeNotFound = runRequests.length;
  nextStatus = 404;
  nextError = "not_found";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page)).toContainText(/not configured/i);
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toHaveCount(0);
  expect(runRequests.length).toBe(countBeforeNotFound + 1);
  await dismissToasts(page);

  // 500 transient error: single POST, offers manual Retry.
  const countBeforeServerError = runRequests.length;
  nextStatus = 500;
  nextError = "internal";
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(notifications(page).getByRole("button", { name: /retry/i })).toBeVisible();
  expect(runRequests.length).toBe(countBeforeServerError + 1);
  await dismissToasts(page);

  // 401 session expiry on POST /runs: single POST, exits to sign-in.
  const countBeforeUnauthorized = runRequests.length;
  nextStatus = 401;
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();
  expect(runRequests.length).toBe(countBeforeUnauthorized + 1);
});

test("configures, edits, validates, and disables the schedule, and disconnects and reconnects via connector inventory", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);
  let state = baseConnection();
  const schedulePayloads: unknown[] = [];
  const inventoryActions: string[] = [];
  let failScheduleCode: string | null = null;

  const inventoryConnector = (disconnected: boolean) => ({
    provider: "datadog",
    collection: disconnected ? "disconnected" : "connected",
    health: disconnected ? "disconnected" : "healthy",
    healthReason: null,
    resources: ["datadoghq.com"],
    secretReference: { source: "file", reference: "/run/secrets/datadog_app_key" },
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
      return route.fulfill({ status: code === "connector_disconnected" ? 409 : 400, json: { error: code } });
    }
    state = baseConnection({
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-09T09:00:00Z" : null,
    });
    return route.fulfill({ json: state });
  });
  await page.route(disconnectPath, (route) => {
    inventoryActions.push("disconnect");
    state = { ...state, disconnected: true, nextRunAt: null };
    return route.fulfill({ json: { access: operator, connector: inventoryConnector(true) } });
  });
  await page.route(reconnectPath, (route) => {
    inventoryActions.push("reconnect");
    state = { ...state, disconnected: false };
    return route.fulfill({ json: { access: operator, connector: inventoryConnector(false) } });
  });

  await page.goto("/datadog");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();

  // Server 400 keeps the dialog open with interval bounds feedback.
  failScheduleCode = "invalid_schedule_interval";
  await dialog.getByRole("textbox").fill("12");
  await dialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(/1 to 168/i);

  // Valid save succeeds and sends { workspaceId, memberId, intervalHours, enabled }.
  await dialog.getByRole("button", { name: /Save|Enable/i }).click();
  await expect(dialog).toBeHidden();
  expect(schedulePayloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 12,
    enabled: true,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await dismissToasts(page);

  // Edit schedule from action menu.
  await page.getByRole("button", { name: "Datadog connection actions" }).click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  await expect(dialog).toBeVisible();
  await dialog.getByRole("textbox").fill("6");
  await dialog.getByRole("button", { name: /Save/i }).click();
  await expect(dialog).toBeHidden();
  expect(schedulePayloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 6,
    enabled: true,
  });
  await dismissToasts(page);

  // Disable schedule from action menu.
  await page.getByRole("button", { name: "Datadog connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect.poll(() => schedulePayloads.at(-1)).toEqual({
    workspaceId: "northwind",
    memberId: "priya-shah",
    intervalHours: 6,
    enabled: false,
  });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await dismissToasts(page);

  // Disconnect through confirmation dialog and reconnect via connector inventory.
  await page.getByRole("button", { name: "Datadog connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const confirmDialog = page.getByRole("alertdialog", { name: "Disconnect Datadog?" });
  await expect(confirmDialog).toBeVisible();
  await confirmDialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirmDialog).toBeHidden();
  expect(inventoryActions).toEqual(["disconnect"]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  await dismissToasts(page);

  await page.getByRole("button", { name: "Datadog connection actions" }).click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => inventoryActions).toEqual(["disconnect", "reconnect"]);
  await expect(page.getByRole("button", { name: "Run now" })).toBeEnabled();
});

test("surfaces unset retention setting link, missing permission, out_of_licence, credentials_refused, and failing posture", async ({ page }) => {
  await mockSession(page, operator);
  await mockCatalog(page);

  let state = passingConnection({
    parameters: { minLogRetentionDays: null },
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "insufficient_evidence",
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["setting_not_set"],
        missingParameters: ["minLogRetentionDays"],
        requiredRetentionDays: null,
        indexesMeetingRetention: 0,
        indexes: [
          {
            name: "main",
            standardRetentionDays: 30,
            flexRetentionDays: null,
            effectiveRetentionDays: 30,
            filterQuery: "*",
            isRateLimited: false,
            standing: "unset_threshold",
          },
        ],
      },
    },
  });

  await page.route(connectionPath, (route) => route.fulfill({ json: state }));

  // 1. Unset required retention period (SettingNotSet) links to the Datadog test record and avoids compliance verdict wording.
  await page.goto("/datadog");
  const unsetBanner = pageMainStatuses(page).first();
  await expect(unsetBanner).toContainText("Required log retention period");
  await expect(unsetBanner).not.toContainText(/deciding compliance/i);
  await expect(unsetBanner.getByRole("link")).toHaveAttribute("href", ruleHref);
  await expect(page.locator('section[aria-label="Connection"]').getByRole("link", { name: "Not set" }))
    .toHaveAttribute("href", ruleHref);
  await expect(page.getByRole("table", { name: "Datadog tests" })).toContainText("Required log retention period");
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toContainText("Threshold not set");

  // 2. Missing permission banner names the refused read permission.
  state = passingConnection({
    health: "degraded",
    permissions: grantedPermissions(new Set(["logs_read_archives"])),
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "insufficient_evidence",
      endpointStatus: { ...allReadable, archives: "unreadable" },
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["missing_permission"],
        archives: [],
        workingArchives: 0,
        missingPermissions: ["logs_read_archives"],
      },
    },
  });
  await page.reload();
  const missingPermissionAlert = page.getByRole("main").getByRole("alert").first();
  await expect(missingPermissionAlert).toContainText("logs_read_archives");
  await expect(page.getByRole("region", { name: "Access" }).locator('[data-status-form="attention"]')).toHaveCount(1);

  // 3. Unlicensed Cloud SIEM with an active alert monitor passes cleanly with no out_of_licence banner,
  // no "Not read", and no "(partial)" qualifier.
  state = passingConnection({
    health: "verified",
    permissions: grantedPermissions(new Set(), new Set(["security_monitoring_rules_read"])),
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "passed",
      endpointStatus: { ...allReadable, securityRules: "not_licensed" },
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "passed",
        coverage: "complete",
        coverageReasons: [],
        enabledSecurityRules: 0,
        activeLogMonitors: 1,
        activeMonitorsTotal: 3,
        enabledDetectionRulesTotal: 1,
        severityCounts: {
          critical: 0,
          high: 1,
          medium: 0,
          low: 0,
          info: 0,
          other: 0,
        },
        detectionRules: [
          {
            id: "mon-9002",
            name: "Critical auth event alert",
            ruleType: "event alert",
            source: "monitor",
            highestSeverity: "high",
            severities: ["high"],
          },
        ],
      },
    },
  });
  await page.reload();
  await expect(pageMainStatuses(page)).toHaveCount(0);
  const unlicensedTests = page.getByRole("table", { name: "Datadog tests" });
  await expect(unlicensedTests.locator('[data-status-form="done"]').filter({ hasText: "Passed" })).toHaveCount(1);
  await expect(unlicensedTests.locator('[data-status-form="done"]').filter({ hasText: "Covered" })).toHaveCount(1);
  const unlicensedSummary = page.locator('[aria-label="Observed log posture summary"]');
  await expect(factValue(unlicensedSummary, "Active detection rules")).toHaveText("1 rule");
  const unlicensedBreakdown = page.locator('[aria-label="Detection rule breakdown"]');
  await expect(factValue(unlicensedBreakdown, "Cloud SIEM rules")).toHaveText("Not enabled on plan");
  await expect(factValue(unlicensedBreakdown, "Log, audit, and event monitors")).toHaveText("1 active");
  await expect(factValue(unlicensedBreakdown, "All active monitors")).toHaveText("3");
  await expect(page.getByRole("table", { name: "Datadog detection rules" })).toContainText("Critical auth event alert");

  // 3a. Out-of-licence banner remains for unlicensed Log Management indexes or archives (not Cloud SIEM).
  state = passingConnection({
    health: "degraded",
    permissions: grantedPermissions(new Set(), new Set(["logs_read_config"])),
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "insufficient_evidence",
      endpointStatus: { ...allReadable, indexes: "not_licensed" },
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["out_of_licence"],
        indexesTotal: 0,
        indexesMeetingRetention: 0,
        indexesShortRetention: 0,
        indexesWithoutRetention: 0,
        indexes: [],
      },
    },
  });
  await page.reload();
  const licenceBanner = pageMainStatuses(page).first();
  await expect(licenceBanner).toContainText(/Log Management/i);
  await expect(licenceBanner).not.toContainText(/Cloud SIEM/i);
  await expect(factValue(page.locator('[aria-label="Observed log posture summary"]'), "Log indexes"))
    .toHaveText("Not read");

  // 3b. Per-endpoint readability on partial runs: unreadable indexes/monitors show "Not read"
  // while readable empty archives and readable Cloud SIEM rules keep their true observed counts.
  state = passingConnection({
    health: "degraded",
    permissions: grantedPermissions(new Set(), new Set(["logs_read_config", "monitors_read"])),
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "insufficient_evidence",
      endpointStatus: {
        indexes: "unreadable",
        archives: "readable",
        securityRules: "readable",
        monitors: "unreadable",
      },
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["source_unavailable"],
        indexesTotal: 0,
        indexesMeetingRetention: 0,
        indexesShortRetention: 0,
        indexesWithoutRetention: 0,
        indexes: [],
        workingArchives: 0,
        failingArchives: 0,
        unknownArchives: 0,
        archives: [],
        enabledSecurityRules: 1,
        activeLogMonitors: 0,
        activeMonitorsTotal: 0,
        enabledDetectionRulesTotal: 1,
        severityCounts: {
          critical: 1,
          high: 0,
          medium: 0,
          low: 0,
          info: 0,
          other: 0,
        },
        detectionRules: [
          {
            id: "sec-1",
            name: "Unauthorized IAM modification",
            ruleType: "log_detection",
            source: "security_monitoring",
            highestSeverity: "critical",
            severities: ["critical"],
          },
        ],
        sourcesWithoutRetention: [],
        sourcesWithoutArchive: [],
      },
    },
  });
  await page.reload();
  const partialSummary = page.locator('[aria-label="Observed log posture summary"]');
  await expect(factValue(partialSummary, "Log indexes")).toHaveText("Not read");
  await expect(factValue(partialSummary, "Working archives")).not.toHaveText("Not read");
  const partialIndexes = page.getByRole("region", { name: "Log indexes" });
  await expect(partialIndexes.getByRole("table", { name: "Datadog log indexes" })).toHaveCount(0);
  await expect(partialIndexes).toContainText(/could not be read/i);
  const partialArchives = page.getByRole("region", { name: "Log archives" });
  await expect(partialArchives.getByRole("table", { name: "Datadog log archives" })).toHaveCount(0);
  await expect(partialArchives).not.toContainText(/could not be read/i);
  const partialBreakdown = page.locator('[aria-label="Detection rule breakdown"]');
  await expect(factValue(partialBreakdown, "Cloud SIEM rules")).toHaveText("1 enabled");
  await expect(factValue(partialBreakdown, "Log, audit, and event monitors")).toHaveText("Not read");
  await expect(factValue(partialBreakdown, "All active monitors")).toHaveText("Not read");

  // 3c. Explicit endpointStatus prevents pagination_gap on one detection endpoint from mislabeling
  // a cleanly read zero-count sibling endpoint as "Not read" (both directions).
  state = passingConnection({
    health: "degraded",
    permissions: grantedPermissions(),
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "insufficient_evidence",
      endpointStatus: { ...allReadable, securityRules: "readable", monitors: "truncated" },
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["pagination_gap"],
        enabledSecurityRules: 0,
        activeLogMonitors: 0,
        activeMonitorsTotal: 0,
        enabledDetectionRulesTotal: 0,
        severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, other: 0 },
        detectionRules: [],
      },
    },
  });
  await page.reload();
  await expect(factValue(page.locator('[aria-label="Observed log posture summary"]'), "Active detection rules"))
    .toHaveText("0 rules (partial)");
  const truncatedMonitorsBreakdown = page.locator('[aria-label="Detection rule breakdown"]');
  await expect(factValue(truncatedMonitorsBreakdown, "Cloud SIEM rules")).toHaveText("0 enabled");
  await expect(factValue(truncatedMonitorsBreakdown, "Log, audit, and event monitors")).toHaveText("Not read");
  await expect(factValue(truncatedMonitorsBreakdown, "All active monitors")).toHaveText("Not read");

  state = passingConnection({
    health: "degraded",
    permissions: grantedPermissions(),
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "insufficient_evidence",
      endpointStatus: { ...allReadable, securityRules: "truncated", monitors: "readable" },
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "partial",
        coverageReasons: ["pagination_gap"],
        enabledSecurityRules: 0,
        activeLogMonitors: 0,
        activeMonitorsTotal: 0,
        enabledDetectionRulesTotal: 0,
        severityCounts: { critical: 0, high: 0, medium: 0, low: 0, info: 0, other: 0 },
        detectionRules: [],
      },
    },
  });
  await page.reload();
  await expect(factValue(page.locator('[aria-label="Observed log posture summary"]'), "Active detection rules"))
    .toHaveText("0 rules (partial)");
  const truncatedRulesBreakdown = page.locator('[aria-label="Detection rule breakdown"]');
  await expect(factValue(truncatedRulesBreakdown, "Cloud SIEM rules")).toHaveText("Not read");
  await expect(factValue(truncatedRulesBreakdown, "Log, audit, and event monitors")).toHaveText("0 active");
  await expect(factValue(truncatedRulesBreakdown, "All active monitors")).toHaveText("0");

  // 4. Credentials refused banner names both server key file settings.
  state = passingConnection({
    health: "revoked",
    permissions: defaultPermissions,
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "insufficient_evidence",
      failure: "credentials_refused",
      endpointStatus: {
        indexes: "unreadable",
        archives: "unreadable",
        securityRules: "unreadable",
        monitors: "unreadable",
      },
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["source_unavailable"],
        indexes: [],
        archives: [],
        detectionRules: [],
      },
    },
  });
  await page.reload();
  const refusedAlert = page.getByRole("main").getByRole("alert").first();
  await expect(refusedAlert).toContainText("OPEN_COMPLIANCE_DATADOG_API_KEY_FILE");
  await expect(refusedAlert).toContainText("OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE");

  // 5. Failing posture renders failing archive and sources without retention or archive.
  state = passingConnection({
    latestRun: {
      ...passingConnection().latestRun!,
      outcome: "failed",
      assessment: {
        ...passingConnection().latestRun!.assessment,
        outcome: "failed",
        indexesTotal: 1,
        indexesMeetingRetention: 0,
        indexesWithoutRetention: 1,
        workingArchives: 0,
        failingArchives: 1,
        indexes: [
          {
            name: "unretained-idx",
            standardRetentionDays: null,
            flexRetentionDays: null,
            effectiveRetentionDays: null,
            filterQuery: "*",
            isRateLimited: false,
            standing: "no_retention",
          },
        ],
        archives: [
          {
            id: "arch-fail-1",
            name: "Broken S3 Archive",
            destinationType: "s3",
            destinationTarget: "s3://corp-logs/broken",
            query: "*",
            state: "failing",
          },
        ],
        sourcesWithoutRetention: ["unretained-idx"],
        sourcesWithoutArchive: ["unretained-idx"],
      },
    },
  });
  await page.reload();
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toContainText("No retention");
  await expect(page.getByRole("table", { name: "Datadog log archives" })).toContainText("Failing");
  const missingSources = page.getByRole("region", { name: "Sources without retention or archive" });
  await expect(missingSources).toContainText("unretained-idx");
});

test("recovers from initial 500, background refetch, and catalog errors, enforces 401/403 without silent retries, and denies /datadog to non-operator roles", async ({ page }) => {
  await page.clock.install();
  await mockSession(page, operator);

  let connectionStatus = 500;
  let connectionReads = 0;
  let catalogStatus = 200;
  let catalogReads = 0;

  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return catalogStatus === 200
      ? route.fulfill({ json: { access: operator, entries: [], unknown: [] } })
      : route.fulfill({ status: catalogStatus, json: { error: "internal" } });
  });
  await page.route(connectionPath, (route) => {
    connectionReads += 1;
    return connectionStatus === 200
      ? route.fulfill({ json: passingConnection() })
      : route.fulfill({ status: connectionStatus, json: { error: "internal" } });
  });

  // Initial HTTP 500 load: single request (no silent retry), alert banner with Retry recovers cleanly.
  await page.goto("/datadog");
  const main = page.getByRole("main");
  await expect(main.getByRole("alert")).toBeVisible();
  const loadRetry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(loadRetry).toBeVisible();
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toHaveCount(0);
  await page.clock.fastForward(2_500);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(connectionReads).toBe(1);

  connectionStatus = 200;
  await loadRetry.click();
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toBeVisible();
  await expect(main.getByRole("alert")).toHaveCount(0);

  // Background refetch failure preserves previously loaded posture with a timestamped warning and Retry.
  connectionStatus = 500;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  const refetchWarning = main.getByRole("status").filter({
    has: page.getByRole("button", { name: "Retry", exact: true }),
  });
  await expect(refetchWarning).toBeVisible();
  await expect(refetchWarning.locator("time[datetime]")).toHaveCount(1);
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toBeVisible();

  connectionStatus = 200;
  const readsBeforeRetry = connectionReads;
  await refetchWarning.getByRole("button", { name: "Retry", exact: true }).click();
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBeforeRetry);
  await expect(refetchWarning).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toBeVisible();

  // Catalog HTTP 500 load failure preserves loaded Datadog posture and recovers via Retry.
  catalogStatus = 500;
  await page.reload();
  await expect(main.getByRole("alert")).toBeVisible();
  const catalogRetry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(catalogRetry).toBeVisible();
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toBeVisible();

  catalogStatus = 200;
  const catalogReadsBeforeRetry = catalogReads;
  await catalogRetry.click();
  await expect.poll(() => catalogReads).toBeGreaterThan(catalogReadsBeforeRetry);
  await expect(main.getByRole("alert")).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Datadog log indexes" })).toBeVisible();

  // 403 on GET /api/connectors/datadog: single request (no silent retry), hides action controls.
  let forbiddenReads = 0;
  await page.unroute(connectionPath);
  await page.route(connectionPath, (route) => {
    forbiddenReads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/datadog");
  await expect(page.getByRole("main")).toContainText(/not available|View unavailable/i);
  await expect(page.getByRole("button", { name: /Run|Enable schedule/i })).toHaveCount(0);
  await page.clock.fastForward(2_500);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(forbiddenReads).toBe(1);

  // 401 on GET /api/connectors/datadog: single request (no silent retry), transitions to sign-in.
  let signedIn = true;
  let unauthorizedReads = 0;
  await page.unroute("**/api/session");
  await page.route("**/api/session", (route) =>
    signedIn ? route.fulfill({ json: operator }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
  await page.unroute(connectionPath);
  await page.route(connectionPath, (route) => {
    unauthorizedReads += 1;
    signedIn = false;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.goto("/datadog");
  await expect(page.getByRole("heading", { level: 1, name: /Sign in/i })).toBeVisible();
  await page.clock.fastForward(2_500);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(unauthorizedReads).toBe(1);

  // Reviewer, tester, and participant are denied /datadog via the standard route refusal path without fetching the API.
  for (const role of [reviewer, tester, participant]) {
    let reads = 0;
    await page.unroute("**/api/session");
    await mockSession(page, role);
    await page.unroute(connectionPath);
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/datadog");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    expect(reads).toBe(0);
  }
});
