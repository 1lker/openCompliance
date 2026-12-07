import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  DigitaloceanConnection,
  DigitaloceanRun,
} from "../src/digitalocean-connection/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";

type Connector = components["schemas"]["ConnectorInventoryItem"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;
const controlOwner = {
  ...operator,
  memberId: "omar-haddad",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;
const complianceManager = {
  ...operator,
  memberId: "mia-chen",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

const path = "**/api/connectors/digitalocean";
const connectedAt = "2026-12-06T14:00:00Z";
const finishedAt = "2026-12-07T09:00:00Z";
const nextRunAt = "2026-12-08T09:00:00Z";

const defaultScopes = [
  { scope: "account:read", purpose: "Identifies the connected DigitalOcean team UUID and status." },
  { scope: "firewall:read", purpose: "Reads Cloud Firewalls and inbound rules." },
  { scope: "security:read", purpose: "Reads CSPM scans, findings, settings, and Secrets Manager metadata." },
];

function makeRun(overrides: Partial<DigitaloceanRun> = {}): DigitaloceanRun {
  return {
    id: 42,
    trigger: "manual",
    startedAt: "2026-12-07T08:59:30Z",
    finishedAt,
    complete: true,
    failure: null,
    checks: [
      {
        ruleId: "digitalocean-firewall-no-open-admin-ports",
        checkId: "check-do-fw-admin",
        outcome: "passed",
        description: "No Cloud Firewall exposes SSH or RDP to 0.0.0.0/0.",
      },
      {
        ruleId: "digitalocean-database-trusted-sources-restricted",
        checkId: "check-do-db-trusted",
        outcome: "failed",
        description: "Cluster prod-pg allows 0.0.0.0/0.",
      },
      {
        ruleId: "digitalocean-cspm-recent-scan-completed",
        checkId: "check-do-cspm-scan",
        outcome: "insufficient_evidence",
        description: "Missing security:read scope.",
      },
    ],
    receipt: {
      collectorVersion: "digitalocean-collector@1",
      inputs: {
        observedAt: finishedAt,
        targetId: "do-team-uuid-1",
        targetName: "Northwind Production",
        accountError: null,
        appsError: null,
        cdnEndpointsError: null,
        certificatesError: null,
        cspmFindingsError: null,
        cspmLatestScan: null,
        cspmPriorCompletedScan: null,
        cspmScanError: null,
        cspmScansError: null,
        cspmSettings: null,
        cspmSettingsError: null,
        databaseOptionsError: null,
        databasesError: null,
        doksError: null,
        doksOptionsError: null,
        dropletBackupPoliciesError: null,
        dropletBackupsError: null,
        dropletsError: null,
        firewallsError: null,
        insightsAlertRulesError: null,
        insightsLogExportError: null,
        loadBalancersError: null,
        microvmTokensError: null,
        microvmsError: null,
        monitoringAlertsError: null,
        monitoringSinksError: null,
        secretsError: null,
        spacesKeysError: null,
        sshKeysError: null,
        volumeSnapshotsError: null,
        volumesError: null,
        vpcMembersError: null,
        vpcsError: null,
      },
      assessments: [
        {
          ruleId: "digitalocean-firewall-no-open-admin-ports",
          ruleVersion: "digitalocean-firewall-no-open-admin-ports@1",
          outcome: "passed",
          coverage: "complete",
          coverageReasons: [],
          evaluatedCount: 4,
          failingCount: 0,
          summary: "All 4 Cloud Firewalls restrict SSH and RDP.",
        },
        {
          ruleId: "digitalocean-database-trusted-sources-restricted",
          ruleVersion: "digitalocean-database-trusted-sources-restricted@1",
          outcome: "failed",
          coverage: "complete",
          coverageReasons: [],
          evaluatedCount: 2,
          failingCount: 1,
          summary: "1 of 2 clusters permits 0.0.0.0/0.",
        },
        {
          ruleId: "digitalocean-cspm-recent-scan-completed",
          ruleVersion: "digitalocean-cspm-recent-scan-completed@1",
          outcome: "insufficient_evidence",
          coverage: "unknown",
          coverageReasons: ["missing_permission"],
          evaluatedCount: 0,
          failingCount: 0,
          summary: "security:read scope missing.",
        },
      ],
    },
    ...overrides,
  };
}

function makeConnection(overrides: Partial<DigitaloceanConnection> = {}): DigitaloceanConnection {
  return {
    access: operator,
    configured: true,
    hasTokenFile: true,
    secretReference: "/run/secrets/digitalocean-pat",
    health: "verified",
    disconnected: false,
    connection: {
      targetId: "do-team-uuid-1",
      targetName: "Northwind Production",
      plan: "standard",
      parameters: {},
      connectedAt,
      connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
    },
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt,
    running: false,
    scopes: defaultScopes,
    latestRun: makeRun(),
    ...overrides,
  };
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

test("renders DigitalOcean connection facts, test results, links, and scopes on /digitalocean", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: makeConnection() });
  });

  await page.goto("/digitalocean");

  const header = pageHeader(page);
  await expect(header.getByRole("heading", { name: "DigitalOcean", level: 1 })).toBeVisible();
  await expect(header).toContainText("Connected");
  await expect(header.getByRole("button", { name: "Run again" })).toBeVisible();

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Northwind Production");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime='${finishedAt}']`)).toHaveCount(1);
  await expect(facts.locator(`time[datetime='${nextRunAt}']`)).toHaveCount(1);

  const testsTable = page.getByRole("table", { name: "DigitalOcean tests" });
  await expect(testsTable.getByRole("row")).toHaveCount(33);

  const fwRow = testsTable.getByRole("row").filter({ hasText: "No Cloud Firewall allows inbound SSH or RDP" });
  await expect(fwRow.getByRole("link", { name: /SSH or RDP/ })).toHaveAttribute("href", "/tests?rule=digitalocean-firewall-no-open-admin-ports");
  await expect(fwRow).toContainText("Passed");
  await expect(fwRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-do-fw-admin/);

  const dbRow = testsTable.getByRole("row").filter({ hasText: "Trusted Sources" });
  await expect(dbRow).toContainText("Failed");
  await expect(dbRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-do-db-trusted/);

  const cspmRow = testsTable.getByRole("row").filter({ hasText: "recent security posture scan" });
  await expect(cspmRow).toContainText("Insufficient evidence");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("/run/secrets/digitalocean-pat");
  await expect(accessRegion).toContainText("Priya Shah");
  const scopesList = accessRegion.getByRole("list", { name: "DigitalOcean scopes" });
  await expect(scopesList.getByRole("listitem")).toHaveCount(defaultScopes.length);
  await expect(scopesList).toContainText("account:read");
  await expect(scopesList).toContainText("firewall:read");
  await expect(scopesList).toContainText("security:read");
  expect(reads).toBe(1);
  await expectAccessible(page);
});

test("navigates from Connectors to /digitalocean", async ({ page }) => {
  await mockSession(page, operator);
  const doRow: Connector = {
    provider: "digitalocean",
    collection: "connected",
    health: "healthy",
    healthReason: null,
    resources: ["do-team-uuid-1"],
    secretReference: { source: "file", reference: "/run/secrets/digitalocean-pat" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: null,
    lastAttemptAt: finishedAt,
    lastCompleteRunAt: finishedAt,
    lastRunCoverage: "complete",
    nextRunAt,
    collectedResource: null,
    secretProblem: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
  };
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [doRow] } }));
  await page.route(path, (route) => route.fulfill({ json: makeConnection() }));

  await page.goto("/connectors");
  const link = page.getByRole("table", { name: "Connectors" }).getByRole("link", { name: "DigitalOcean", exact: true });
  await expect(link).toHaveAttribute("href", "/digitalocean");
  await link.click();
  await expect(page).toHaveURL(/\/digitalocean$/);
  await expect(page.getByRole("heading", { name: "DigitalOcean", level: 1 })).toBeVisible();
});

test("connects DigitalOcean using server PAT file without sending extra fields, and preserves parameters on plan update", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  const connectPosts: unknown[] = [];
  let current = makeConnection({
    health: "not_configured",
    connection: null,
    schedule: null,
    nextRunAt: null,
    latestRun: null,
  });

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/connect`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    connectPosts.push(body);
    current = makeConnection({
      health: "configured",
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      connection: {
        targetId: "do-team-uuid-1",
        targetName: "Northwind Production",
        plan: (body.plan as "standard" | "cspm_basic" | "unknown") ?? "standard",
        parameters: (body.parameters as Record<string, unknown>) ?? { maxScanAgeDays: 7 },
        connectedAt,
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/digitalocean");
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await pageHeader(page).getByRole("button", { name: "Connect DigitalOcean" }).click();

  const dialog = page.getByRole("dialog", { name: "Connect DigitalOcean" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("combobox", { name: /^Plan/ }).click();
  await page.getByRole("option", { name: "CSPM Basic" }).click();
  await dialog.getByRole("button", { name: "Connect DigitalOcean", exact: true }).click();

  await expect(dialog).toBeHidden();
  expect(connectPosts).toEqual([{ plan: "cspm_basic" }]);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Production");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("CSPM Basic");
  await expect(pageHeader(page).getByRole("button", { name: "Run now" })).toBeVisible();

  // Updating plan via MoreMenu preserves existing server-stored parameters.
  await page.getByRole("button", { name: "DigitalOcean connection actions" }).click();
  await page.getByRole("menuitem", { name: "Change plan" }).click();
  const planDialog = page.getByRole("dialog", { name: "Change DigitalOcean plan" });
  await expect(planDialog).toBeVisible();
  await planDialog.getByRole("combobox", { name: /^Plan/ }).click();
  await page.getByRole("option", { name: "Standard (CSPM Free)" }).click();
  await planDialog.getByRole("button", { name: "Save plan" }).click();

  await expect(planDialog).toBeHidden();
  expect(connectPosts).toHaveLength(2);
  expect(connectPosts[1]).toEqual({ plan: "standard", parameters: { maxScanAgeDays: 7 } });
});

test("connect surfaces 409 and 404 failures inside the dialog without exposing raw API error codes", async ({ page }) => {
  await mockSession(page, operator);
  let status = 409;
  let errorCode = "digitalocean_missing_account_scope";
  let reads = 0;

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({
      json: makeConnection({ health: "not_configured", connection: null, schedule: null, nextRunAt: null, latestRun: null }),
    });
  });
  await page.route(`${path}/connect`, (route) =>
    route.fulfill({ status, json: { error: errorCode } }));

  await page.goto("/digitalocean");
  await pageHeader(page).getByRole("button", { name: "Connect DigitalOcean" }).click();
  const dialog = page.getByRole("dialog", { name: "Connect DigitalOcean" });
  await dialog.getByRole("button", { name: "Connect DigitalOcean", exact: true }).click();

  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(page.getByText("digitalocean_missing_account_scope")).toHaveCount(0);

  status = 404;
  errorCode = "not_found";
  const readsBefore404 = reads;
  await dialog.getByRole("button", { name: "Connect DigitalOcean", exact: true }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect.poll(() => reads).toBeGreaterThan(readsBefore404);
});

test("verifies connection via POST /verify and handles 409 target change, 409 refused token, and 404", async ({ page }) => {
  await mockSession(page, operator);
  let verifyCalls = 0;
  let reads = 0;
  let mode: "ok" | "target_changed" | "token_refused" | "not_found" = "ok";

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: makeConnection({ health: mode === "target_changed" ? "revoked" : "verified" }) });
  });
  await page.route(`${path}/verify`, (route) => {
    verifyCalls += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().postData()).toBeNull();
    if (mode === "ok") {
      return route.fulfill({ json: makeConnection({ health: "verified" }) });
    }
    if (mode === "target_changed") {
      return route.fulfill({
        status: 409,
        json: {
          error: "digitalocean_target_changed",
          storedTargetId: "do-team-uuid-1",
          observedTargetId: "do-team-uuid-2",
          detail: "target changed",
        },
      });
    }
    if (mode === "token_refused") {
      return route.fulfill({ status: 409, json: { error: "digitalocean_token_refused" } });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/digitalocean");
  const verifyButton = page.getByRole("region", { name: "Access" }).getByRole("button", { name: "Verify connection" });

  await verifyButton.click();
  await expect.poll(() => verifyCalls).toBe(1);
  await expect(notifications(page)).toContainText("verified");

  mode = "target_changed";
  const readsBeforeConflict = reads;
  await verifyButton.click();
  const main = page.getByRole("main");
  await expect(main.getByRole("alert")).toBeVisible();
  await expect(main.getByRole("button", { name: "Reconnect" })).toBeVisible();
  await expect(page.getByText("digitalocean_target_changed")).toHaveCount(0);
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeConflict);

  mode = "token_refused";
  await verifyButton.click();
  await expect(main.getByRole("alert")).toBeVisible();
  await expect(page.getByText("digitalocean_token_refused")).toHaveCount(0);

  mode = "not_found";
  await verifyButton.click();
  await expect(main.getByRole("alert")).toBeVisible();
});

test("runs tests now via POST /runs and handles 409 conflict and 404 without leaking error codes", async ({ page }) => {
  await mockSession(page, operator);
  let runCalls = 0;
  let reads = 0;
  let runMode: "ok" | "in_progress" | "target_changed" | "not_found" = "ok";
  let current = makeConnection({ latestRun: null });

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(`${path}/runs`, (route) => {
    runCalls += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().postData()).toBeNull();
    if (runMode === "ok") {
      current = makeConnection();
      return route.fulfill({ json: current });
    }
    if (runMode === "in_progress") {
      return route.fulfill({ status: 409, json: { error: "digitalocean_run_in_progress" } });
    }
    if (runMode === "target_changed") {
      return route.fulfill({
        status: 409,
        json: {
          error: "digitalocean_target_changed",
          storedTargetId: "do-team-uuid-1",
          observedTargetId: "do-team-uuid-9",
        },
      });
    }
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/digitalocean");
  await expect(pageHeader(page).getByRole("button", { name: "Run now" })).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Run now" }).click();

  await expect.poll(() => runCalls).toBe(1);
  await expect(pageHeader(page).getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("table", { name: "DigitalOcean tests" })).toContainText("Passed");

  runMode = "in_progress";
  const readsBefore409 = reads;
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText("in progress");
  await expect(page.getByText("digitalocean_run_in_progress")).toHaveCount(0);
  await expect.poll(() => reads).toBeGreaterThan(readsBefore409);

  runMode = "target_changed";
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();
  const main = page.getByRole("main");
  await expect(main.getByRole("alert")).toBeVisible();
  await expect(main.getByRole("button", { name: "Reconnect" })).toBeVisible();
  await expect(page.getByText("digitalocean_target_changed")).toHaveCount(0);

  runMode = "not_found";
  const readsBefore404 = reads;
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();
  await expect.poll(() => reads).toBeGreaterThan(readsBefore404);
});

test("409 collection_paused explains paused collection across runs, verify, and connect without Retry or raw codes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: makeConnection() });
  });
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));
  await page.route(`${path}/verify`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));
  await page.route(`${path}/connect`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));

  await page.goto("/digitalocean");
  const readsBeforeRun = reads;
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();
  const toast = notifications(page);
  await expect(toast.getByText(/paused/i)).toBeVisible();
  await expect(toast.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByText("collection_paused")).toHaveCount(0);
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeRun);

  await page.getByRole("region", { name: "Access" }).getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText(/paused/i);
  await expect(page.getByText("collection_paused")).toHaveCount(0);

  await page.getByRole("button", { name: "DigitalOcean connection actions" }).click();
  await page.getByRole("menuitem", { name: "Change plan" }).click();
  const planDialog = page.getByRole("dialog", { name: "Change DigitalOcean plan" });
  await planDialog.getByRole("button", { name: "Save plan" }).click();
  await expect(planDialog.getByRole("alert")).toContainText(/paused/i);
  await expect(planDialog).not.toContainText("collection_paused");
});

test("enables, edits, and disables the schedule with exact DigitaloceanScheduleRequest payloads", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let scheduleStatus = 200;
  let current = makeConnection({ schedule: null, nextRunAt: null });

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    if (scheduleStatus !== 200) {
      return route.fulfill({ status: scheduleStatus, json: { error: "connector_disconnected" } });
    }
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? nextRunAt : null,
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/digitalocean");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");

  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  const input = dialog.getByLabel("Interval (hours)");
  await input.fill("169");
  await expect(dialog.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await input.fill("12");

  // 409 error stays in dialog.
  scheduleStatus = 409;
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();

  scheduleStatus = 200;
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  expect(posts).toEqual([{ intervalHours: 12, enabled: true }]);
  await expect(facts).toContainText("Every 12 hours");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  const menu = page.getByRole("button", { name: "DigitalOcean connection actions" });
  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(editDialog.getByLabel("Interval (hours)")).toHaveValue("12");
  await editDialog.getByRole("button", { name: "Cancel" }).click();
  await expect(editDialog).toBeHidden();

  await menu.click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  expect(posts).toHaveLength(2);
  expect(posts[1]).toEqual({ intervalHours: 12, enabled: false });
  await expect(facts).toContainText("Off");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
});

test("Disconnect lives only in the header menu, confirms, posts to /disconnect, and keeps earlier results", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let disconnectCalls = 0;
  let current = makeConnection();

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/disconnect`, (route) => {
    disconnectCalls += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().postData()).toBeNull();
    current = makeConnection({
      health: "not_configured",
      disconnected: true,
      connection: null,
      schedule: null,
      nextRunAt: null,
      latestRun: makeRun(),
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/digitalocean");
  await expect(page.getByRole("button", { name: "Disconnect" })).toHaveCount(0);

  await page.getByRole("button", { name: "DigitalOcean connection actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const confirm = page.getByRole("alertdialog", { name: /Disconnect/ });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();

  expect(disconnectCalls).toBe(1);
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: "disconnected" })).toBeVisible();
  await expect(pageHeader(page).getByRole("button", { name: "Reconnect DigitalOcean" })).toBeVisible();
  await expect(pageHeader(page).getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "DigitalOcean tests" })).toContainText("Passed");
});

test("shows Not set up when server has no DigitalOcean token file or answers 404, and offers Retry on load error", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let mode: "unconfigured" | "not_found" | "server_error" | "ok" = "unconfigured";

  await page.route(path, (route) => {
    if (mode === "unconfigured") {
      return route.fulfill({
        json: makeConnection({
          configured: false,
          hasTokenFile: false,
          secretReference: null,
          health: "not_configured",
          connection: null,
          schedule: null,
          nextRunAt: null,
          latestRun: null,
        }),
      });
    }
    if (mode === "not_found") {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    if (mode === "server_error") {
      return route.fulfill({ status: 500, json: { error: "database_unavailable" } });
    }
    return route.fulfill({ json: makeConnection() });
  });

  await page.goto("/digitalocean");
  await expectNotSetUp(page.getByRole("group", { name: "DigitalOcean" }), { isOperator: true });
  await expect(page.getByRole("button", { name: /^Connect DigitalOcean$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expectAccessible(page);

  mode = "not_found";
  await page.reload();
  await expectNotSetUp(page.getByRole("group", { name: "DigitalOcean" }), { isOperator: true });

  mode = "server_error";
  await page.reload();
  const main = page.getByRole("main");
  await expect(main.getByRole("alert")).toBeVisible();
  mode = "ok";
  await main.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Production");
});

test("401 on a write transitions to sign-in and hides DigitalOcean content", async ({ page }) => {
  let signedIn = true;
  await page.route("**/api/session", (route) => (signedIn
    ? route.fulfill({ json: operator })
    : route.fulfill({ status: 401, json: { error: "sign_in_required" } })));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({ json: makeConnection() }));
  await page.route(`${path}/runs`, (route) => {
    signedIn = false;
    return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });

  await page.goto("/digitalocean");
  await pageHeader(page).getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
  expect(new URL(page.url()).pathname).toBe("/digitalocean");
});

test("403 from an API write goes through the session refusal path", async ({ page }) => {
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({ json: makeConnection() }));
  await page.route(`${path}/verify`, (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

  await page.goto("/digitalocean");
  const readsBefore = sessionReads;
  await page.getByRole("region", { name: "Access" }).getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBefore);
  await expect(page.getByText("role_not_allowed")).toHaveCount(0);
});

for (const member of [reviewer, participant, controlOwner, complianceManager]) {
  const label = "presets" in member && member.presets ? member.presets.join(",") : member.role;
  test(`non-operator role (${label}) cannot access /digitalocean and triggers zero API requests`, { tag: "@matrix" }, async ({ page }) => {
    await mockSession(page, member);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/digitalocean");
    await expect(page.getByRole("button", { name: /^Connect DigitalOcean$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);
    if (member.role !== "reviewer") {
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    }
    expect(reads).toBe(0);
  });
}
