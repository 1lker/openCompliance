import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  MongodbAtlasConnection,
  MongodbAtlasRuleAssessment,
  MongodbAtlasRun,
  MongodbAtlasTestResult,
} from "../src/mongodb-atlas-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";
import { truncateMiddle } from "../src/ui/truncate";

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

const path = "**/api/connectors/mongodb-atlas";
const ORG_ID = "507f1f77bcf86cd799439011";
const CLIENT_ID = "mdb_sa_id_65f1234567890abcdef12345";
const SECRET_REF = "/run/secrets/mongodb-atlas-client-secret";
const CONNECTED_AT = "2026-12-04T10:00:00Z";
const FINISHED_AT = "2026-12-05T09:00:00Z";
const NEXT_RUN_AT = "2026-12-06T09:00:00Z";

const defaultPermissions = [
  {
    roleName: "ORG_READ_ONLY",
    purpose: "Recommended single strictly read-only role across the organization and every project.",
  },
  {
    roleName: "ORG_MEMBER + GROUP_READ_ONLY",
    purpose: "Narrower single-project alternative for deployments scoping read-only access per project.",
  },
];

function sampleChecks(): MongodbAtlasTestResult[] {
  return [
    {
      ruleId: "mongodb-atlas-org-mfa-required",
      checkId: "check-atlas-org-mfa",
      outcome: "passed",
      description: "Organization enforces MFA for Atlas-managed users.",
    },
    {
      ruleId: "mongodb-atlas-ip-access-list-no-wildcard",
      checkId: "check-atlas-ip-access-list",
      outcome: "failed",
      description: "Project prod-db allows 0.0.0.0/0.",
    },
    {
      ruleId: "mongodb-atlas-backup-restore-tested",
      checkId: "check-atlas-backup-restore",
      outcome: "insufficient_evidence",
      description: "Dedicated cluster restore jobs require Project Backup Manager.",
    },
  ];
}

function sampleAssessments(): MongodbAtlasRuleAssessment[] {
  return [
    {
      ruleId: "mongodb-atlas-org-mfa-required",
      outcome: "passed",
      coverage: "complete",
      coverageReasons: [],
      summary: "MFA required for Atlas-managed users.",
    },
    {
      ruleId: "mongodb-atlas-ip-access-list-no-wildcard",
      outcome: "failed",
      coverage: "complete",
      coverageReasons: [],
      summary: "Project prod-db includes a wildcard CIDR.",
    },
    {
      ruleId: "mongodb-atlas-backup-restore-tested",
      outcome: "insufficient_evidence",
      coverage: "partial",
      coverageReasons: ["missing_permission"],
      summary: "Dedicated cluster restore jobs were not readable under ORG_READ_ONLY.",
    },
  ];
}

function sampleRun(overrides: Partial<MongodbAtlasRun> = {}): MongodbAtlasRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-05T08:59:30Z",
    finishedAt: FINISHED_AT,
    complete: true,
    failure: null,
    checks: sampleChecks(),
    receipt: {
      inputs: {
        orgId: ORG_ID,
        orgName: "Northwind Production",
        observedAt: FINISHED_AT,
      },
      assessments: sampleAssessments(),
    },
    ...overrides,
  };
}

function connection(overrides: Partial<MongodbAtlasConnection> = {}): MongodbAtlasConnection {
  return {
    access: operator,
    configured: true,
    defaultOrgId: ORG_ID,
    hasSecretFile: true,
    secretReference: SECRET_REF,
    health: "verified",
    disconnected: false,
    connection: {
      orgId: ORG_ID,
      orgName: "Northwind Production",
      clientId: CLIENT_ID,
      secretReference: SECRET_REF,
      parameters: { minOrgOwners: 2, maxOrgOwners: 5 },
      connectedAt: CONNECTED_AT,
      connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
    },
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: NEXT_RUN_AT,
    running: false,
    permissions: defaultPermissions,
    latestRun: sampleRun(),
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

function testRow(page: Page, ruleId: string) {
  return page.getByRole("table", { name: "MongoDB Atlas tests" })
    .getByRole("row")
    .filter({ has: page.locator(`a[href="/tests?rule=${ruleId}"]`) });
}

test("shows MongoDB Atlas connection state, facts, test results, and read-only access roles", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });

  await page.goto("/mongodb-atlas");
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("heading", { name: "MongoDB Atlas", level: 1 })).toBeVisible();
  await expect(header).toContainText("Connected");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Northwind Production");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime='${FINISHED_AT}']`)).toHaveCount(1);
  await expect(facts.locator(`time[datetime='${NEXT_RUN_AT}']`)).toHaveCount(1);

  const mfaRow = testRow(page, "mongodb-atlas-org-mfa-required");
  await expect(mfaRow).toContainText("Passed");
  await expect(mfaRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-atlas-org-mfa/);

  const ipRow = testRow(page, "mongodb-atlas-ip-access-list-no-wildcard");
  await expect(ipRow).toContainText("Failed");
  await expect(ipRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-atlas-ip-access-list/);

  const restoreRow = testRow(page, "mongodb-atlas-backup-restore-tested");
  await expect(restoreRow).toContainText("Insufficient evidence");
  await expect(restoreRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-atlas-backup-restore/);

  const access = page.getByRole("region", { name: "Access" });
  await expect(access).toContainText(truncateMiddle(ORG_ID));
  await expect(access).toContainText(truncateMiddle(CLIENT_ID));
  await expect(access).toContainText(SECRET_REF);
  await expect(access).toContainText("Priya Shah");
  await expect(access).not.toContainText("priya-shah");

  const roles = page.getByRole("list", { name: "MongoDB Atlas access" });
  await expect(roles.getByRole("listitem")).toHaveCount(2);
  await expect(roles).toContainText("ORG_READ_ONLY");

  expect(reads).toBe(1);
  await expectAccessible(page);
});

test("rule titles scope ORG_OWNER enforcement, Atlas-managed MFA, Atlas UI Public Preview timeouts, and tier-wide database auth accurately", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));

  await page.goto("/mongodb-atlas");

  const ownersRow = testRow(page, "mongodb-atlas-org-owners-bounded");
  await expect(ownersRow).toContainText(/Organization Owner/i);
  await expect(ownersRow).not.toContainText(/Project Owner/i);

  const mfaRow = testRow(page, "mongodb-atlas-org-mfa-required");
  await expect(mfaRow).toContainText(/Atlas-managed/i);
  await expect(mfaRow).not.toContainText(/for all users/i);

  const sessionRow = testRow(page, "mongodb-atlas-org-session-timeouts-and-support-access");
  await expect(sessionRow).toContainText(/Atlas UI/i);
  await expect(sessionRow).toContainText(/Public Preview/i);

  const dbAuthRow = testRow(page, "mongodb-atlas-database-users-auth-method");
  await expect(dbAuthRow).toContainText(/static SCRAM/i);
  await expect(dbAuthRow).not.toContainText(/where supported/i);
});

test("legacy ?view=mongodb-atlas route navigates to the MongoDB Atlas screen", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/?view=mongodb-atlas");
  await expect(page).toHaveURL(/\/mongodb-atlas$/);
  await expect(page.getByRole("heading", { name: "MongoDB Atlas", level: 1 })).toBeVisible();
});

test("connects MongoDB Atlas without sending raw secrets or unknown fields, validating client ID and org ID", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let current = connection({
    defaultOrgId: null,
    health: "not_configured",
    connection: null,
    schedule: null,
    nextRunAt: null,
    latestRun: null,
  });
  const connectPayloads: unknown[] = [];
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/connect`, (route) => {
    const body = route.request().postDataJSON();
    connectPayloads.push(body);
    current = connection({
      defaultOrgId: null,
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      health: "configured",
      connection: {
        orgId: (body as { orgId: string }).orgId,
        orgName: "Northwind Atlas",
        clientId: (body as { clientId: string }).clientId,
        secretReference: SECRET_REF,
        parameters: {},
        connectedAt: CONNECTED_AT,
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/mongodb-atlas");
  await expect(page.getByRole("button", { name: "Connect MongoDB Atlas" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);

  await page.getByRole("button", { name: "Connect MongoDB Atlas" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect MongoDB Atlas" });
  await expect(drawer).toBeVisible();
  await expect(drawer).toContainText(SECRET_REF);
  // Secrets stay on the server: no secret input exists in the browser form.
  await expect(drawer.locator("input[type='password']")).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Connect MongoDB Atlas", exact: true })).toBeDisabled();

  // RFC 7617 §2: clientId with ':' is rejected before submit.
  await drawer.getByLabel("Organization ID").fill(ORG_ID);
  await drawer.getByLabel("Service Account Client ID").fill("bad:client");
  await expect(drawer.getByLabel("Service Account Client ID")).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByRole("button", { name: "Connect MongoDB Atlas", exact: true })).toBeDisabled();

  // Valid orgId and clientId submit the exact ConnectRequest contract (deny_unknown_fields).
  await drawer.getByLabel("Service Account Client ID").fill(CLIENT_ID);
  await expect(drawer.getByRole("button", { name: "Connect MongoDB Atlas", exact: true })).toBeEnabled();
  await drawer.getByRole("button", { name: "Connect MongoDB Atlas", exact: true }).click();

  await expect(drawer).toBeHidden();
  expect(connectPayloads).toEqual([{ orgId: ORG_ID, clientId: CLIENT_ID }]);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Atlas");
  await expect(page.getByRole("button", { name: "Run now" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Verify connection" })).toBeVisible();
  await expectAccessible(page);
});

test("updating an existing connection preserves stored parameters in the connect payload", async ({ page }) => {
  await mockSession(page, operator);
  const connectPayloads: unknown[] = [];
  let current = connection();
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/connect`, (route) => {
    const body = route.request().postDataJSON();
    connectPayloads.push(body);
    current = connection({
      connection: {
        ...current.connection!,
        clientId: (body as { clientId: string }).clientId,
      },
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/mongodb-atlas");
  await page.getByRole("button", { name: "MongoDB Atlas connection actions" }).click();
  await page.getByRole("menuitem", { name: "Update connection" }).click();
  const drawer = page.getByRole("dialog", { name: "Update MongoDB Atlas connection" });
  const nextClientId = "mdb_sa_id_updated_client_999";
  await drawer.getByLabel("Service Account Client ID").fill(nextClientId);
  await drawer.getByRole("button", { name: "Save connection" }).click();

  await expect(drawer).toBeHidden();
  expect(connectPayloads).toEqual([{
    orgId: ORG_ID,
    clientId: nextClientId,
    parameters: { minOrgOwners: 2, maxOrgOwners: 5 },
  }]);
});

test("connect handles 409 credential refusal and 404 without leaking raw API codes", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({ health: "not_configured", connection: null, schedule: null, nextRunAt: null, latestRun: null }),
  }));
  let status = 409;
  let errorCode = "mongodb_atlas_credentials_refused";
  await page.route(`${path}/connect`, (route) => route.fulfill({ status, json: { error: errorCode } }));

  await page.goto("/mongodb-atlas");
  await page.getByRole("button", { name: "Connect MongoDB Atlas" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect MongoDB Atlas" });
  await drawer.getByLabel("Service Account Client ID").fill(CLIENT_ID);
  await drawer.getByRole("button", { name: "Connect MongoDB Atlas", exact: true }).click();

  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer).not.toContainText("mongodb_atlas_credentials_refused");
  // Input is preserved on conflict so the operator can correct it.
  await expect(drawer.getByLabel("Service Account Client ID")).toHaveValue(CLIENT_ID);

  status = 404;
  errorCode = "not_found";
  await drawer.getByRole("button", { name: "Connect MongoDB Atlas", exact: true }).click();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(drawer).not.toContainText("not_found");
});

test("Verify connection posts to /verify and handles 200, 409, and 404 without raw codes", async ({ page }) => {
  await mockSession(page, operator);
  let verifyCalls = 0;
  let verifyResponse: { status: number; body: unknown } = { status: 200, body: connection({ health: "verified" }) };
  await page.route(path, (route) => route.fulfill({ json: connection({ health: "configured" }) }));
  await page.route(`${path}/verify`, (route) => {
    verifyCalls += 1;
    return route.fulfill({ status: verifyResponse.status, json: verifyResponse.body });
  });

  await page.goto("/mongodb-atlas");
  await page.getByRole("button", { name: "Verify connection" }).click();
  expect(verifyCalls).toBe(1);
  await expect(notifications(page).getByText(/verified/i)).toBeVisible();

  verifyResponse = { status: 409, body: { error: "mongodb_atlas_permission_denied" } };
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.locator("body")).not.toContainText("mongodb_atlas_permission_denied");

  verifyResponse = { status: 404, body: { error: "not_found" } };
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.locator("body")).not.toContainText("not_found");
});

test("Run now posts to /runs and updates test outcomes, and 409 run-in-progress does not leak codes", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection({ latestRun: null });
  let runCalls = 0;
  let runStatus = 200;
  let runBody: unknown = null;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    runCalls += 1;
    if (runStatus === 200) {
      current = connection({ latestRun: sampleRun() });
      return route.fulfill({ status: 200, json: current });
    }
    return route.fulfill({ status: runStatus, json: runBody });
  });

  await page.goto("/mongodb-atlas");
  await expect(testRow(page, "mongodb-atlas-org-mfa-required")).toContainText("Not run");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();
  expect(runCalls).toBe(1);
  await expect(testRow(page, "mongodb-atlas-org-mfa-required")).toContainText("Passed");
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();

  runStatus = 409;
  runBody = { error: "mongodb_atlas_run_in_progress" };
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page).getByText(/already in progress/i)).toBeVisible();
  await expect(page.locator("body")).not.toContainText("mongodb_atlas_run_in_progress");
});

test("409 collection_paused explains paused collection across runs, verify, and connect without Retry or raw codes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));
  await page.route(`${path}/verify`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));
  await page.route(`${path}/connect`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));

  await page.goto("/mongodb-atlas");
  const readsBeforeRun = reads;
  await page.getByRole("button", { name: "Run again" }).click();
  const toast = notifications(page);
  await expect(toast.getByText(/paused/i)).toBeVisible();
  await expect(toast.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.locator("body")).not.toContainText("collection_paused");
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeRun);

  await page.getByRole("button", { name: "Verify connection" }).click();
  const mainAlert = page.getByRole("main").getByRole("alert");
  await expect(mainAlert).toContainText(/paused/i);
  await expect(page.locator("body")).not.toContainText("collection_paused");

  await page.getByRole("button", { name: "MongoDB Atlas connection actions" }).click();
  await page.getByRole("menuitem", { name: "Update connection" }).click();
  const drawer = page.getByRole("dialog", { name: "Update MongoDB Atlas connection" });
  await drawer.getByRole("button", { name: "Save connection" }).click();
  await expect(drawer.getByRole("alert")).toContainText(/paused/i);
  await expect(drawer).not.toContainText("collection_paused");
});

test("schedule enables, edits, and disables with exact ScheduleRequest payloads and handles 409", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ schedule: null, nextRunAt: null });
  let failConflict = false;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    posts.push(body);
    if (failConflict) {
      return route.fulfill({ status: 409, json: { error: "connector_disconnected" } });
    }
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? NEXT_RUN_AT : null,
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/mongodb-atlas");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");
  await expect(facts).toContainText("Not scheduled");

  await page.getByRole("button", { name: "Enable schedule" }).click();
  const enableDialog = page.getByRole("dialog", { name: "Enable schedule" });
  const intervalInput = enableDialog.getByLabel("Interval (hours)");
  await intervalInput.fill("169");
  await expect(enableDialog.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await intervalInput.fill("12");
  await enableDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(enableDialog).toBeHidden();
  await expect(facts).toContainText("Every 12 hours");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  const menu = page.getByRole("button", { name: "MongoDB Atlas connection actions" });
  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(editDialog.getByLabel("Interval (hours)")).toHaveValue("12");
  await editDialog.getByLabel("Interval (hours)").fill("6");
  await editDialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(editDialog).toBeHidden();
  await expect(facts).toContainText("Every 6 hours");

  await menu.click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(facts).toContainText("Off");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();

  // Exact ScheduleRequest payload (no extra workspaceId/memberId fields).
  expect(posts).toEqual([
    { intervalHours: 12, enabled: true },
    { intervalHours: 6, enabled: true },
    { intervalHours: 6, enabled: false },
  ]);

  failConflict = true;
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const conflictDialog = page.getByRole("dialog", { name: "Enable schedule" });
  await conflictDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(conflictDialog.getByRole("alert")).toBeVisible();
  await expect(conflictDialog).not.toContainText("connector_disconnected");
  await conflictDialog.getByRole("button", { name: "Cancel" }).click();
  await expectAccessible(page);
});

test("Disconnect confirms before posting /disconnect, stops runs, and preserves earlier test results", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let current = connection();
  let disconnectCalls = 0;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/disconnect`, (route) => {
    disconnectCalls += 1;
    current = connection({
      health: "not_configured",
      disconnected: true,
      connection: null,
      schedule: { enabled: false, intervalHours: 24 },
      nextRunAt: null,
      latestRun: sampleRun(),
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/mongodb-atlas");
  // Destructive Disconnect is only inside MoreMenu, never a top-level button.
  await expect(page.getByRole("button", { name: "Disconnect", exact: true })).toHaveCount(0);

  const menu = page.getByRole("button", { name: "MongoDB Atlas connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const confirm = page.getByRole("alertdialog", { name: /Disconnect/ });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();

  expect(disconnectCalls).toBe(1);
  await expect(page.getByRole("button", { name: "Reconnect MongoDB Atlas" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");
  // Earlier test results stay readable after disconnect.
  await expect(testRow(page, "mongodb-atlas-org-mfa-required")).toContainText("Passed");
  await expectAccessible(page);
});

test("fatal run failure shows an alert without raw API failure codes", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      health: "revoked",
      latestRun: sampleRun({ complete: false, failure: "token_refused", checks: [] }),
    }),
  }));

  await page.goto("/mongodb-atlas");
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.locator("body")).not.toContainText("token_refused");
});

test("initial load error shows Retry and recovers when the read succeeds", async ({ page }) => {
  await mockSession(page, operator);
  let failing = true;
  await page.route(path, (route) => (
    failing
      ? route.fulfill({ status: 500, json: { error: "internal" } })
      : route.fulfill({ json: connection() })
  ));

  await page.goto("/mongodb-atlas");
  const failure = page.getByRole("main").getByRole("alert");
  await expect(failure).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);
  failing = false;
  await page.getByRole("main").getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
});

test("a refresh failure keeps loaded results on screen with a warning and Retry", async ({ page }) => {
  await mockSession(page, operator);
  let failing = false;
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return failing
      ? route.fulfill({ status: 400, json: { error: "bad_request" } })
      : route.fulfill({ json: connection() });
  });

  await page.goto("/mongodb-atlas");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Production");
  failing = true;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  const notice = page.getByRole("main").getByRole("status").filter({ has: page.getByRole("button", { name: "Retry" }) });
  await expect(notice).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Production");
  failing = false;
  const before = reads;
  await notice.getByRole("button", { name: "Retry" }).click();
  await expect.poll(() => reads).toBeGreaterThan(before);
});

test("an operator whose server has no MongoDB Atlas config sees Not set up and no actions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      configured: false,
      defaultOrgId: null,
      hasSecretFile: false,
      secretReference: "",
      health: "not_configured",
      connection: null,
      schedule: null,
      nextRunAt: null,
      latestRun: null,
    }),
  }));

  await page.goto("/mongodb-atlas");
  const group = page.getByRole("group", { name: "MongoDB Atlas" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /^Connect/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expectAccessible(page);
});

test("401 on Run again sends the operator back to sign-in", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));

  await page.goto("/mongodb-atlas");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("403 on Verify sends the operator to the refusal state", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/verify`, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

  await page.goto("/mongodb-atlas");
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("malformed connection payload surfaces load error instead of crashing", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: { access: operator, configured: "yes" } }));

  await page.goto("/mongodb-atlas");
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible({ timeout: 20_000 });
});

for (const [label, member] of [
  ["reviewer", reviewer],
  ["participant", participant],
  ["control owner", controlOwner],
  ["compliance manager", complianceManager],
] as const) {
  test(`non-operator role (${label}) sees View unavailable, no MongoDB Atlas actions, and reads nothing`, async ({ page }) => {
    await mockSession(page, member);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/mongodb-atlas");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Connect/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Verify connection" })).toHaveCount(0);
    expect(reads).toBe(0);
  });
}
