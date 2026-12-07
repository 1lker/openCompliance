import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  HerokuConnection,
  HerokuParameters,
  HerokuRun,
  HerokuTestResult,
} from "../src/heroku-connection/transport";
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

const path = "**/api/connectors/heroku";
const finishedAt = "2026-12-06T09:00:00Z";
const connectedAt = "2026-12-05T14:30:00Z";
const targetId = "acct-heroku-9876543210";

function emptyParameters(overrides: Partial<HerokuParameters> = {}): HerokuParameters {
  return {
    allowedCollaboratorDomains: null,
    allowedDefaultRoles: null,
    allowedEmailDomains: null,
    approvedCollaboratorEmails: null,
    approvedExternalMembers: null,
    approvedKeyFingerprints: null,
    approvedNonFederatedAccounts: null,
    ephemeralCacheAddons: null,
    exemptAddons: null,
    externalTlsDomains: null,
    failOnAllowlistExceptions: null,
    failOnDeprecatedStack: null,
    internalApps: null,
    leaverGraceDays: null,
    maxEnterpriseManagers: null,
    maxPendingInvitationDays: null,
    maxSshKeyAgeDays: null,
    maxTeamAdmins: null,
    maxTokenAgeDays: null,
    minArchiveMonths: null,
    minCertDaysRemaining: null,
    minEnterpriseManagers: null,
    minIpv4PrefixLength: null,
    minTeamAdmins: null,
    productionApps: null,
    publicFacingSpaces: null,
    requireProductionHa: null,
    requireShieldDataPlans: null,
    requireShieldSpace: null,
    requireTokenExpiry: null,
    ...overrides,
  };
}

const sampleChecks: HerokuTestResult[] = [
  {
    ruleId: "heroku-admins-mfa-or-sso",
    checkId: "check-heroku-admins-mfa",
    outcome: "passed",
    description: "Every Heroku Team admin and Enterprise manager uses MFA or SSO.",
  },
  {
    ruleId: "heroku-team-apps-locked",
    checkId: "check-heroku-team-apps-locked",
    outcome: "failed",
    description: "1 production Team app is unlocked.",
  },
  {
    ruleId: "heroku-enterprise-audit-trail-active",
    checkId: "check-heroku-audit-trail",
    outcome: "insufficient_evidence",
    description: "Enterprise manage permission is not granted on this token.",
  },
];

function makeRun(overrides: Partial<HerokuRun> = {}): HerokuRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-06T08:59:30Z",
    finishedAt,
    complete: true,
    failure: null,
    checks: sampleChecks,
    ...overrides,
  };
}

const defaultScopes = [
  { scope: "identity", purpose: "Reads authenticated account identity for connection verification." },
  { scope: "read", purpose: "Read-only access to teams, members, apps, spaces, domains, and add-ons." },
  { scope: "rbac:team-viewer+enterprise-view", purpose: "Minimal strictly read-only RBAC preset." },
];

function makeConnection(overrides: Partial<HerokuConnection> = {}): HerokuConnection {
  return {
    access: operator,
    configured: true,
    hasTokenFile: true,
    disconnected: false,
    health: "verified",
    scopes: defaultScopes,
    connection: {
      targetId,
      targetName: "Northwind Platform",
      plan: "enterprise",
      parameters: emptyParameters({
        productionApps: ["payments-api"],
        leaverGraceDays: 7,
      }),
      connectedAt,
      connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
    },
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-07T09:00:00Z",
    running: false,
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

function testRow(page: Page, title: string) {
  return page.getByRole("table", { name: "Heroku tests" }).getByRole("row").filter({ hasText: title });
}

test("shows connection facts, test results, parameters, and read-only scopes without exposing internal IDs", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: makeConnection() });
  });

  await page.goto("/heroku");
  await expect(page.getByRole("heading", { name: "Heroku", level: 1 })).toBeVisible();

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Northwind Platform");
  await expect(facts).toContainText("Enterprise");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime='${finishedAt}']`)).toHaveCount(1);

  const mfaRow = testRow(page, "Every Heroku Team admin and Enterprise Account manager uses MFA or SSO");
  await expect(mfaRow.getByRole("link", { name: /Every Heroku Team admin/ }))
    .toHaveAttribute("href", "/tests?rule=heroku-admins-mfa-or-sso");
  await expect(mfaRow).toContainText("Passed");
  await expect(mfaRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-heroku-admins-mfa/);

  const lockedRow = testRow(page, "Production Heroku Team apps are locked");
  await expect(lockedRow).toContainText("Failed");
  await expect(lockedRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-heroku-team-apps-locked/);

  const auditRow = testRow(page, "Heroku Enterprise Audit Trail is active");
  await expect(auditRow).toContainText("Insufficient evidence");

  const paramsRegion = page.getByRole("region", { name: "Rule parameters" });
  await expect(paramsRegion).toContainText("payments-api");
  await expect(paramsRegion).toContainText("7 days");

  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText("Priya Shah");
  await expect(accessRegion.getByRole("list", { name: "Heroku access" }).getByRole("listitem")).toHaveCount(3);
  await expect(accessRegion).toContainText("identity");
  await expect(accessRegion).toContainText("read");

  await expect(page.getByText(targetId)).toHaveCount(0);
  expect(reads).toBe(1);
  await expectAccessible(page);
});

test("connects Heroku via server token file with empty or explicit plan payload and handles 409 refusals", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({
    health: "not_configured",
    connection: null,
    schedule: null,
    nextRunAt: null,
    latestRun: null,
  });
  const posts: unknown[] = [];
  let failOnce = true;

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/connect`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    posts.push(body);
    if (failOnce) {
      failOnce = false;
      return route.fulfill({ status: 409, json: { error: "heroku_token_refused" } });
    }
    current = makeConnection({
      health: "configured",
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      connection: {
        ...makeConnection().connection!,
        plan: (body.plan as "enterprise" | undefined) ?? "teams",
        parameters: emptyParameters(),
      },
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/heroku");
  await expect(page.getByRole("button", { name: "Connect Heroku" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);

  await page.getByRole("button", { name: "Connect Heroku" }).click();
  const dialog = page.getByRole("dialog", { name: "Connect Heroku" });
  await expect(dialog).toBeVisible();

  // First attempt fails with 409: dialog stays open, shows alert without raw API code.
  await dialog.getByRole("button", { name: "Connect Heroku" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog).not.toContainText("heroku_token_refused");
  expect(posts).toEqual([{}]);

  // Second attempt selects an explicit plan tier and sends only schema-allowed fields.
  await dialog.getByRole("combobox", { name: /Plan tier/ }).click();
  await page.getByRole("option", { name: "Enterprise" }).click();
  await dialog.getByRole("button", { name: "Connect Heroku" }).click();
  await expect(dialog).toBeHidden();
  await expect(notifications(page)).toContainText(/connected/i);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Platform");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Enterprise");
  await expect(page.getByRole("button", { name: "Run now" })).toBeVisible();
  expect(posts).toEqual([{}, { plan: "enterprise" }]);
  await expectAccessible(page);
});

test("verifies the stored connection and reports 409 token refusal without exposing error codes", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({ health: "configured" });
  let verifyCalls = 0;

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/verify`, (route) => {
    verifyCalls += 1;
    expect(route.request().method()).toBe("POST");
    if (verifyCalls === 1) {
      current = makeConnection({ health: "verified" });
      return route.fulfill({ json: current });
    }
    current = makeConnection({ health: "revoked" });
    return route.fulfill({ status: 409, json: { error: "heroku_token_refused" } });
  });

  await page.goto("/heroku");
  const verifyButton = page.getByRole("region", { name: "Access" }).getByRole("button", { name: "Verify connection" });
  await verifyButton.click();
  await expect(notifications(page)).toContainText(/verified/i);
  expect(verifyCalls).toBe(1);

  await verifyButton.click();
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByText("heroku_token_refused")).toHaveCount(0);
  await expect(page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) }))
    .toContainText("Needs attention");
  expect(verifyCalls).toBe(2);
});

test("runs Heroku tests on demand and handles 409 run-in-progress conflicts", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({ latestRun: null });
  let calls = 0;

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    calls += 1;
    expect(route.request().method()).toBe("POST");
    if (calls === 1) {
      current = makeConnection({ latestRun: makeRun() });
      return route.fulfill({ json: current });
    }
    return route.fulfill({ status: 409, json: { error: "heroku_run_in_progress" } });
  });

  await page.goto("/heroku");
  await expect(page.getByRole("button", { name: "Run now" })).toBeVisible();
  await page.getByRole("button", { name: "Run now" }).click();

  await expect(notifications(page)).toContainText(/ran/i);
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(testRow(page, "Every Heroku Team admin")).toContainText("Passed");
  expect(calls).toBe(1);

  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText(/in progress/i);
  await expect(page.getByText("heroku_run_in_progress")).toHaveCount(0);
  expect(calls).toBe(2);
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

  await page.goto("/heroku");
  const readsBeforeRun = reads;
  await page.getByRole("button", { name: "Run again" }).click();
  const toast = notifications(page);
  await expect(toast.getByText(/paused/i)).toBeVisible();
  await expect(toast.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByText("collection_paused")).toHaveCount(0);
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeRun);

  await page.getByRole("region", { name: "Access" }).getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText(/paused/i);
  await expect(page.getByText("collection_paused")).toHaveCount(0);

  await page.getByRole("button", { name: "Heroku connection actions" }).click();
  await page.getByRole("menuitem", { name: "Change plan" }).click();
  const planDialog = page.getByRole("dialog", { name: "Change Heroku plan" });
  await planDialog.getByRole("button", { name: "Save plan" }).click();
  await expect(planDialog.getByRole("alert")).toContainText(/paused/i);
  await expect(planDialog).not.toContainText("collection_paused");
});

test("enables, edits, and disables the Heroku schedule with schema-exact payloads", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({ schedule: null, nextRunAt: null });
  const posts: unknown[] = [];

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-06T21:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/heroku");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");
  await expect(facts).toContainText("Not scheduled");

  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  const interval = dialog.getByLabel("Interval (hours)");
  await expect(interval).toHaveValue("24");
  await interval.fill("169");
  await expect(dialog.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await interval.fill("12");
  await dialog.getByRole("button", { name: "Enable schedule" }).click();

  await expect(dialog).toBeHidden();
  await expect(facts).toContainText("Every 12 hours");
  expect(posts).toEqual([{ intervalHours: 12, enabled: true }]);

  const menu = page.getByRole("button", { name: "Heroku connection actions" });
  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const edit = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(edit.getByLabel("Interval (hours)")).toHaveValue("12");
  await edit.getByRole("button", { name: "Cancel" }).click();
  await expect(edit).toBeHidden();

  await menu.click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(facts).toContainText("Off");
  expect(posts).toEqual([
    { intervalHours: 12, enabled: true },
    { intervalHours: 12, enabled: false },
  ]);
  await expectAccessible(page);
});

test("handles 409 connector_disconnected on schedule save by reporting in the dialog and refreshing", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  let current = makeConnection({ schedule: null, nextRunAt: null });

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(`${path}/schedule`, (route) => {
    current = makeConnection({ disconnected: true, connection: null, schedule: null, nextRunAt: null, health: "not_configured" });
    return route.fulfill({ status: 409, json: { error: "connector_disconnected" } });
  });

  await page.goto("/heroku");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  const before = reads;
  await dialog.getByRole("button", { name: "Enable schedule" }).click();

  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog).not.toContainText("connector_disconnected");
  await expect.poll(() => reads).toBeGreaterThan(before);
});

test("handles 404 on verify when no stored connection exists and refreshes state", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  let current = makeConnection();

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(`${path}/verify`, (route) => {
    current = makeConnection({ connection: null, health: "not_configured", schedule: null, nextRunAt: null });
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/heroku");
  const before = reads;
  await page.getByRole("region", { name: "Access" }).getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByText("not_found")).toHaveCount(0);
  await expect.poll(() => reads).toBeGreaterThan(before);
});

test("handles 403 role_not_allowed on write actions without firing a misleading failure toast", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: makeConnection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

  await page.goto("/heroku");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page).getByText(/could not run/i)).toHaveCount(0);
});

test("edits rule parameters in the drawer, validates bounds, and preserves schedule state", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection({
    schedule: { enabled: false, intervalHours: 24 },
    nextRunAt: null,
    connection: {
      ...makeConnection().connection!,
      parameters: emptyParameters(),
    },
  });
  const posts: unknown[] = [];

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as {
      intervalHours: number;
      enabled: boolean;
      parameters?: HerokuParameters;
    };
    posts.push(body);
    current = {
      ...current,
      connection: {
        ...current.connection!,
        parameters: body.parameters ?? current.connection!.parameters,
      },
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/heroku");
  await page.getByRole("button", { name: "Edit parameters" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit rule parameters" });
  await expect(drawer).toBeVisible();

  await drawer.getByLabel("Min IPv4 CIDR prefix length").fill("33");
  await expect(drawer.getByRole("button", { name: "Save parameters" })).toBeDisabled();
  await drawer.getByLabel("Min IPv4 CIDR prefix length").fill("24");

  await drawer.getByLabel("Min team admins").fill("5");
  await drawer.getByLabel("Max team admins").fill("2");
  await expect(drawer.getByRole("button", { name: "Save parameters" })).toBeDisabled();
  await drawer.getByLabel("Max team admins").fill("6");

  await drawer.getByLabel("Production apps").fill("Payments-API, billing-worker");
  await drawer.getByRole("button", { name: "Save parameters" }).click();

  await expect(drawer).toBeHidden();
  expect(posts).toHaveLength(1);
  expect(posts[0]).toMatchObject({
    intervalHours: 24,
    enabled: false,
    parameters: {
      productionApps: ["payments-api", "billing-worker"],
      minTeamAdmins: 5,
      maxTeamAdmins: 6,
      minIpv4PrefixLength: 24,
    },
  });
  const paramsRegion = page.getByRole("region", { name: "Rule parameters" });
  await expect(paramsRegion).toContainText("payments-api, billing-worker");
  await expect(paramsRegion).toContainText("/24");
});

test("checkbox parameters send true when checked, null when unchecked, preserve untouched API false, and treat undefined as unset", async ({ page }) => {
  await mockSession(page, operator);
  const initialParams = emptyParameters({
    failOnDeprecatedStack: null,
    requireProductionHa: false,
  });
  const paramsWithUndefined: Record<string, unknown> = { ...initialParams };
  delete paramsWithUndefined.failOnAllowlistExceptions;

  let current = makeConnection({
    connection: {
      ...makeConnection().connection!,
      parameters: paramsWithUndefined as unknown as HerokuParameters,
    },
  });
  const posts: { intervalHours: number; enabled: boolean; parameters?: HerokuParameters }[] = [];

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as {
      intervalHours: number;
      enabled: boolean;
      parameters?: HerokuParameters;
    };
    posts.push(body);
    current = {
      ...current,
      connection: {
        ...current.connection!,
        parameters: body.parameters ?? current.connection!.parameters,
      },
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/heroku");
  await page.getByRole("button", { name: "Edit parameters" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit rule parameters" });
  await expect(drawer).toBeVisible();

  const deprecatedBox = drawer.getByRole("checkbox", { name: /Fail on deprecated stacks/ });
  const haBox = drawer.getByRole("checkbox", { name: /Require production Postgres HA/ });
  const allowlistBox = drawer.getByRole("checkbox", { name: /Fail on add-on allowlist exceptions/ });

  await expect(deprecatedBox).not.toBeChecked();
  await expect(haBox).not.toBeChecked();
  await expect(allowlistBox).not.toBeChecked();

  // Check and save: sends true, preserves untouched explicit false, and treats undefined as unset (null).
  await deprecatedBox.check();
  await drawer.getByRole("button", { name: "Save parameters" }).click();
  await expect(drawer).toBeHidden();

  expect(posts).toHaveLength(1);
  expect(posts[0]?.parameters?.failOnDeprecatedStack).toBe(true);
  expect(posts[0]?.parameters?.requireProductionHa).toBe(false);
  expect(posts[0]?.parameters?.failOnAllowlistExceptions).toBeNull();

  // Reopen, uncheck, and save: sends null (never false) while untouched explicit false still survives.
  await page.getByRole("button", { name: "Edit parameters" }).click();
  await expect(drawer).toBeVisible();
  await expect(deprecatedBox).toBeChecked();
  await deprecatedBox.uncheck();
  await drawer.getByRole("button", { name: "Save parameters" }).click();
  await expect(drawer).toBeHidden();

  expect(posts).toHaveLength(2);
  expect(posts[1]?.parameters?.failOnDeprecatedStack).toBeNull();
  expect(posts[1]?.parameters?.requireProductionHa).toBe(false);
  expect(posts[1]?.parameters?.failOnAllowlistExceptions).toBeNull();
});

test("preserves unsaved edits in the rule parameters drawer during a background refetch", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  let current = makeConnection({
    connection: {
      ...makeConnection().connection!,
      targetName: "Northwind Platform",
      parameters: emptyParameters({
        productionApps: ["payments-api"],
        leaverGraceDays: 7,
      }),
    },
  });
  const posts: { intervalHours: number; enabled: boolean; parameters?: HerokuParameters }[] = [];

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as {
      intervalHours: number;
      enabled: boolean;
      parameters?: HerokuParameters;
    };
    posts.push(body);
    current = {
      ...current,
      connection: {
        ...current.connection!,
        parameters: body.parameters ?? current.connection!.parameters,
      },
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/heroku");
  await page.getByRole("button", { name: "Edit parameters" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit rule parameters" });
  await expect(drawer).toBeVisible();

  const appsInput = drawer.getByLabel("Production apps");
  const deprecatedBox = drawer.getByRole("checkbox", { name: /Fail on deprecated stacks/ });
  await appsInput.fill("checkout-api, worker-service");
  await deprecatedBox.check();

  // Trigger a background refetch returning fresh server data while the drawer stays open.
  current = makeConnection({
    connection: {
      ...makeConnection().connection!,
      targetName: "Northwind Refreshed",
      parameters: emptyParameters({
        productionApps: ["server-updated-app"],
        leaverGraceDays: 30,
        failOnDeprecatedStack: null,
      }),
    },
  });
  const beforeRefetch = reads;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => reads).toBeGreaterThan(beforeRefetch);
  await expect(page.getByText("Northwind Refreshed")).toBeAttached();

  // Unsaved edits must survive the background refetch and submit cleanly.
  await expect(appsInput).toHaveValue("checkout-api, worker-service");
  await expect(deprecatedBox).toBeChecked();
  await drawer.getByRole("button", { name: "Save parameters" }).click();
  await expect(drawer).toBeHidden();

  expect(posts).toHaveLength(1);
  expect(posts[0]?.parameters?.productionApps).toEqual(["checkout-api", "worker-service"]);
  expect(posts[0]?.parameters?.failOnDeprecatedStack).toBe(true);
});

test("surfaces a parameters error rather than schedule copy when saving rule parameters fails", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  let attempt = 0;

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: makeConnection() });
  });
  await page.route(`${path}/schedule`, (route) => {
    attempt += 1;
    if (attempt === 1) {
      return route.fulfill({ status: 500, json: { error: "internal" } });
    }
    if (attempt === 2) {
      return route.fulfill({ status: 400, json: { error: "invalid_min_archive_months" } });
    }
    return route.fulfill({ status: 409, json: { error: "connector_disconnected" } });
  });

  await page.goto("/heroku");
  await page.getByRole("button", { name: "Edit parameters" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit rule parameters" });
  await expect(drawer).toBeVisible();

  await drawer.getByLabel("Production apps").fill("payments-api, billing-worker");
  await drawer.getByRole("button", { name: "Save parameters" }).click();

  const alert = drawer.getByRole("alert");
  await expect(alert).toBeVisible();
  await expect(alert).toContainText(/parameter/i);
  await expect(alert).not.toContainText(/schedule/i);
  await expect(alert).not.toContainText("internal");
  await expect(drawer.getByLabel("Production apps")).toHaveValue("payments-api, billing-worker");

  // Parameter validation errors continue to map without schedule copy or raw error codes.
  await drawer.getByRole("button", { name: "Save parameters" }).click();
  await expect(alert).toContainText(/archive/i);
  await expect(alert).not.toContainText("invalid_min_archive_months");

  // connector_disconnected continues to map and triggers a refresh without schedule copy.
  const before = reads;
  await drawer.getByRole("button", { name: "Save parameters" }).click();
  await expect(alert).toContainText(/disconnected/i);
  await expect(alert).not.toContainText(/schedule/i);
  await expect(alert).not.toContainText("connector_disconnected");
  await expect.poll(() => reads).toBeGreaterThan(before);
});

test("disconnect confirms from the header menu, deletes the connection while keeping earlier results, and links to Setup check and Connectors", async ({ page }) => {
  await mockSession(page, operator);
  let current = makeConnection();
  let disconnectCalls = 0;

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/disconnect`, (route) => {
    disconnectCalls += 1;
    expect(route.request().method()).toBe("POST");
    current = makeConnection({
      connection: null,
      disconnected: true,
      health: "not_configured",
      schedule: { enabled: false, intervalHours: 24 },
      nextRunAt: null,
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/heroku");
  // Disconnect must never appear as a visible button outside MoreMenu.
  await expect(page.getByRole("button", { name: "Disconnect" })).toHaveCount(0);

  const menu = page.getByRole("button", { name: "Heroku connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const confirm = page.getByRole("alertdialog", { name: /Disconnect/ });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();

  expect(disconnectCalls).toBe(1);
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: /disconnected/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Reconnect Heroku" })).toBeVisible();
  // Earlier run results stay visible after disconnect.
  await expect(testRow(page, "Every Heroku Team admin")).toContainText("Passed");
});

test("shows run failure and incomplete coverage notices without exposing API error codes", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: makeConnection({
      health: "revoked",
      latestRun: makeRun({ complete: false, failure: "token_refused", checks: [] }),
    }),
  }));

  await page.goto("/heroku");
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible();
  await expect(page.getByText("token_refused")).toHaveCount(0);
});

test("handles 401 session expiry by returning to sign-in and withdrawing connection content", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: makeConnection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));

  await page.goto("/heroku");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("handles 404 on load with an error alert and Retry button", async ({ page }) => {
  await mockSession(page, operator);
  let calls = 0;
  await page.route(path, (route) => {
    calls += 1;
    if (calls === 1) return route.fulfill({ status: 404, json: { error: "not_found" } });
    return route.fulfill({ json: makeConnection() });
  });

  await page.goto("/heroku");
  const main = page.getByRole("main");
  await expect(main.getByRole("alert")).toBeVisible();
  await main.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Platform");
  expect(calls).toBeGreaterThanOrEqual(2);
});

test("a refresh failure keeps loaded results visible and Retry recovers", async ({ page }) => {
  await mockSession(page, operator);
  let failing = false;
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return failing
      ? route.fulfill({ status: 500, json: { error: "internal" } })
      : route.fulfill({ json: makeConnection() });
  });

  await page.goto("/heroku");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Platform");

  failing = true;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  const main = page.getByRole("main");
  const notice = main.getByRole("status").filter({ has: page.getByRole("button", { name: "Retry" }) });
  const retry = main.getByRole("button", { name: "Retry" });
  await expect(notice).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Platform");

  failing = false;
  const before = reads;
  await retry.click();
  await expect(notice).toBeHidden();
  expect(reads).toBeGreaterThan(before);
});

test("a malformed payload becomes a load failure instead of crashing the page", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: { ...makeConnection(), latestRun: { trigger: "invalid" } },
  }));

  await page.goto("/heroku");
  await expect(page.getByRole("main").getByRole("alert")).toBeVisible({ timeout: 20_000 });
});

test("an operator whose server has no Heroku configuration sees Not set up and no actions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: makeConnection({
      configured: false,
      hasTokenFile: false,
      health: "not_configured",
      connection: null,
      schedule: null,
      nextRunAt: null,
      latestRun: null,
    }),
  }));

  await page.goto("/heroku");
  const group = page.getByRole("group", { name: "Heroku" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("button", { name: /Connect Heroku|Run (now|again)|Enable schedule/ })).toHaveCount(0);
  await expectAccessible(page);
});

for (const member of [reviewer, participant, controlOwner, complianceManager]) {
  const label = "presets" in member ? member.presets.join(", ") : member.role;
  test(`non-operator (${label}) is refused access to /heroku and triggers zero Heroku API reads`, { tag: "@matrix" }, async ({ page }) => {
    await mockSession(page, member);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/?view=heroku");
    await expect(page.getByRole("button", { name: /Connect Heroku|Run (now|again)|Enable schedule/ })).toHaveCount(0);
    if (member.role === "participant" || "presets" in member) {
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    }
    expect(reads).toBe(0);
  });
}

test("the Connectors table links Heroku to /heroku", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  const herokuInventory: Connector = {
    provider: "heroku",
    collection: "connected",
    health: "healthy",
    healthReason: null,
    resources: [targetId],
    secretReference: { source: "file", reference: "/run/secrets/heroku_token" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: null,
    lastAttemptAt: finishedAt,
    lastCompleteRunAt: finishedAt,
    lastRunCoverage: "complete",
    nextRunAt: "2026-12-07T09:00:00Z",
    collectedResource: null,
    secretProblem: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
  };
  await page.route(/\/api\/connectors\/inventory$/, (route) =>
    route.fulfill({ json: { access: operator, connectors: [herokuInventory] } }));

  await page.goto("/connectors");
  const row = page.getByRole("table", { name: "Connectors" }).getByRole("row").filter({ hasText: "Heroku" });
  await expect(row.getByRole("link", { name: "Heroku", exact: true })).toHaveAttribute("href", "/heroku");
});
