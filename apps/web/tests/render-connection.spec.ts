import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { ControlApiError } from "../src/controls/transport";
import {
  renderFailureResult,
  renderOverlayError,
  shouldCloseRenderOverlay,
  type RenderActionResult,
} from "../src/render-connection/actionResult";
import { RENDER_RULES } from "../src/render-connection/rules";
import type { RenderConnection, RenderParameters, RenderPlan, RenderRun, RenderScope } from "../src/render-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";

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

const path = "**/api/connectors/render";
const finishedAt = "2026-12-07T09:00:00Z";
const connectedAt = "2026-12-06T12:00:00Z";

const defaultParameters: RenderParameters = {
  allowedMemberDomains: ["northwind.example"],
  approvedExternalCidrs: null,
  approvedExternalEmails: null,
  approvedGlobalEnvGroupIds: null,
  approvedPublicServiceIds: null,
  auditLogLookbackDays: 30,
  excludedPostgresIds: null,
  excludedResourceIds: null,
  excludedServiceIds: null,
  excludedStaticSiteIds: null,
  includePreviews: null,
  initialBackupGraceHours: null,
  isolatedEnvironmentIds: null,
  leaverGraceDays: 7,
  maxAdmins: 5,
  maxCredentialAgeDays: null,
  maxSnapshotAgeHours: null,
  minAdmins: 1,
  minAllowedPrefixLength: null,
  minHstsMaxAgeSeconds: null,
  minRecoveryWindowDays: null,
  minimumKeyValueMajorVersion: null,
  minimumSupportedPostgresMajorVersion: null,
  orgAuditLogLookbackDays: null,
  persistentKeyValueIds: null,
  productionEnvironmentIds: null,
  productionServiceIds: null,
  protectedEnvironmentIds: null,
  protectedEnvironmentNamePatterns: null,
  requiredPersistenceModes: null,
  restrictedEnvironmentIds: null,
  restrictedServiceIds: null,
  staleCredentialGraceDays: null,
  verificationGraceHours: null,
};

const defaultScopes: readonly [string, string][] = [
  ["Workspaces > Members, notifications, webhooks, and log and metric streams: Read", "Reads workspace owner, members, IP rules, and log streams."],
  ["Audit logs > Read workspace audit logs: Read", "Reads workspace audit logs on Pro, Scale, and Enterprise workspaces."],
  ["Organization Audit log API key", "Optional dedicated read-only key for organization audit logs."],
  ["Services > Web and private services, static sites, background workers, and cron jobs: Read", "Reads service inventory, deploy triggers, domains, and disks."],
  ["Postgres > Postgres instances: Read", "Reads Postgres instances, IP allow lists, PITR, HA, and versions."],
  ["Key Value > Key Value instances: Read", "Reads Key Value instances, IP allow lists, and persistence settings."],
  ["Projects > Projects and environments: Read", "Reads projects, environments, protection, and network isolation."],
  ["Environment groups > Environment groups: Read", "Reads environment group metadata without secret values."],
];

function buildScopes(missing: readonly string[] = [], unchecked = false): RenderScope[] {
  return defaultScopes.map(([scope, purpose]) => ({
    scope,
    purpose,
    granted: unchecked ? null : !missing.includes(scope),
  }));
}

function buildRun(overrides: Partial<RenderRun> = {}): RenderRun {
  const checks = RENDER_RULES.map((rule, index) => {
    const outcome = index === 0
      ? "passed" as const
      : index === 1
        ? "failed" as const
        : index === 2
          ? "insufficient_evidence" as const
          : "passed" as const;
    return {
      ruleId: rule.ruleId,
      checkId: `check-${rule.ruleId}`,
      outcome,
      description: `Evaluated ${rule.ruleId}`,
    };
  });
  const assessments = checks.map((check) => ({
    ruleId: check.ruleId,
    ruleVersion: `${check.ruleId}@1`,
    outcome: check.outcome,
    coverage: check.outcome === "insufficient_evidence" ? "partial" as const : "complete" as const,
    coverageReasons: check.outcome === "insufficient_evidence" ? ["missing_permission" as const] : [],
    summary: check.description,
  }));
  return {
    trigger: "manual",
    startedAt: "2026-12-07T08:59:30Z",
    finishedAt,
    complete: true,
    failure: null,
    checks,
    receipt: {
      collectorVersion: "render-collector@1",
      inputs: { observedAt: finishedAt },
      assessments,
    },
    ...overrides,
  };
}

function buildConnection(
  overrides: Partial<RenderConnection> = {},
  missingScopes: readonly string[] = [],
): RenderConnection {
  return {
    access: operator,
    configured: true,
    hasTokenFile: true,
    secretReference: "/run/secrets/render_api_key",
    health: "verified",
    disconnected: false,
    connection: {
      targetId: "tea-northwind",
      targetName: "Northwind Engineering",
      plan: "pro",
      orgId: null,
      hasOrgAuditToken: false,
      parameters: defaultParameters,
      connectedAt,
      connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
    },
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-08T09:00:00Z",
    running: false,
    scopes: buildScopes(missingScopes),
    latestRun: buildRun(),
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

test("loads the connected Render workspace, its 29 tests, evidence links, and scopes", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: buildConnection() });
  });

  await page.goto("/render");
  await expect(page.getByRole("heading", { name: "Render", level: 1 })).toBeVisible();

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Northwind Engineering");
  await expect(facts).toContainText("Pro");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime='${finishedAt}']`)).toHaveCount(1);

  const testsTable = page.getByRole("table", { name: "Render tests" });
  await expect(testsTable.getByRole("link", { name: RENDER_RULES[0]!.title })).toHaveAttribute(
    "href",
    `/tests?rule=${RENDER_RULES[0]!.ruleId}`,
  );
  await expect(testsTable.getByRole("link", { name: "Open check" }).first()).toHaveAttribute(
    "href",
    new RegExp(RENDER_RULES[0]!.ruleId),
  );
  await expect(testsTable.getByRole("row").filter({ hasText: RENDER_RULES[1]!.title })).toContainText("Failed");
  await expect(testsTable.getByRole("row").filter({ hasText: RENDER_RULES[2]!.title })).toContainText("Insufficient evidence");

  const accessList = page.getByRole("list", { name: "Render access" });
  await expect(accessList.getByRole("listitem")).toHaveCount(defaultScopes.length);
  await expect(page.getByRole("region", { name: "Access" })).toContainText("Priya Shah");
  expect(reads).toBe(1);
  await expectAccessible(page);
});

test("navigating to /?view=render redirects to /render and loads the connector", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: buildConnection() }));
  await page.goto("/?view=render");
  await expect(page).toHaveURL(/\/render$/);
  await expect(page.getByRole("heading", { name: "Render", level: 1 })).toBeVisible();
});

test("connects Render with exact request payload, validates identifiers, and handles 409 conflicts", async ({ page }) => {
  await mockSession(page, operator);
  let current = buildConnection({
    health: "not_configured",
    connection: null,
    schedule: null,
    nextRunAt: null,
    latestRun: null,
    scopes: buildScopes([], true),
  });
  const connectPosts: unknown[] = [];
  let failConflict = true;

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/connect`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    connectPosts.push(body);
    if (failConflict) {
      return route.fulfill({ status: 409, json: { error: "render_token_refused" } });
    }
    current = buildConnection({
      health: "configured",
      connection: {
        targetId: (body.ownerId as string) ?? "tea-northwind",
        targetName: "Northwind Engineering",
        plan: (body.plan as RenderPlan) ?? "pro",
        orgId: (body.orgId as string) ?? null,
        hasOrgAuditToken: Boolean(body.orgId),
        parameters: defaultParameters,
        connectedAt,
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      scopes: buildScopes([], true),
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/render");
  await page.getByRole("button", { name: "Connect Render" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect Render" });
  await expect(drawer).toBeVisible();

  // Invalid identifier with slash is rejected client-side and never posted.
  const ownerInput = drawer.getByLabel(/^Render workspace ID/);
  await ownerInput.fill("tea/invalid");
  await expect(drawer.getByRole("button", { name: "Connect Render" })).toBeDisabled();
  expect(connectPosts).toHaveLength(0);

  await ownerInput.fill("tea-northwind");
  await drawer.getByLabel(/^Render organization ID/).fill("org-northwind");
  await drawer.getByRole("combobox", { name: /^Workspace plan/ }).click();
  await page.getByRole("option", { name: "Pro", exact: true }).click();

  // First submit hits 409: error shows inside drawer, input stays, no raw code leaked.
  await drawer.getByRole("button", { name: "Connect Render" }).click();
  await expect(drawer.locator("[role='alert']:not([data-astryx-modal-live-region])")).toBeVisible();
  await expect(drawer).not.toContainText("render_token_refused");
  await expect(ownerInput).toHaveValue("tea-northwind");
  expect(connectPosts).toEqual([{
    plan: "pro",
    ownerId: "tea-northwind",
    orgId: "org-northwind",
  }]);

  // Second submit succeeds: drawer closes, connection facts appear.
  failConflict = false;
  await drawer.getByRole("button", { name: "Connect Render" }).click();
  await expect(drawer).toBeHidden();
  await expect(notifications(page)).toContainText(/Render connected/i);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Engineering");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Pro");
});

test("editing a connected Render workspace preserves saved parameters", async ({ page }) => {
  await mockSession(page, operator);
  let current = buildConnection();
  const connectPosts: unknown[] = [];

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/connect`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    connectPosts.push(body);
    current = buildConnection({
      connection: {
        ...current.connection!,
        plan: "scale",
      },
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/render");
  await page.getByRole("button", { name: "Render connection actions" }).click();
  await page.getByRole("menuitem", { name: "Edit connection" }).click();

  const drawer = page.getByRole("dialog", { name: "Edit Render connection" });
  await drawer.getByRole("combobox", { name: /^Workspace plan/ }).click();
  await page.getByRole("option", { name: "Scale", exact: true }).click();
  await drawer.getByRole("button", { name: "Save connection" }).click();

  await expect(drawer).toBeHidden();
  expect(connectPosts).toEqual([{
    plan: "scale",
    ownerId: "tea-northwind",
    parameters: defaultParameters,
  }]);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Scale");
});

test("verifies the connection and handles 409 conflicts without exposing API error codes", async ({ page }) => {
  await mockSession(page, operator);
  let current = buildConnection({ health: "configured" });
  let reads = 0;
  let verifyCalls = 0;
  let failVerify = true;

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(`${path}/verify`, (route) => {
    verifyCalls += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().postData()).toBeNull();
    if (failVerify) {
      current = buildConnection({ health: "revoked" });
      return route.fulfill({ status: 409, json: { error: "render_token_refused" } });
    }
    current = buildConnection({ health: "verified" });
    return route.fulfill({ json: current });
  });

  await page.goto("/render");
  const main = page.getByRole("main");
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(main.getByRole("alert")).toBeVisible();
  await expect(page.getByText("render_token_refused")).toHaveCount(0);
  await expect.poll(() => reads).toBeGreaterThanOrEqual(2);

  failVerify = false;
  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(main.getByRole("alert")).toHaveCount(0);
  await expect(notifications(page)).toContainText(/verified/i);
  expect(verifyCalls).toBe(2);
});

test("runs Render tests and handles 409 run-in-progress and 404 responses", async ({ page }) => {
  await mockSession(page, operator);
  let current = buildConnection({ latestRun: null, scopes: buildScopes([], true) });
  let runCalls = 0;
  let reads = 0;
  let nextStatus: 200 | 409 | 404 = 200;

  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.route(`${path}/runs`, (route) => {
    runCalls += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().postData()).toBeNull();
    if (nextStatus === 409) {
      return route.fulfill({ status: 409, json: { error: "render_run_in_progress" } });
    }
    if (nextStatus === 404) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    current = buildConnection({ latestRun: buildRun() });
    return route.fulfill({ status: 200, json: current });
  });

  await page.goto("/render");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();
  await expect(page.getByRole("button", { name: "Run again" })).toBeVisible();
  await expect(page.getByRole("table", { name: "Render tests" })).toContainText("Failed");

  nextStatus = 409;
  const readsBeforeConflict = reads;
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(notifications(page)).toContainText(/already in progress/i);
  await expect(page.getByText("render_run_in_progress")).toHaveCount(0);
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeConflict);

  nextStatus = 404;
  const readsBefore404 = reads;
  await page.getByRole("button", { name: "Run again" }).click();
  await expect.poll(() => reads).toBeGreaterThan(readsBefore404);
  expect(runCalls).toBe(3);
});

test("409 collection_paused explains paused collection across runs, verify, and connect without Retry or raw codes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: buildConnection() });
  });
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));
  await page.route(`${path}/verify`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));
  await page.route(`${path}/connect`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));

  await page.goto("/render");
  const readsBeforeRun = reads;
  await page.getByRole("button", { name: "Run again" }).click();
  const toast = notifications(page);
  await expect(toast.getByText(/paused/i)).toBeVisible();
  await expect(toast.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(page.getByText("collection_paused")).toHaveCount(0);
  await expect.poll(() => reads).toBeGreaterThan(readsBeforeRun);

  await page.getByRole("button", { name: "Verify connection" }).click();
  await expect(page.getByRole("main").getByRole("alert")).toContainText(/paused/i);
  await expect(page.getByText("collection_paused")).toHaveCount(0);

  await page.getByRole("button", { name: "Render connection actions" }).click();
  await page.getByRole("menuitem", { name: "Edit connection" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit Render connection" });
  await drawer.getByRole("button", { name: "Save connection" }).click();
  await expect(drawer.locator("[role='alert']:not([data-astryx-modal-live-region])")).toContainText(/paused/i);
  await expect(drawer).not.toContainText("collection_paused");
});

test("configures, edits, and disables the Render schedule with exact payloads", async ({ page }) => {
  await mockSession(page, operator);
  let current = buildConnection({ schedule: null, nextRunAt: null });
  const posts: unknown[] = [];

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-08T09:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });

  await page.goto("/render");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");

  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  const interval = dialog.getByLabel("Interval (hours)");
  await interval.fill("169");
  await expect(dialog.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await interval.fill("12");
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(facts).toContainText("Every 12 hours");

  const menu = page.getByRole("button", { name: "Render connection actions" });
  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const edit = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(edit.getByLabel("Interval (hours)")).toHaveValue("12");
  await edit.getByLabel("Interval (hours)").fill("6");
  await edit.getByRole("button", { name: "Save schedule" }).click();
  await expect(edit).toBeHidden();
  await expect(facts).toContainText("Every 6 hours");

  await menu.click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(facts).toContainText("Off");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();

  // Render ScheduleRequest uses deny_unknown_fields: strictly { intervalHours, enabled }.
  expect(posts).toEqual([
    { intervalHours: 12, enabled: true },
    { intervalHours: 6, enabled: true },
    { intervalHours: 6, enabled: false },
  ]);
});

test("schedule 409 conflict reports disconnected state in the dialog and refreshes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: buildConnection({ schedule: null, nextRunAt: null }) });
  });
  await page.route(`${path}/schedule`, (route) =>
    route.fulfill({ status: 409, json: { error: "connector_disconnected" } }));

  await page.goto("/render");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog.locator("[role='alert']:not([data-astryx-modal-live-region])")).toBeVisible();
  await expect(dialog).not.toContainText("connector_disconnected");
  await expect.poll(() => reads).toBeGreaterThanOrEqual(2);
});

test("disconnects Render through the header menu confirmation and keeps recorded results readable", async ({ page }) => {
  await mockSession(page, operator);
  let current = buildConnection();
  let disconnectCalls = 0;

  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/disconnect`, (route) => {
    disconnectCalls += 1;
    expect(route.request().method()).toBe("POST");
    expect(route.request().postData()).toBeNull();
    current = buildConnection({
      health: "not_configured",
      disconnected: true,
      connection: null,
      schedule: { enabled: false, intervalHours: 24 },
      nextRunAt: null,
    });
    return route.fulfill({ json: current });
  });

  await page.goto("/render");
  const menu = page.getByRole("button", { name: "Render connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const confirm = page.getByRole("alertdialog", { name: /Disconnect/ });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();

  expect(disconnectCalls).toBe(1);
  await expect(page.getByRole("button", { name: "Reconnect Render" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Render tests" })).toBeVisible();
});

test("401 on an action returns to sign-in and clears connector content", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: buildConnection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 401, json: { error: "unauthorized" } }));

  await page.goto("/render");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

for (const member of [reviewer, participant]) {
  test(`non-operator role (${member.role}) sees View unavailable on /render and makes no API reads`, async ({ page }) => {
    await mockSession(page, member);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/render");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("link", { name: "Render", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Connect Render" })).toHaveCount(0);
    expect(reads).toBe(0);
  });
}

for (const member of [controlOwner, complianceManager]) {
  const label = member.presets.join(", ");
  test(`member without workspace administration (${label}) has no Render view and makes no API reads`, { tag: "@matrix" }, async ({ page }) => {
    await mockSession(page, member);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });

    await page.goto("/render");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Connect Render" })).toHaveCount(0);
    const narrow = (page.viewportSize()?.width ?? 1440) < 1024;
    if (narrow) await page.getByRole("button", { name: "Open navigation", exact: true }).click();
    const navigation = narrow
      ? page.getByRole("dialog", { name: "Navigation", exact: true })
      : page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(navigation.getByRole("link", { name: "My work" })).toBeVisible();
    await expect(navigation.getByRole("link", { name: "Render", exact: true })).toHaveCount(0);
    expect(reads).toBe(0);
  });
}

test("403 from the Render endpoint triggers session refusal and hides connector data", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  await page.goto("/render");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Connect Render" })).toHaveCount(0);
});

test("404 on load renders unavailable status without offering actions", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/render");
  await expect(page.getByRole("heading", { name: "Render", level: 1 })).toBeVisible();
  await expect(
    page.getByRole("main").getByRole("status").filter({ has: page.getByRole("heading", { level: 2 }) }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Connect Render" })).toHaveCount(0);
});

test("unconfigured server state shows NotSetUp with no actions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: buildConnection({
      configured: false,
      hasTokenFile: false,
      secretReference: null,
      health: "not_configured",
      connection: null,
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      scopes: buildScopes([], true),
    }),
  }));

  await page.goto("/render");
  const group = page.getByRole("group", { name: "Render" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: "Connect Render" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expectAccessible(page);
});

test("load failure and malformed response show Retry and recover cleanly", async ({ page }) => {
  await mockSession(page, operator);
  let mode: "500" | "malformed" | "ok" = "500";
  await page.route(path, (route) => {
    if (mode === "500") return route.fulfill({ status: 500, json: { error: "internal" } });
    if (mode === "malformed") return route.fulfill({ json: { access: operator, configured: "bad" } });
    return route.fulfill({ json: buildConnection() });
  });

  await page.goto("/render");
  const main = page.getByRole("main");
  const alert = main.getByRole("alert");
  const retry = main.getByRole("button", { name: "Retry" });
  await expect(alert).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  mode = "malformed";
  await retry.click();
  await expect(alert).toBeVisible();

  mode = "ok";
  await retry.click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(alert).toHaveCount(0);
});

test("refresh failure keeps loaded results visible and recovers on Retry", async ({ page }) => {
  await mockSession(page, operator);
  let failing = false;
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return failing
      ? route.fulfill({ status: 400, json: { error: "bad_request" } })
      : route.fulfill({ json: buildConnection() });
  });

  await page.goto("/render");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Engineering");

  failing = true;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  const main = page.getByRole("main");
  const notice = main.getByRole("status").filter({ hasText: /\S/ });
  const retry = main.getByRole("button", { name: "Retry" });
  await expect(notice).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Northwind Engineering");

  failing = false;
  const before = reads;
  await retry.click();
  await expect(notice).toBeHidden();
  expect(reads).toBeGreaterThan(before);
});

test("surfaces run failure and missing scopes without leaking raw API failure codes", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: buildConnection({
      health: "revoked",
      latestRun: buildRun({ failure: "token_refused", complete: false }),
      scopes: buildScopes([], true),
    }),
  }));

  await page.goto("/render");
  const main = page.getByRole("main");
  await expect(main.getByRole("alert")).toBeVisible();
  await expect(page.getByText("token_refused")).toHaveCount(0);

  const missingScope = defaultScopes[1]![0];
  await page.unroute(path);
  await page.route(path, (route) => route.fulfill({
    json: buildConnection({}, [missingScope]),
  }));

  await page.goto("/render");
  await expect(main.getByRole("status").filter({ hasText: missingScope })).toBeVisible();
  const accessList = page.getByRole("list", { name: "Render access" });
  await expect(accessList.getByRole("listitem").filter({ hasText: missingScope })).toContainText("Missing");
  await expect(accessList.getByRole("listitem").filter({ hasText: defaultScopes[0]![0] })).toContainText("Granted");
});

test("401 and 403 access failures never close Render overlays or fabricate inline errors", () => {
  for (const status of [401, 403]) {
    let mapped = false;
    const result = renderFailureResult(
      new ControlApiError(status, status === 401 ? "sign_in_required" : "role_not_allowed"),
      () => {
        mapped = true;
        return "Unexpected error";
      },
    );
    expect(result).toEqual({ kind: "access_failure" });
    expect(shouldCloseRenderOverlay(result)).toBe(false);
    expect(renderOverlayError(result)).toBe("");
    expect(mapped).toBe(false);
  }

  const ok: RenderActionResult = { kind: "ok" };
  expect(shouldCloseRenderOverlay(ok)).toBe(true);
  expect(renderOverlayError(ok)).toBe("");

  const conflict = renderFailureResult(new ControlApiError(409, "render_token_refused"), () => "Token refused");
  expect(conflict).toEqual({ kind: "error", message: "Token refused" });
  expect(shouldCloseRenderOverlay(conflict)).toBe(false);
  expect(renderOverlayError(conflict)).toBe("Token refused");
});

test("403 role_not_allowed during connect, schedule, and disconnect triggers session refusal without misleading toasts", async ({ page }) => {
  // 1. Connect drawer -> 403 role_not_allowed
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({
    json: buildConnection({
      health: "not_configured",
      connection: null,
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      scopes: buildScopes([], true),
    }),
  }));
  await page.route(`${path}/connect`, (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

  await page.goto("/render");
  await page.getByRole("button", { name: "Connect Render" }).click();
  const connectDrawer = page.getByRole("dialog", { name: "Connect Render" });
  await connectDrawer.getByLabel(/^Render workspace ID/).fill("tea-northwind");
  await connectDrawer.getByLabel(/^Render organization ID/).fill("org-northwind");
  const readsBeforeConnect = sessionReads;
  await connectDrawer.getByRole("button", { name: "Connect Render" }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBeforeConnect);
  await expect(page.getByText("role_not_allowed")).toHaveCount(0);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);

  // 2. Schedule dialog -> 403 role_not_allowed
  await page.unrouteAll();
  sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({
    json: buildConnection({ schedule: null, nextRunAt: null }),
  }));
  await page.route(`${path}/schedule`, (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

  await page.goto("/render");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const scheduleDialog = page.getByRole("dialog", { name: "Enable schedule" });
  await scheduleDialog.getByLabel("Interval (hours)").fill("12");
  const readsBeforeSchedule = sessionReads;
  await scheduleDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBeforeSchedule);
  await expect(page.getByText("role_not_allowed")).toHaveCount(0);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);

  // 3. Disconnect confirmation -> 403 role_not_allowed
  await page.unrouteAll();
  sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({ json: buildConnection() }));
  await page.route(`${path}/disconnect`, (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

  await page.goto("/render");
  await page.getByRole("button", { name: "Render connection actions" }).click();
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const confirm = page.getByRole("alertdialog", { name: /Disconnect/ });
  await expect(confirm).toBeVisible();
  const readsBeforeDisconnect = sessionReads;
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect.poll(() => sessionReads).toBeGreaterThan(readsBeforeDisconnect);
  await expect(page.getByText("role_not_allowed")).toHaveCount(0);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
});

test("preserves unsaved edits in ConnectRenderDrawer during a background refetch", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  const connectPosts: unknown[] = [];
  await page.route(path, (route) => {
    reads += 1;
    const base = buildConnection();
    const next = buildConnection({
      connection: {
        ...base.connection!,
        targetName: reads >= 2 ? "Northwind Refreshed" : "Northwind Engineering",
        targetId: "tea-northwind",
        orgId: "org-initial",
        plan: "pro",
        parameters: reads >= 2 ? { ...defaultParameters, maxAdmins: 9 } : defaultParameters,
      },
    });
    return route.fulfill({ json: next });
  });
  await page.route(`${path}/connect`, (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    connectPosts.push(body);
    const base = buildConnection();
    return route.fulfill({
      json: buildConnection({
        connection: {
          ...base.connection!,
          targetId: (body.ownerId as string) ?? "tea-northwind",
          orgId: (body.orgId as string) ?? null,
          plan: (body.plan as RenderPlan) ?? "pro",
        },
      }),
    });
  });

  await page.goto("/render");
  await page.getByRole("button", { name: "Render connection actions" }).click();
  await page.getByRole("menuitem", { name: "Edit connection" }).click();

  const drawer = page.getByRole("dialog", { name: "Edit Render connection" });
  const ownerInput = drawer.getByLabel(/^Render workspace ID/);
  const orgInput = drawer.getByLabel(/^Render organization ID/);
  await expect(ownerInput).toHaveValue("tea-northwind");
  await expect(orgInput).toHaveValue("org-initial");

  await ownerInput.fill("tea-edited");
  await orgInput.fill("org-edited");
  await drawer.getByRole("combobox", { name: /^Workspace plan/ }).click();
  await page.getByRole("option", { name: "Scale", exact: true }).click();

  const readsBefore = reads;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => reads).toBeGreaterThan(readsBefore);
  await expect(page.getByText("Northwind Refreshed")).toBeAttached();
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => resolve())));

  await expect(ownerInput).toHaveValue("tea-edited");
  await expect(orgInput).toHaveValue("org-edited");

  await drawer.getByRole("button", { name: "Save connection" }).click();
  await expect(drawer).toBeHidden();
  expect(connectPosts).toEqual([{
    plan: "scale",
    ownerId: "tea-edited",
    orgId: "org-edited",
    parameters: { ...defaultParameters, maxAdmins: 9 },
  }]);
});

test("isolates Postgres credential rotation gap from missing-scope banner and discloses webhook bundling in Access copy", async ({ page }) => {
  await mockSession(page, operator);
  const credRule = RENDER_RULES.find((rule) => rule.ruleId === "render-postgres-credential-rotation");
  expect(credRule).toBeDefined();
  const baseRun = buildRun();
  const isolatedRun = buildRun({
    complete: true,
    checks: baseRun.checks.map((check) => (
      check.ruleId === credRule!.ruleId
        ? { ...check, outcome: "insufficient_evidence" as const, description: "Render denied GET /v1/postgres/dpg-1/credentials (HTTP 403)." }
        : { ...check, outcome: "passed" as const }
    )),
    receipt: {
      ...baseRun.receipt,
      assessments: baseRun.receipt.assessments.map((assessment) => (
        assessment.ruleId === credRule!.ruleId
          ? {
            ...assessment,
            outcome: "insufficient_evidence" as const,
            coverage: "partial" as const,
            coverageReasons: ["missing_permission" as const],
          }
          : {
            ...assessment,
            outcome: "passed" as const,
            coverage: "complete" as const,
            coverageReasons: [],
          }
      )),
    },
  });

  await page.route(path, (route) => route.fulfill({
    json: buildConnection({
      health: "verified",
      scopes: buildScopes(),
      latestRun: isolatedRun,
    }),
  }));

  await page.goto("/render");
  const main = page.getByRole("main");
  await expect(main.getByRole("status").filter({ hasText: /did not grant/i })).toHaveCount(0);
  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).not.toContainText(/non-secret Read rows/i);
  await expect(accessRegion).toContainText(/View webhooks/i);
  const accessList = page.getByRole("list", { name: "Render access" });
  await expect(
    accessList.getByRole("listitem").filter({ hasText: "Postgres > Postgres instances: Read" }),
  ).toContainText("Granted");
  const testsTable = page.getByRole("table", { name: "Render tests" });
  await expect(
    testsTable.getByRole("row").filter({ hasText: credRule!.title }),
  ).toContainText("Insufficient evidence");

  // Unconnected Access copy also avoids claiming "non-secret Read rows" and notes webhook bundling.
  await page.unroute(path);
  await page.route(path, (route) => route.fulfill({
    json: buildConnection({
      health: "not_configured",
      connection: null,
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      scopes: buildScopes([], true),
    }),
  }));

  await page.goto("/render");
  await expect(page.getByRole("region", { name: "Access" })).not.toContainText(/non-secret Read rows/i);
  await expect(page.getByRole("region", { name: "Access" })).toContainText(/View webhooks/i);
});
