import { expect, test, type Page } from "@playwright/test";
import { connectorTables, openConnectorGroups } from "./support/connectorList";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type {
  VercelCheckSummary,
  VercelConnection,
  VercelPermission,
  VercelRun,
} from "../src/vercel-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";
import { connectorPeekSecret, coverageNaming, mockConnectorCoverage } from "./support/connectorCoverage";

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

const path = "**/api/connectors/vercel";
const finishedAt = "2026-12-07T09:00:00Z";
const nextRunAt = "2026-12-08T09:00:00Z";
const teamId = "team_northwind";

const PERMISSIONS: readonly [string, string][] = [
  ["team:read", "Team billing plan, deployment protection defaults and production secret policy."],
  ["teamFellowMembership:list", "Confirmed team members, OWNER counts and pending invitations for leaver removal checks."],
  ["samlConfig:read", "SAML Single Sign-On connection status and enforcement flag on the team object."],
  ["drain:list,read", "Enterprise Audit Log Drains covering the audit_log schema and their delivery health."],
  ["project:list,read", "Team projects, Git Fork Protection, Deployment Protection and project inventory."],
  ["ipBlocking:list,read", "Each project's active Vercel Web Application Firewall (WAF) configuration."],
  ["defaultDeploymentProtection:read", "Team-level default Deployment Protection settings for preview deployments."],
  ["domainCertificate:list,read", "Active TLS certificates issued for or uploaded to the team and their expiration times."],
  ["projectDomain:list,read", "Verified custom domains configured on each project."],
  ["projectEnvVars:list,read", "Project environment variable metadata only (never values)."],
  ["sharedEnvVars:list,read", "Team shared environment variable metadata only (never values)."],
];

const CHECKS: VercelCheckSummary[] = [
  {
    ruleId: "vercel-team-owner-count",
    title: "Vercel team Owner count within allowed range",
    checkId: "check-vercel-owner-count",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "vercel-leavers-removed",
    title: "People who left are removed from the Vercel team",
    checkId: "check-vercel-leavers",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "vercel-saml-sso-enforced",
    title: "SAML Single Sign-On enforced on the Vercel team",
    checkId: "check-vercel-saml",
    outcome: "failed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "vercel-audit-log-drain-enabled-and-healthy",
    title: "Enterprise Audit Log Drain enabled and healthy",
    checkId: "check-vercel-drain",
    outcome: "insufficient_evidence",
    coverage: "unknown",
    coverageReasons: ["out_of_licence"],
  },
  {
    ruleId: "vercel-waf-enabled",
    title: "Vercel Web Application Firewall enabled on every project",
    checkId: "check-vercel-waf",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "vercel-preview-deployment-protection",
    title: "Preview deployments protected on every non-exempt project",
    checkId: "check-vercel-preview",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "vercel-git-fork-protection",
    title: "Git Fork Protection enabled on every Git-connected project",
    checkId: "check-vercel-git-fork",
    outcome: "not_applicable",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "vercel-tls-certificates-valid",
    title: "Active TLS certificates valid for custom domains",
    checkId: "check-vercel-tls",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "vercel-env-no-readable-secrets",
    title: "No secret environment variable stored readable or plaintext",
    checkId: "check-vercel-env-secrets",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "vercel-production-secrets-separated",
    title: "Production secrets separated from preview and development",
    checkId: "check-vercel-prod-secrets",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
];

function permissionsList(missing: string[] = [], unchecked: string[] = []): VercelPermission[] {
  return PERMISSIONS.map(([permission, purpose]) => ({
    permission,
    purpose,
    granted: unchecked.includes(permission) ? null : !missing.includes(permission),
  }));
}

function run(overrides: Partial<VercelRun> = {}): VercelRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-07T08:59:30Z",
    finishedAt,
    complete: true,
    failure: null,
    checks: CHECKS,
    ...overrides,
  };
}

function connection(
  overrides: Partial<VercelConnection> = {},
  missing: string[] = [],
  unchecked: string[] = [],
): VercelConnection {
  return {
    access: operator,
    configured: true,
    target: teamId,
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt,
    running: false,
    permissions: permissionsList(missing, unchecked),
    latestRun: run(),
    ...overrides,
  };
}

function inventoryItem(overrides: Partial<Connector> = {}): Connector {
  return {
    provider: "vercel",
    collection: "connected",
    health: "healthy",
    healthReason: null,
    resources: [teamId],
    secretReference: { source: "file", reference: "/run/secrets/vercel_token" },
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

async function expectNoHorizontalOverflow(page: Page) {
  const { content, viewport } = await page.evaluate(() => ({
    content: document.documentElement.scrollWidth,
    viewport: document.documentElement.clientWidth,
  }));
  expect(content).toBeLessThanOrEqual(viewport);
}

function testRow(page: Page, title: string) {
  return page.getByRole("table", { name: "Vercel tests" }).getByRole("row").filter({ hasText: title });
}

test("configured Vercel page shows connection facts, all ten checks with links, and permission states", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection({}, [], ["drain:list,read"]) });
  });
  await page.goto("/vercel");

  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("heading", { name: "Vercel", level: 1 })).toBeVisible();
  await expect(header).toContainText("Connected");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText(teamId);
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime='${finishedAt}']`)).toHaveCount(1);
  await expect(facts.locator(`time[datetime='${nextRunAt}']`)).toHaveCount(1);

  for (const check of CHECKS) {
    const row = testRow(page, check.title);
    await expect(row.getByRole("link", { name: check.title })).toHaveAttribute("href", `/tests?rule=${check.ruleId}`);
    await expect(row.getByRole("link", { name: "Open check" })).toHaveAttribute("href", new RegExp(check.checkId));
  }
  await expect(testRow(page, "Vercel team Owner count within allowed range")).toContainText("Passed");
  await expect(testRow(page, "SAML Single Sign-On enforced on the Vercel team")).toContainText("Failed");
  await expect(testRow(page, "Enterprise Audit Log Drain enabled and healthy")).toContainText("Insufficient evidence");
  await expect(testRow(page, "Git Fork Protection enabled on every Git-connected project")).toContainText("Not applicable");

  const accessList = page.getByRole("list", { name: "Vercel access" });
  await expect(accessList.getByRole("listitem")).toHaveCount(PERMISSIONS.length);
  await expect(accessList.getByRole("listitem").filter({ hasText: "team:read" })).toContainText("Granted");
  await expect(accessList.getByRole("listitem").filter({ hasText: "drain:list,read" })).toContainText("Not checked yet");

  expect(reads).toBe(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("legacy view link redirects to /vercel and unconfigured Vercel shows Not set up", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      configured: false,
      target: null,
      health: "not_configured",
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      permissions: permissionsList([], PERMISSIONS.map(([name]) => name)),
    }),
  }));
  await page.goto("/?view=vercel");
  await expect(page).toHaveURL("/vercel");

  const group = page.getByRole("group", { name: "Vercel" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expectAccessible(page);
});

test("Run now posts the signed-in member and shows the run in progress", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({
    latestRun: null,
    permissions: permissionsList([], PERMISSIONS.map(([name]) => name)),
  });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });
  await page.goto("/vercel");

  await expect(testRow(page, "Vercel team Owner count within allowed range")).toContainText("Not run");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();

  await expect(page.getByRole("region", { name: "Tests" }).getByText("Run in progress").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("schedule enable, edit and disable send the operator payload and update the connection", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ schedule: null, nextRunAt: null });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? nextRunAt : null,
    };
    return route.fulfill({ json: current });
  });
  const member = { workspaceId: operator.workspaceId, memberId: operator.memberId };

  await page.goto("/vercel");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");
  await expect(facts).toContainText("Not scheduled");

  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await dialog.getByLabel("Interval (hours)").fill("169");
  await expect(dialog.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await dialog.getByLabel("Interval (hours)").fill("12");
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(facts).toContainText("Every 12 hours");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  const menu = page.getByRole("button", { name: "Vercel connection actions" });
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

  expect(posts).toEqual([
    { ...member, intervalHours: 12, enabled: true },
    { ...member, intervalHours: 6, enabled: true },
    { ...member, intervalHours: 6, enabled: false },
  ]);
});

test("header menu links to Setup check, and Disconnect and Reconnect call inventory endpoints", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection();
  let disconnects = 0;
  let reconnects = 0;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route("**/api/connectors/inventory/vercel/disconnect", (route) => {
    disconnects += 1;
    current = connection({ disconnected: true, nextRunAt: null });
    return route.fulfill({
      json: {
        access: operator,
        connector: inventoryItem({
          collection: "disconnected",
          health: "disconnected",
          nextRunAt: null,
          disconnected: {
            at: "2026-12-07T10:00:00Z",
            by: { id: operator.memberId, displayName: "Priya Shah", active: true },
          },
        }),
      },
    });
  });
  await page.route("**/api/connectors/inventory/vercel/reconnect", (route) => {
    reconnects += 1;
    current = connection({ disconnected: false, nextRunAt });
    return route.fulfill({
      json: {
        access: operator,
        connector: inventoryItem({ collection: "connected", health: "healthy", nextRunAt }),
      },
    });
  });

  await page.goto("/vercel");
  const menu = page.getByRole("button", { name: "Vercel connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Workspace settings" })).toHaveAttribute("href", "/settings/workspace?section=server-health");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const confirm = page.getByRole("alertdialog", { name: "Disconnect Vercel?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();
  expect(disconnects).toBe(1);

  const notice = page.getByRole("main").getByRole("status").filter({ hasText: /Vercel is disconnected/i });
  await expect(notice).toBeVisible();
  await expect(notice.getByRole("link", { name: "Connectors" })).toHaveAttribute("href", "/connectors");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await menu.click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  expect(reconnects).toBe(1);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
});

test("refused token and missing permissions surface without raw API failure codes", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection({
    health: "revoked",
    latestRun: run({
      complete: false,
      failure: "token_refused",
      checks: CHECKS.map((check) => ({
        ...check,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
      })),
    }),
    permissions: permissionsList([], PERMISSIONS.map(([name]) => name)),
  });
  await page.route(path, (route) => route.fulfill({ json: current }));

  await page.goto("/vercel");
  await expect(page.getByRole("alert")).toHaveCount(1);
  await expect(page.getByText("token_refused")).toHaveCount(0);
  const accessList = page.getByRole("list", { name: "Vercel access" });
  await expect(accessList.getByRole("listitem").filter({ hasText: "Not checked yet" })).toHaveCount(PERMISSIONS.length);

  current = connection({ health: "degraded" }, ["ipBlocking:list,read"]);
  await page.goto("/vercel");
  await expect(page.getByRole("status").filter({ hasText: "ipBlocking:list,read" })).toBeVisible();
  await expect(accessList.getByRole("listitem").filter({ hasText: "ipBlocking:list,read" })).toContainText("Missing");
  await expect(accessList.getByRole("listitem").filter({ hasText: "team:read" })).toContainText("Granted");

  // Mid-run revocation: GET /v2/teams/{teamId} succeeded (failure is null) before a later endpoint refused the token.
  current = connection({
    health: "revoked",
    latestRun: run({
      complete: false,
      failure: null,
      checks: CHECKS.map((check) => ({
        ...check,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
      })),
    }),
  }, ["samlConfig:read"]);
  await page.goto("/vercel");
  await expect(page.getByRole("alert")).toHaveCount(1);
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: "samlConfig:read" })).toHaveCount(0);
  await expect(page.getByText("token_refused")).toHaveCount(0);
});

test("handles 409 conflicts and 404 on run and schedule without exposing API codes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  let runError: { status: number; code: string } = { status: 409, code: "vercel_run_in_progress" };
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection({ schedule: null, nextRunAt: null }) });
  });
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: runError.status, json: { error: runError.code } }));
  await page.route(`${path}/schedule`, (route) => route.fulfill({ status: 409, json: { error: "collection_paused" } }));

  await page.goto("/vercel");
  for (const next of [
    { status: 409, code: "vercel_run_in_progress" },
    { status: 409, code: "connector_disconnected" },
    { status: 409, code: "collection_paused" },
    { status: 404, code: "not_found" },
  ]) {
    runError = next;
    const before = reads;
    await page.getByRole("button", { name: "Run again" }).click();
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
    await expect(page.getByText(next.code)).toHaveCount(0);
    await expect.poll(() => reads).toBeGreaterThan(before);
    await dismissToasts(page);
  }

  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(page.getByText("collection_paused")).toHaveCount(0);
});

test("load failure recovers on Retry, refresh failure keeps last data, and malformed payload fails cleanly", async ({ page }) => {
  await mockSession(page, operator);
  let mode: "fail" | "ok" | "malformed" = "fail";
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    if (mode === "fail") return route.fulfill({ status: 500, json: { error: "internal" } });
    if (mode === "malformed") return route.fulfill({ json: { configured: "yes" } });
    return route.fulfill({ json: connection() });
  });

  await page.goto("/vercel");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  mode = "ok";
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();

  mode = "fail";
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  const refreshWarning = page.getByRole("status").filter({ has: page.getByRole("button", { name: "Retry" }) });
  await expect(refreshWarning).toBeVisible();
  await expect(testRow(page, "Vercel team Owner count within allowed range")).toBeVisible();

  mode = "ok";
  const before = reads;
  await refreshWarning.getByRole("button", { name: "Retry" }).click();
  await expect(refreshWarning).toHaveCount(0);
  expect(reads).toBeGreaterThan(before);

  mode = "malformed";
  await page.goto("/vercel");
  await expect(page.getByRole("alert")).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);
});

test("401 on Run again returns to sign-in and 403 revalidates session access", async ({ page }) => {
  let currentAccess: WorkspaceAccess = operator;
  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 401, json: { error: "unauthorized" } }));

  await page.goto("/vercel");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);

  await page.unroute(`${path}/runs`);
  await page.route(`${path}/runs`, (route) => {
    currentAccess = reviewer;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  currentAccess = operator;
  await page.goto("/vercel");
  await expect(page.getByRole("region", { name: "Tests" })).toBeVisible();
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
});

const nonAdminMembers: readonly WorkspaceAccess[] = [reviewer, participant, controlOwner, complianceManager];
for (const member of nonAdminMembers) {
  const label = member.presets ? member.presets.join(", ") : member.role;
  test(`non-admin member (${label}) cannot open Vercel and sends zero connector requests`, async ({ page }) => {
    await mockSession(page, member);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/vercel");
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Vercel", exact: true })).toHaveCount(0);
    expect(reads).toBe(0);
  });
}

test("Connectors table lists Vercel, links to /vercel and shows its token file reference", async ({ page }) => {
  await mockSession(page, operator);
  await mockConnectorCoverage(page, coverageNaming(["vercel"]));
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({
    json: { access: operator, connectors: [inventoryItem()] },
  }));
  await page.goto("/connectors");
  await openConnectorGroups(page);
  const row = connectorTables(page).getByRole("row").filter({ hasText: "Vercel" });
  await expect(row.getByRole("link", { name: "Vercel", exact: true })).toHaveAttribute("href", "/vercel");
  await expect(await connectorPeekSecret(page, "Vercel")).toContainText("vercel_token");
  await expectNoHorizontalOverflow(page);
});
