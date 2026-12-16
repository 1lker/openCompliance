import { expect, test, type Page } from "@playwright/test";
import { connectorTables, openConnectorGroups } from "./support/connectorList";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { NetlifyCheckSummary, NetlifyConnection, NetlifyRun } from "../src/netlify-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { notifications } from "./support/toast";
import { connectorPeekSecret, coverageNaming, mockConnectorCoverage } from "./support/connectorCoverage";

type Connector = components["schemas"]["ConnectorInventoryItem"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const participant = { workspaceId: "northwind", memberId: "jonas-weber", role: "participant" } satisfies WorkspaceAccess;
const controlOwner = {
  ...operator, memberId: "omar-haddad", presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;
const complianceManager = {
  ...operator, memberId: "mia-chen", presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
} satisfies WorkspaceAccess;

const path = "**/api/connectors/netlify";
const finishedAt = "2026-12-06T09:00:00Z";
const readOnlyWarning = "Netlify does not offer a read-only token, scoped OAuth permissions, or a read-only admin role; a Personal Access Token inherits the creating user's full UI privileges. This connector calls only read-only GET endpoints, but the token can do more—store it securely, set an explicit expiration date, and rotate it regularly.";

const permissions = [
  ["Team Owner or Developer role (account read)", "Reads the Netlify team's plan tier, metadata, and declared owner IDs."],
  ["Team Owner role (members read)", "Lists team members and roles for Owner count, approved Owner roster, and leaver removal checks."],
  ["Team Owner role (audit log read)", "Samples Team Audit Log events on Pro and Enterprise plans."],
  ["Team Owner or Developer role (sites read)", "Lists team sites, HTTPS and Force HTTPS flags, custom domains, and legacy build_settings.env key names."],
  ["Team Owner or Developer role (TLS certificates read)", "Reads custom-domain TLS certificate state, covered domains, and expiry timestamps."],
  ["Team Owner role (env vars read)", "Reads team-level and site-level environment variable metadata and SECRETS_SCAN_* flags."],
  ["Team Owner or Developer role (database snapshots read)", "Lists Netlify Database snapshots on Credit-based plans without calling endpoints that return connection strings."],
] as const;

const checks: NetlifyCheckSummary[] = [
  {
    ruleId: "netlify-owner-count",
    title: "Netlify team Owner count within allowed range",
    checkId: "check-netlify-owner-count",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "netlify-owner-roster-approved",
    title: "Only approved accounts hold the Netlify Owner role",
    checkId: "check-netlify-owner-roster",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "netlify-leavers-removed",
    title: "People who left are removed from Netlify teams",
    checkId: "check-netlify-leavers",
    outcome: "not_applicable",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "netlify-account-audit-log-active",
    title: "Netlify team audit log is active",
    checkId: "check-netlify-audit-log",
    outcome: "insufficient_evidence",
    coverage: "partial",
    coverageReasons: ["out_of_licence"],
  },
  {
    ruleId: "netlify-site-https-enforced",
    title: "Every active Netlify site enforces HTTPS",
    checkId: "check-netlify-https",
    outcome: "failed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "netlify-site-tls-certificate-valid",
    title: "Every Netlify custom-domain site has a valid TLS certificate",
    checkId: "check-netlify-tls",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "netlify-env-sensitive-vars-marked-secret",
    title: "Sensitive Netlify environment variables are marked secret",
    checkId: "check-netlify-env-secret",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "netlify-env-production-secrets-isolated",
    title: "Production Netlify secrets are isolated from non-production contexts",
    checkId: "check-netlify-env-isolated",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "netlify-secrets-scanning-not-disabled",
    title: "Netlify build-time secret scanning is not disabled",
    checkId: "check-netlify-secrets-scan",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "netlify-database-backups-current",
    title: "Netlify Database backups are current",
    checkId: "check-netlify-db-backups",
    outcome: "not_applicable",
    coverage: "complete",
    coverageReasons: [],
  },
];

function run(overrides: Partial<NetlifyRun> = {}): NetlifyRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-06T08:59:30Z",
    finishedAt,
    complete: true,
    failure: null,
    checks,
    ...overrides,
  };
}

function connection(overrides: Partial<NetlifyConnection> = {}, missing: string[] = []): NetlifyConnection {
  return {
    access: operator,
    configured: true,
    target: "northwind-web",
    health: missing.length > 0 ? "degraded" : "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-07T09:00:00Z",
    running: false,
    readOnlyWarning,
    permissions: permissions.map(([permission, purpose]) => ({
      permission,
      purpose,
      granted: !missing.includes(permission),
    })),
    latestRun: run(),
    ...overrides,
  };
}

function inventoryItem(collection: "connected" | "disconnected"): Connector {
  return {
    provider: "netlify",
    collection,
    health: collection === "disconnected" ? "disconnected" : "healthy",
    healthReason: null,
    resources: ["northwind-web"],
    secretReference: { source: "file", reference: "/run/secrets/netlify_token" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: collection === "disconnected"
      ? { at: "2026-12-06T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } }
      : null,
    lastAttemptAt: finishedAt,
    lastCompleteRunAt: finishedAt,
    lastRunCoverage: "complete",
    nextRunAt: collection === "disconnected" ? null : "2026-12-07T09:00:00Z",
    collectedResource: null,
    secretProblem: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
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
  return page.getByRole("table", { name: "Netlify tests" }).getByRole("row").filter({ hasText: title });
}

test("shows team facts, token privilege warning, all ten tests with links, and role permissions", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection() });
  });
  await page.goto("/netlify");

  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("heading", { name: "Netlify", level: 1 })).toBeVisible();
  await expect(header).toContainText("Connected");

  await expect(page.getByRole("status").filter({ hasText: "read-only" })).toContainText(readOnlyWarning);

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("northwind-web");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts.locator(`time[datetime='${finishedAt}']`)).toHaveCount(1);

  const testsTable = page.getByRole("table", { name: "Netlify tests" });
  await expect(testsTable.getByRole("row")).toHaveCount(11);

  const httpsRow = testRow(page, "Every active Netlify site enforces HTTPS");
  await expect(httpsRow.getByRole("link", { name: "Every active Netlify site enforces HTTPS" }))
    .toHaveAttribute("href", "/tests?rule=netlify-site-https-enforced");
  await expect(httpsRow).toContainText("Failed");
  await expect(httpsRow.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-netlify-https/);

  const auditRow = testRow(page, "Netlify team audit log is active");
  await expect(auditRow).toContainText("Insufficient evidence");
  await expect(auditRow).toContainText("Outside the provider licence");

  const leaversRow = testRow(page, "People who left are removed from Netlify teams");
  await expect(leaversRow).toContainText("Not applicable");

  const accessList = page.getByRole("list", { name: "Netlify access" });
  await expect(accessList.getByRole("listitem")).toHaveCount(7);
  await expect(accessList.getByRole("listitem").filter({ hasText: "Team Owner role (env vars read)" })).toContainText("Granted");

  expect(reads).toBe(1);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("missing role permissions are named in the notice and access list while keeping the token warning visible", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({}, ["Team Owner role (env vars read)"]),
  }));
  await page.goto("/netlify");

  await expect(page.getByRole("status").filter({ hasText: "Team Owner role (env vars read)" })).toBeVisible();
  const accessRegion = page.getByRole("region", { name: "Access" });
  await expect(accessRegion).toContainText(readOnlyWarning);
  const accessList = page.getByRole("list", { name: "Netlify access" });
  await expect(accessList.getByRole("listitem").filter({ hasText: "Team Owner role (env vars read)" })).toContainText("Missing");
  await expect(accessList.getByRole("listitem").filter({ hasText: "Team Owner or Developer role (sites read)" })).toContainText("Granted");
  await expectNoHorizontalOverflow(page);
});

test("a refused or unreadable token is reported without raw API failure codes and leaves permissions unchecked", async ({ page }) => {
  await mockSession(page, operator);
  for (const failure of ["token_refused", "token_unreadable"] as const) {
    await page.unroute(path);
    await page.route(path, (route) => route.fulfill({
      json: connection({
        health: "revoked",
        permissions: permissions.map(([permission, purpose]) => ({ permission, purpose, granted: null })),
        latestRun: run({ complete: false, failure, checks: [] }),
      }),
    }));
    await page.goto("/netlify");
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.getByText(failure)).toHaveCount(0);
    const accessList = page.getByRole("list", { name: "Netlify access" });
    await expect(accessList.getByRole("listitem").filter({ hasText: "Not checked yet" })).toHaveCount(7);
  }
});

test("Run now sends workspace and member IDs and shows the run in progress", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ latestRun: null });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });
  await page.goto("/netlify");

  const testsRegion = page.getByRole("region", { name: "Tests" });
  await expect(testsRegion).toContainText("Not run");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();

  await expect(testsRegion.getByText("Run in progress").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("409 conflicts and 404 on Run again report plain failures without leaking API codes and refresh state", async ({ page }) => {
  await mockSession(page, operator);
  for (const scenario of [
    { status: 409, code: "netlify_run_in_progress" },
    { status: 409, code: "connector_disconnected" },
    { status: 409, code: "collection_paused" },
    { status: 404, code: "not_found" },
  ] as const) {
    let reads = 0;
    await page.unroute(path);
    await page.unroute(`${path}/runs`);
    await page.route(path, (route) => {
      reads += 1;
      return route.fulfill({ json: connection() });
    });
    await page.route(`${path}/runs`, (route) => route.fulfill({
      status: scenario.status,
      json: { error: scenario.code },
    }));
    await page.goto("/netlify");
    const before = reads;
    await page.getByRole("button", { name: "Run again" }).click();
    await expect(notifications(page)).toContainText(/\S/);
    await expect(page.getByText(scenario.code)).toHaveCount(0);
    await expect.poll(() => reads).toBeGreaterThan(before);
  }
});

test("401 on Run again sends the operator back to sign-in", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 401, json: { error: "unauthorized" } }));
  await page.goto("/netlify");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("schedule can be enabled, edited, and disabled with exact payloads, and surfaces 409 errors in the dialog", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ schedule: null, nextRunAt: null });
  let failScheduleWith: { status: number; code: string } | null = null;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    if (failScheduleWith) {
      return route.fulfill({ status: failScheduleWith.status, json: { error: failScheduleWith.code } });
    }
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-06T21:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });
  await page.goto("/netlify");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");
  await expect(facts).toContainText("Not scheduled");
  const menu = page.getByRole("button", { name: "Netlify connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Edit schedule" })).toHaveCount(0);
  await expect(page.getByRole("menuitem", { name: "Disable schedule" })).toHaveCount(0);
  await page.keyboard.press("Escape");

  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  const interval = dialog.getByLabel("Interval (hours)");
  await expect(interval).toHaveValue("24");
  await interval.fill("169");
  await expect(dialog.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
  await interval.fill("12");

  failScheduleWith = { status: 409, code: "collection_paused" };
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeVisible();
  await expect(dialog.getByRole("alert")).toBeVisible();
  await expect(dialog.getByText("collection_paused")).toHaveCount(0);

  failScheduleWith = null;
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 12, enabled: true }]);
  await expect(facts).toContainText("Every 12 hours");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const edit = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(edit.getByLabel("Interval (hours)")).toHaveValue("12");
  await edit.getByRole("button", { name: "Cancel" }).click();
  await expect(edit).toBeHidden();

  await menu.click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  expect(posts).toHaveLength(2);
  expect(posts[1]).toEqual({ workspaceId: operator.workspaceId, memberId: operator.memberId, intervalHours: 12, enabled: false });
  await expect(facts).toContainText("Off");
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("Disconnect confirms and calls the inventory endpoint, disables runs, and Reconnect restores collection", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection();
  let disconnects = 0;
  let reconnects = 0;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route("**/api/connectors/inventory/netlify/disconnect", (route) => {
    disconnects += 1;
    current = connection({ disconnected: true, nextRunAt: null });
    return route.fulfill({ json: { access: operator, connector: inventoryItem("disconnected") } });
  });
  await page.route("**/api/connectors/inventory/netlify/reconnect", (route) => {
    reconnects += 1;
    current = connection({ disconnected: false, nextRunAt: "2026-12-07T09:00:00Z" });
    return route.fulfill({ json: { access: operator, connector: inventoryItem("connected") } });
  });
  await page.goto("/netlify");

  const menu = page.getByRole("button", { name: "Netlify connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Workspace settings" })).toHaveAttribute("href", "/settings/workspace?section=server-health");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const confirm = page.getByRole("alertdialog", { name: "Disconnect Netlify?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();
  expect(disconnects).toBe(1);

  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await menu.click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => reconnects).toBe(1);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
});

test("a refresh failure keeps loaded results visible and Retry reloads", async ({ page }) => {
  await mockSession(page, operator);
  let failing = false;
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return failing
      ? route.fulfill({ status: 400, json: { error: "bad_request" } })
      : route.fulfill({ json: connection() });
  });
  await page.goto("/netlify");
  await expect(testRow(page, "Every active Netlify site enforces HTTPS")).toBeVisible();

  failing = true;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  const notice = page.getByRole("status").filter({ has: page.getByRole("button", { name: "Retry" }) });
  await expect(notice).toBeVisible();
  await expect(testRow(page, "Every active Netlify site enforces HTTPS")).toBeVisible();

  failing = false;
  const before = reads;
  await notice.getByRole("button", { name: "Retry" }).click();
  await expect(notice).toBeHidden();
  expect(reads).toBeGreaterThan(before);
});

test("an unconfigured Netlify connector shows Not set up with no actions", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      configured: false,
      target: null,
      health: "not_configured",
      schedule: null,
      nextRunAt: null,
      latestRun: null,
    }),
  }));
  await page.goto("/netlify");

  const group = page.getByRole("group", { name: "Netlify" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expectAccessible(page);
});

test("an invalid connection payload is rejected cleanly as a load failure and recovers on Retry", async ({ page }) => {
  await mockSession(page, operator);
  let malformed = true;
  await page.route(path, (route) => route.fulfill({
    json: malformed ? { ...connection(), permissions: "invalid" } : connection(),
  }));
  await page.goto("/netlify");
  const loadError = page.getByRole("alert").filter({
    has: page.getByRole("heading", { name: "Could not load the Netlify connection" }),
  });
  await expect(loadError).toBeVisible();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  malformed = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(loadError).toHaveCount(0);
});

for (const [label, member, url] of [
  ["reviewer", reviewer, "/netlify"],
  ["participant", participant, "/?view=netlify"],
  ["control owner", controlOwner, "/netlify"],
  ["compliance manager", complianceManager, "/netlify"],
] as const) {
  test(`non-operator (${label}) cannot access the Netlify connection and triggers no API read`, async ({ page }) => {
    await mockSession(page, member);
    let reads = 0;
    await page.route(`${path}**`, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto(url);
    await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
    await expect(page.getByRole("link", { name: "Netlify", exact: true })).toHaveCount(0);
    expect(reads).toBe(0);
  });
}

test("Connectors lists Netlify, links to /netlify, and shows its token file reference", async ({ page }) => {
  await mockSession(page, operator);
  await mockConnectorCoverage(page, coverageNaming(["netlify"]));
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({
    json: { access: operator, connectors: [inventoryItem("connected")] },
  }));
  await page.goto("/connectors");
  await openConnectorGroups(page);
  const netlifyRow = connectorTables(page).getByRole("row").filter({ hasText: "Netlify" });
  await expect(netlifyRow.getByRole("link", { name: "Netlify", exact: true })).toHaveAttribute("href", "/netlify");
  await expect(await connectorPeekSecret(page, "Netlify")).toContainText("netlify_token");
  await expectNoHorizontalOverflow(page);
});
