import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { SupabaseCheckSummary, SupabaseConnection, SupabaseRun } from "../src/supabase-connection/transport";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const path = "**/api/connectors/supabase";
const catalogPath = "**/api/test-catalog";
const finishedAt = "2026-12-07T09:00:00Z";

const permissions = [
  ["members_read", "Organization members, their roles and MFA status."],
  ["organization_admin_read", "Organization name and billing plan tier."],
  ["organization_projects_read", "Non-branch projects in the organization."],
  ["database_network_restrictions_read", "Database IPv4 and IPv6 network restriction status."],
  ["database_ssl_config_read", "Database SSL/TLS enforcement configuration."],
  ["backups_read", "Automated daily database backups and PITR timestamps."],
  ["advisors_read", "Supabase Security Advisor lints."],
  ["storage_read", "Storage bucket visibility flags."],
  ["auth_config_read", "Project Supabase Auth MFA enrollment and verification flags."],
] as const;

const defaultChecks: SupabaseCheckSummary[] = [
  {
    ruleId: "supabase-org-admins-mfa",
    title: "Supabase organization Owners and Administrators have MFA enabled",
    checkId: "chk-supa-admins-mfa",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-org-members-mfa",
    title: "Every Supabase organization member has MFA enabled",
    checkId: "chk-supa-members-mfa",
    outcome: "failed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-org-leavers-removed",
    title: "People recorded as having left in HR are removed from the Supabase organization",
    checkId: "chk-supa-leavers",
    outcome: "not_applicable",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-network-restrictions-applied",
    title: "Database network restrictions block unrestricted internet access",
    checkId: "chk-supa-network",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-ssl-enforcement-enabled",
    title: "Postgres SSL/TLS enforcement is enabled and applied",
    checkId: "chk-supa-ssl",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-database-backups-enabled",
    title: "Automated database backups are active and completing without failure",
    checkId: "chk-supa-backups",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-security-advisor-rls-protected",
    title: "Row Level Security and Data API exposure checks have no ERROR or always-true policy findings",
    checkId: "chk-supa-rls",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-security-advisor-no-critical-findings",
    title: "No unresolved ERROR-level Supabase Security Advisor findings remain open",
    checkId: "chk-supa-critical",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-storage-buckets-not-public",
    title: "No unapproved Supabase Storage bucket is publicly accessible",
    checkId: "chk-supa-storage",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
  {
    ruleId: "supabase-database-pitr-enabled",
    title: "Point-in-Time Recovery (PITR) is active and healthy on provisioned projects",
    checkId: "chk-supa-pitr",
    outcome: "insufficient_evidence",
    coverage: "partial",
    coverageReasons: ["out_of_licence"],
  },
  {
    ruleId: "supabase-auth-mfa-enabled",
    title: "Project Supabase Auth enables MFA enrollment and verification",
    checkId: "chk-supa-auth-mfa",
    outcome: "passed",
    coverage: "complete",
    coverageReasons: [],
  },
];

function run(overrides: Partial<SupabaseRun> = {}): SupabaseRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-07T08:59:30Z",
    finishedAt,
    complete: true,
    failure: null,
    checks: defaultChecks,
    ...overrides,
  };
}

function connection(overrides: Partial<SupabaseConnection> = {}, missing: string[] = []): SupabaseConnection {
  return {
    access: operator,
    configured: true,
    target: "northwind-org",
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-08T09:00:00Z",
    running: false,
    permissions: permissions.map(([permission, purpose]) => ({
      permission,
      purpose,
      granted: !missing.includes(permission),
    })),
    latestRun: run(),
    ...overrides,
  };
}

function catalogEntry(
  check: SupabaseCheckSummary,
  targetId: string,
): TestCatalogEntry {
  return {
    ruleId: check.ruleId,
    title: check.title,
    provider: "supabase",
    version: `${check.ruleId}@1`,
    permissions: [],
    resourceScope: "Connected Supabase organization.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Fix the finding and run again.",
    versions: [{
      version: `${check.ruleId}@1`,
      checks: check.title,
      passesWhen: "All checks pass.",
      failsWhen: "Any check fails.",
      insufficientWhen: "Data could not be read in full.",
    }],
    connectorHealth: "verified",
    state: "run",
    scopes: [{
      targetId,
      targetName: targetId,
      result: check.outcome,
      ruleVersion: `${check.ruleId}@1`,
      versionKnown: true,
      checkId: `old-${check.checkId}`,
      checkedAt: finishedAt,
      coverage: check.coverage,
      coverageReasons: check.coverageReasons,
      runReason: null,
      lastCompleteRunAt: check.coverage === "complete" ? finishedAt : null,
    }],
  };
}

function defaultCatalog(access: WorkspaceAccess = operator, targetId = "northwind-org"): TestCatalog {
  return {
    access,
    entries: defaultChecks.map((check) => catalogEntry(check, targetId)),
    unknown: [],
  };
}

function inventoryItem(collection: "connected" | "disconnected") {
  return {
    access: operator,
    connector: {
      provider: "supabase",
      collection,
      health: collection === "disconnected" ? "disconnected" : "healthy",
      healthReason: null,
      resources: ["northwind-org"],
      secretReference: { source: "file", reference: "/run/secrets/supabase_pat" },
      previousSecretReference: null,
      rotatedAt: null,
      disconnected: collection === "disconnected"
        ? { at: "2026-12-07T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } }
        : null,
      lastAttemptAt: finishedAt,
      lastCompleteRunAt: finishedAt,
      lastRunCoverage: "complete",
      nextRunAt: collection === "disconnected" ? null : "2026-12-08T09:00:00Z",
      collectedResource: null,
      secretProblem: null,
      actions: { validate: false, changeScope: false, rotateSecret: false },
    },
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
  return page.getByRole("table", { name: "Supabase tests" }).getByRole("row").filter({ hasText: title });
}

test("configured Supabase view shows org facts, all 11 test results with links, and read-only permissions", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/supabase");

  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("heading", { name: "Supabase", level: 1 })).toBeVisible();
  await expect(header).toContainText("Connected");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("northwind-org");
  await expect(facts).toContainText("Every 24 hours");
  await expect(facts).not.toContainText("Connected");

  for (const check of defaultChecks) {
    const row = testRow(page, check.title);
    await expect(row.getByRole("link", { name: check.title })).toHaveAttribute("href", `/tests?rule=${check.ruleId}`);
    await expect(row.getByRole("link", { name: "Open check" })).toHaveAttribute("href", new RegExp(check.checkId));
  }
  await expect(testRow(page, "Supabase organization Owners and Administrators have MFA enabled")).toContainText("Passed");
  await expect(testRow(page, "Every Supabase organization member has MFA enabled")).toContainText("Failed");
  await expect(testRow(page, "People recorded as having left in HR are removed from the Supabase organization")).toContainText("Not applicable");
  const pitrRow = testRow(page, "Point-in-Time Recovery (PITR) is active and healthy on provisioned projects");
  await expect(pitrRow).toContainText("Insufficient evidence");
  await expect(pitrRow).toContainText("Outside the provider licence");

  const accessList = page.getByRole("list", { name: "Supabase access" });
  await expect(accessList.getByRole("listitem")).toHaveCount(permissions.length);
  await expect(accessList.getByRole("listitem").filter({ hasText: "organization_admin_read" })).toContainText("Granted");

  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("unconfigured server renders NotSetUp without actions or catalog fetch", async ({ page }) => {
  await mockSession(page, operator);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: defaultCatalog(operator) });
  });
  await page.route(path, (route) => route.fulfill({
    json: connection({
      configured: false,
      target: null,
      health: "not_configured",
      schedule: null,
      nextRunAt: null,
      latestRun: null,
      permissions: permissions.map(([permission, purpose]) => ({ permission, purpose, granted: null })),
    }),
  }));
  await page.goto("/supabase");

  const group = page.getByRole("group", { name: "Supabase" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(group.getByRole("heading")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  expect(catalogReads).toBe(0);
  await expectNoHorizontalOverflow(page);
  await expectAccessible(page);
});

test("Run now posts the signed-in member and shows the run in progress", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ latestRun: null, health: "configured" });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });

  await page.goto("/supabase");
  await expect(testRow(page, "Supabase organization Owners and Administrators have MFA enabled")).toContainText("Not run");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();

  await expect(page.getByRole("region", { name: "Tests" }).getByText("Run in progress").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("Run again handles 409 conflict codes and 404 without leaking API error codes", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection();
  let connectionReads = 0;
  await page.route(path, (route) => {
    connectionReads += 1;
    return route.fulfill({ json: current });
  });

  let runResponse: { status: number; code: string } = { status: 409, code: "supabase_run_in_progress" };
  await page.route(`${path}/runs`, (route) => route.fulfill({
    status: runResponse.status,
    json: { error: runResponse.code },
  }));

  await page.goto("/supabase");
  const runButton = page.getByRole("button", { name: "Run again" });

  for (const code of ["supabase_run_in_progress", "connector_disconnected", "collection_paused"]) {
    const readsBefore = connectionReads;
    runResponse = { status: 409, code };
    await runButton.click();
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" }), code).toHaveCount(1);
    await expect.poll(async () => (await notifications(page).innerText()).trim(), { message: code }).not.toBe("");
    await expect(page.getByText(code), code).toHaveCount(0);
    await expect.poll(() => connectionReads).toBeGreaterThan(readsBefore);
    await dismissToasts(page);
  }

  const readsBefore404 = connectionReads;
  runResponse = { status: 404, code: "not_found" };
  current = connection({ configured: false, target: null, health: "not_configured", schedule: null, nextRunAt: null, latestRun: null });
  await runButton.click();
  await expect(notifications(page).getByRole("button", { name: "Dismiss notification" }), "not_found").toHaveCount(1);
  await expect.poll(async () => (await notifications(page).innerText()).trim(), { message: "not_found" }).not.toBe("");
  await expect(page.getByText("not_found"), "not_found").toHaveCount(0);
  await expect.poll(() => connectionReads).toBeGreaterThan(readsBefore404);
  await expectNotSetUp(page.getByRole("group", { name: "Supabase" }), { isOperator: true });
  await dismissToasts(page);
});

test("schedule enables, edits, disables with expected payloads and surfaces 409 errors in dialog", async ({ page }) => {
  await mockSession(page, operator);
  const posts: unknown[] = [];
  let current = connection({ schedule: null, nextRunAt: null });
  let scheduleError: string | null = null;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/schedule`, (route) => {
    if (scheduleError) {
      return route.fulfill({ status: 409, json: { error: scheduleError } });
    }
    const body = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
    posts.push(body);
    current = {
      ...current,
      schedule: { enabled: body.enabled, intervalHours: body.intervalHours },
      nextRunAt: body.enabled ? "2026-12-07T21:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });

  const member = { workspaceId: operator.workspaceId, memberId: operator.memberId };
  await page.goto("/supabase");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");

  await page.getByRole("button", { name: "Enable schedule" }).click();
  const enableDialog = page.getByRole("dialog", { name: "Enable schedule" });
  await enableDialog.getByLabel("Interval (hours)").fill("12");
  await enableDialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(enableDialog).toBeHidden();
  await expect(facts).toContainText("Every 12 hours");

  const menu = page.getByRole("button", { name: "Supabase connection actions" });
  await menu.click();
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const editDialog = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(editDialog.getByLabel("Interval (hours)")).toHaveValue("12");
  await editDialog.getByLabel("Interval (hours)").fill("6");

  // 409 collection_paused stays in the dialog without showing the raw code.
  scheduleError = "collection_paused";
  await editDialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(editDialog.getByRole("alert")).toBeVisible();
  await expect(editDialog.getByText("collection_paused")).toHaveCount(0);

  // Saving succeeds once the conflict clears.
  scheduleError = null;
  await editDialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(editDialog).toBeHidden();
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

test("header menu links to Setup check and Connectors, and Disconnect/Reconnect call inventory endpoints", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection();
  let disconnects = 0;
  let reconnects = 0;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route("**/api/connectors/inventory/supabase/disconnect", (route) => {
    disconnects += 1;
    current = connection({ disconnected: true, nextRunAt: null });
    return route.fulfill({ json: inventoryItem("disconnected") });
  });
  await page.route("**/api/connectors/inventory/supabase/reconnect", (route) => {
    reconnects += 1;
    current = connection({ disconnected: false, nextRunAt: "2026-12-08T09:00:00Z" });
    return route.fulfill({ json: inventoryItem("connected") });
  });

  await page.goto("/supabase");
  const menu = page.getByRole("button", { name: "Supabase connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/settings/workspace");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect Supabase?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(disconnects).toBe(1);
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: /Supabase is disconnected/i })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await menu.click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => reconnects).toBe(1);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
});

test("token failure shows error alert with unchecked permissions, and missing permissions warn and mark rows Missing", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection({
    health: "revoked",
    latestRun: run({
      complete: false,
      failure: "token_refused",
      checks: defaultChecks.map((check) => ({
        ...check,
        outcome: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
      })),
    }),
    permissions: permissions.map(([permission, purpose]) => ({ permission, purpose, granted: null })),
  });
  await page.route(path, (route) => route.fulfill({ json: current }));

  await page.goto("/supabase");
  await expect(page.getByRole("main").getByRole("alert")).toHaveCount(1);
  await expect(page.getByText("token_refused")).toHaveCount(0);
  const accessList = page.getByRole("list", { name: "Supabase access" });
  await expect(accessList.getByRole("listitem").filter({ hasText: "Not checked yet" })).toHaveCount(permissions.length);

  current = connection({}, ["members_read", "backups_read"]);
  await page.goto("/supabase");
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: "members_read" })).toBeVisible();
  await expect(accessList.getByRole("listitem").filter({ hasText: "members_read" })).toContainText("Missing");
  await expect(accessList.getByRole("listitem").filter({ hasText: "backups_read" })).toContainText("Missing");
  await expect(accessList.getByRole("listitem").filter({ hasText: "storage_read" })).toContainText("Granted");
});

test("reviewers are blocked before any Supabase request, and 401/403 on mutations follow the session scope", async ({ page }) => {
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(`${path}**`, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/supabase");
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  expect(reads).toBe(0);

  // Operator hitting 401 on Run again returns to sign-in and withdraws tests.
  await page.unrouteAll();
  let session: WorkspaceAccess | null = operator;
  await page.route("**/api/session", (route) => (
    session ? route.fulfill({ json: session }) : route.fulfill({ status: 401, json: { error: "unauthorized" } })
  ));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => {
    session = null;
    return route.fulfill({ status: 401, json: { error: "unauthorized" } });
  });

  await page.goto("/supabase");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);

  // Operator whose role is revoked (403) moves to View unavailable without a stray failure toast.
  await page.unrouteAll();
  session = operator;
  await page.route("**/api/session", (route) => route.fulfill({ json: session ?? reviewer }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => {
    session = reviewer;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  await page.goto("/supabase");
  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("load failures, malformed payloads, and refresh failures surface Retry and recover", async ({ page }) => {
  await mockSession(page, operator);
  let failing = true;
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return failing ? route.fulfill({ status: 500, json: { error: "internal" } }) : route.fulfill({ json: connection() });
  });
  await page.goto("/supabase");
  const loadError = page.getByRole("alert").filter({ has: page.getByRole("heading", { name: "Could not load the Supabase connection" }) });
  await expect(loadError).toBeVisible();
  failing = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();
  await expect(loadError).toHaveCount(0);

  // Refresh failure keeps loaded results visible and Retry reloads cleanly.
  failing = true;
  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  const refreshWarning = page.getByRole("status").filter({ has: page.getByRole("button", { name: "Retry" }) });
  await expect(refreshWarning).toBeVisible();
  await expect(testRow(page, "Supabase organization Owners and Administrators have MFA enabled")).toBeVisible();
  failing = false;
  const beforeRetry = reads;
  await refreshWarning.getByRole("button", { name: "Retry" }).click();
  await expect(refreshWarning).toHaveCount(0);
  expect(reads).toBeGreaterThan(beforeRetry);

  const latest = run();
  const malformed: [string, unknown][] = [
    ["unknown coverage", connection({ latestRun: { ...latest, checks: [{ ...defaultChecks[0]!, coverage: "most" }] } as unknown as SupabaseRun })],
    ["unknown coverage reason", connection({ latestRun: { ...latest, checks: [{ ...defaultChecks[0]!, coverageReasons: ["unknown_reason"] }] } as unknown as SupabaseRun })],
    ["zero interval", connection({ schedule: { enabled: true, intervalHours: 0 } })],
    ["fractional interval", connection({ schedule: { enabled: true, intervalHours: 1.5 } })],
  ];
  let answer: unknown = null;
  await page.unroute(path);
  await page.route(path, (route) => route.fulfill({ json: answer }));
  for (const [label, payload] of malformed) {
    answer = payload;
    await page.goto("/supabase");
    await expect(loadError, label).toBeVisible();
  }
});

test("repointed organization with no run shows Not run instead of another organization's catalog results, and catalog outages do not mask notices", async ({ page }) => {
  await mockSession(page, operator);
  let catalogReads = 0;
  let catalogFailure = false;
  let current = connection({
    target: "org-new",
    health: "configured",
    latestRun: null,
    permissions: permissions.map(([permission, purpose]) => ({ permission, purpose, granted: null })),
  });
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    if (catalogFailure) {
      return route.fulfill({ status: 503, json: { error: "service_unavailable" } });
    }
    return route.fulfill({ json: defaultCatalog(operator, "org-old") });
  });

  await page.goto("/supabase");
  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("org-new");
  await expect(facts).toContainText("No run yet");
  await expect(page.getByRole("button", { name: "Run now" })).toBeVisible();
  const firstRow = testRow(page, "Supabase organization Owners and Administrators have MFA enabled");
  await expect(firstRow).toContainText("Not run");
  await expect(firstRow).not.toContainText("Passed");
  await expect(page.getByRole("table", { name: "Supabase tests" }).getByRole("link", { name: "Open check" })).toHaveCount(0);
  expect(catalogReads).toBe(0);

  catalogFailure = true;
  current = connection({
    target: "org-new",
    disconnected: true,
    nextRunAt: null,
    latestRun: null,
    permissions: permissions.map(([permission, purpose]) => ({ permission, purpose, granted: null })),
  });
  await page.goto("/supabase");
  await expect(page.getByRole("main").getByRole("status").filter({ hasText: /Supabase is disconnected/i })).toBeVisible();
  await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
  await expect(testRow(page, "Supabase organization Owners and Administrators have MFA enabled")).toContainText("Not run");
  expect(catalogReads).toBe(0);
});
