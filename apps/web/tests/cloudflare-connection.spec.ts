import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type {
  CloudflareCheckSummary,
  CloudflareConnection,
  CloudflareRun,
} from "../src/cloudflare-connection/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { dismissToasts, notifications } from "./support/toast";

type TestCatalog = components["schemas"]["TestCatalog"];
type TestCatalogEntry = components["schemas"]["TestCatalogEntry"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;
const path = "**/api/connectors/cloudflare";
const catalogPath = "**/api/test-catalog";
const finishedAt = "2026-12-07T09:00:00Z";
const accountId = "0123456789abcdef0123456789abcdef";

const PERMISSIONS = [
  ["Account Settings Read", "Account 2FA enforcement, members and roles, IAM user groups, and Audit Logs v2."],
  ["Zone Read", "Active zones of the account and zone entitlements for plan-gated checks."],
  ["Zone Settings Read", "Per-zone SSL/TLS encryption mode, Always Use HTTPS, and Minimum TLS Version."],
  ["Zone WAF Read", "Per-zone WAF managed ruleset entrypoints in the Ruleset Engine."],
] as const;

const RULE_TITLES = [
  ["cloudflare-account-2fa-enforced", "Cloudflare account enforces two-factor authentication"],
  ["cloudflare-admins-2fa", "Cloudflare administrators have two-factor authentication enabled"],
  ["cloudflare-all-members-2fa", "Every active Cloudflare member has two-factor authentication enabled"],
  ["cloudflare-super-admin-count", "Cloudflare Super Administrator count within allowed range"],
  ["cloudflare-leavers-removed", "Departed personnel are removed from the Cloudflare account"],
  ["cloudflare-audit-logs-active", "Cloudflare account Audit Logs v2 are active and readable"],
  ["cloudflare-ssl-mode-full-strict", "Active Cloudflare zones enforce Full (strict) SSL/TLS mode"],
  ["cloudflare-always-use-https", "Active Cloudflare zones enable Always Use HTTPS"],
  ["cloudflare-min-tls-version", "Active Cloudflare zones enforce Minimum TLS 1.2 or 1.3"],
  ["cloudflare-waf-managed-rules-enabled", "Cloudflare WAF Managed Rulesets are deployed and enforcing"],
] as const;

function checkSummary(
  ruleId: string,
  title: string,
  outcome: CloudflareCheckSummary["outcome"] = "passed",
  coverage: CloudflareCheckSummary["coverage"] = "complete",
  coverageReasons: CloudflareCheckSummary["coverageReasons"] = [],
): CloudflareCheckSummary {
  return {
    ruleId,
    title,
    checkId: `check-${ruleId}`,
    outcome,
    coverage,
    coverageReasons,
  };
}

function defaultChecks(): CloudflareCheckSummary[] {
  return RULE_TITLES.map(([ruleId, title]) => {
    if (ruleId === "cloudflare-min-tls-version") return checkSummary(ruleId, title, "failed");
    if (ruleId === "cloudflare-leavers-removed") return checkSummary(ruleId, title, "not_applicable");
    if (ruleId === "cloudflare-waf-managed-rules-enabled") {
      return checkSummary(ruleId, title, "insufficient_evidence", "partial", ["out_of_licence"]);
    }
    return checkSummary(ruleId, title, "passed");
  });
}

function run(overrides: Partial<CloudflareRun> = {}): CloudflareRun {
  return {
    trigger: "manual",
    startedAt: "2026-12-07T08:59:30Z",
    finishedAt,
    complete: true,
    failure: null,
    checks: defaultChecks(),
    ...overrides,
  };
}

function connection(
  overrides: Partial<CloudflareConnection> = {},
  missingPermissions: readonly string[] = [],
  unchecked = false,
): CloudflareConnection {
  return {
    access: operator,
    configured: true,
    target: accountId,
    health: "verified",
    disconnected: false,
    schedule: { enabled: true, intervalHours: 24 },
    nextRunAt: "2026-12-08T09:00:00Z",
    running: false,
    permissions: PERMISSIONS.map(([permission, purpose]) => ({
      permission,
      purpose,
      granted: unchecked ? null : !missingPermissions.includes(permission),
    })),
    latestRun: run(),
    ...overrides,
  };
}

function catalogEntry(
  ruleId: string,
  title: string,
  scope?: { result: "passed" | "failed" | "insufficient_evidence" | "not_applicable"; checkId: string; checkedAt: string },
): TestCatalogEntry {
  return {
    ruleId,
    title,
    provider: "cloudflare",
    version: `${ruleId}@1`,
    permissions: [],
    resourceScope: "Connected Cloudflare account.",
    cadence: { kind: "scheduled", intervalHours: 24 },
    requirements: [],
    howToFix: "Fix the underlying finding and run again.",
    versions: [{
      version: `${ruleId}@1`,
      checks: title,
      passesWhen: "All items pass.",
      failsWhen: "Any item fails.",
      insufficientWhen: "Data could not be read in full.",
    }],
    connectorHealth: "configured",
    state: scope ? "run" : "never_run",
    scopes: scope ? [{
      targetId: accountId,
      targetName: accountId,
      result: scope.result,
      ruleVersion: `${ruleId}@1`,
      versionKnown: true,
      checkId: scope.checkId,
      checkedAt: scope.checkedAt,
      coverage: "complete",
      coverageReasons: [],
      runReason: null,
      lastCompleteRunAt: scope.checkedAt,
    }] : [],
  };
}

function defaultCatalog(access: WorkspaceAccess = operator, withScopes = true): TestCatalog {
  const checks = new Map(defaultChecks().map((item) => [item.ruleId, item]));
  return {
    access,
    entries: RULE_TITLES.map(([ruleId, title]) => {
      const item = checks.get(ruleId)!;
      return catalogEntry(
        ruleId,
        title,
        withScopes ? { result: item.outcome, checkId: item.checkId, checkedAt: finishedAt } : undefined,
      );
    }),
    unknown: [],
  };
}

function inventoryItem(collection: "connected" | "disconnected") {
  return {
    access: operator,
    connector: {
      provider: "cloudflare",
      collection,
      health: collection === "disconnected" ? "disconnected" : "healthy",
      healthReason: null,
      resources: [accountId],
      secretReference: { source: "file", reference: "/run/secrets/cloudflare_token" },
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

async function mockSession(page: Page, access: WorkspaceAccess, withCatalogScopes = true) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  if (access.role === "operator") {
    await page.route(catalogPath, (route) => route.fulfill({ json: defaultCatalog(access, withCatalogScopes) }));
  }
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) =>
    axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22a", "wcag22aa"]));
  expect(results.violations.map(({ id, nodes }) => ({ id, targets: nodes.map(({ target }) => target) }))).toEqual([]);
}

function testRow(page: Page, title: string) {
  return page.getByRole("table", { name: "Cloudflare tests" }).getByRole("row").filter({ hasText: title });
}

test("configured view lists all 10 Cloudflare checks, account facts, and permissions", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.goto("/cloudflare");

  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  await expect(header.getByRole("heading", { name: "Cloudflare", level: 1 })).toBeVisible();
  await expect(header).toContainText("Connected");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText(accountId);
  await expect(facts).toContainText("Every 24 hours");

  for (const [ruleId, title] of RULE_TITLES) {
    const row = testRow(page, title);
    await expect(row.getByRole("link", { name: title })).toHaveAttribute("href", `/tests?rule=${ruleId}`);
    await expect(row.getByRole("link", { name: "Open check" })).toHaveAttribute("href", new RegExp(`check-${ruleId}`));
  }
  await expect(testRow(page, "Cloudflare account enforces two-factor authentication")).toContainText("Passed");
  await expect(testRow(page, "Active Cloudflare zones enforce Minimum TLS 1.2 or 1.3")).toContainText("Failed");
  await expect(testRow(page, "Departed personnel are removed from the Cloudflare account")).toContainText("Not applicable");
  await expect(testRow(page, "Cloudflare WAF Managed Rulesets are deployed and enforcing")).toContainText("Insufficient evidence");

  const accessList = page.getByRole("list", { name: "Cloudflare access" });
  await expect(accessList.getByRole("listitem")).toHaveCount(PERMISSIONS.length);
  for (const [permission] of PERMISSIONS) {
    await expect(accessList.getByRole("listitem").filter({ hasText: permission })).toContainText("Granted");
  }

  await expectAccessible(page);
});

test("missing permissions surface in the page notice and access list", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({ health: "degraded" }, ["Zone WAF Read"]) }));
  await page.goto("/cloudflare");

  await expect(page.getByRole("status").filter({ hasText: "Zone WAF Read" })).toBeVisible();
  const accessList = page.getByRole("list", { name: "Cloudflare access" });
  await expect(accessList.getByRole("listitem").filter({ hasText: "Zone WAF Read" })).toContainText("Missing");
  await expect(accessList.getByRole("listitem").filter({ hasText: "Account Settings Read" })).toContainText("Granted");
});

test("token failure shows an alert without exposing raw codes and leaves permissions unchecked", async ({ page }) => {
  await mockSession(page, operator);
  const refused = run({
    complete: false,
    failure: "token_refused",
    checks: RULE_TITLES.map(([ruleId, title]) => checkSummary(ruleId, title, "insufficient_evidence", "unknown", ["missing_permission"])),
  });
  await page.route(path, (route) => route.fulfill({
    json: connection({ health: "revoked", latestRun: refused }, [], true),
  }));
  await page.goto("/cloudflare");

  await expect(page.getByRole("alert")).toHaveCount(1);
  await expect(page.getByText("token_refused")).toHaveCount(0);
  const accessList = page.getByRole("list", { name: "Cloudflare access" });
  await expect(accessList.getByRole("listitem").filter({ hasText: "Not checked yet" })).toHaveCount(PERMISSIONS.length);
});

test("Run now posts the signed-in member and shows the run in progress", async ({ page }) => {
  await mockSession(page, operator, false);
  const posts: unknown[] = [];
  let current = connection({ latestRun: null }, [], true);
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route(`${path}/runs`, (route) => {
    posts.push(route.request().postDataJSON());
    current = { ...current, running: true };
    return route.fulfill({ status: 202, json: current });
  });
  await page.goto("/cloudflare");

  await expect(testRow(page, "Cloudflare account enforces two-factor authentication")).toContainText("Not run");
  await expect(page.getByRole("button", { name: "Run again" })).toHaveCount(0);
  await page.getByRole("button", { name: "Run now" }).click();

  await expect(page.getByRole("region", { name: "Tests" }).getByText("Run in progress").first()).toBeVisible();
  await expect(page.getByRole("button", { name: "Run now" })).toBeDisabled();
  expect(posts).toEqual([{ workspaceId: operator.workspaceId, memberId: operator.memberId }]);
});

test("schedule can be enabled, edited and disabled with exact payloads", async ({ page }) => {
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
      nextRunAt: body.enabled ? "2026-12-07T21:00:00Z" : null,
    };
    return route.fulfill({ json: current });
  });
  const member = { workspaceId: operator.workspaceId, memberId: operator.memberId };
  await page.goto("/cloudflare");

  const facts = page.getByRole("region", { name: "Connection" });
  await expect(facts).toContainText("Off");
  await page.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await dialog.getByLabel("Interval (hours)").fill("12");
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(facts).toContainText("Every 12 hours");

  const menu = page.getByRole("button", { name: "Cloudflare connection actions" });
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

test("header menu links to Setup check and Connectors, and disconnects then reconnects via inventory endpoints", async ({ page }) => {
  await mockSession(page, operator);
  let current = connection();
  let disconnects = 0;
  let reconnects = 0;
  await page.route(path, (route) => route.fulfill({ json: current }));
  await page.route("**/api/connectors/inventory/cloudflare/disconnect", (route) => {
    disconnects += 1;
    current = connection({ disconnected: true, nextRunAt: null });
    return route.fulfill({ json: inventoryItem("disconnected") });
  });
  await page.route("**/api/connectors/inventory/cloudflare/reconnect", (route) => {
    reconnects += 1;
    current = connection({ disconnected: false, nextRunAt: "2026-12-08T09:00:00Z" });
    return route.fulfill({ json: inventoryItem("connected") });
  });
  await page.goto("/cloudflare");

  const menu = page.getByRole("button", { name: "Cloudflare connection actions" });
  await menu.click();
  await expect(page.getByRole("menuitem", { name: "Open Setup check" })).toHaveAttribute("href", "/setup-check");
  await expect(page.getByRole("menuitem", { name: "Manage connectors" })).toHaveAttribute("href", "/connectors");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();

  const dialog = page.getByRole("alertdialog", { name: "Disconnect Cloudflare?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(disconnects).toBe(1);
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();

  await menu.click();
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => reconnects).toBe(1);
  await expect(page.getByRole("button", { name: "Run again" })).toBeEnabled();
});

test("409 conflicts and 404 responses on Run again and schedule report failure without leaking API error codes", async ({ page }) => {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(path, (route) => {
    reads += 1;
    return route.fulfill({ json: connection({ schedule: null, nextRunAt: null }) });
  });
  let runError: { status: number; code: string } = { status: 409, code: "cloudflare_run_in_progress" };
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: runError.status, json: { error: runError.code } }));
  let scheduleError: { status: number; code: string } = { status: 409, code: "connector_disconnected" };
  await page.route(`${path}/schedule`, (route) => route.fulfill({ status: scheduleError.status, json: { error: scheduleError.code } }));
  await page.goto("/cloudflare");

  for (const scenario of [
    { status: 409, code: "cloudflare_run_in_progress" },
    { status: 409, code: "connector_disconnected" },
    { status: 409, code: "collection_paused" },
    { status: 404, code: "not_found" },
  ]) {
    const before = reads;
    runError = scenario;
    await page.getByRole("button", { name: "Run again" }).click();
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" }), scenario.code).toHaveCount(1);
    await expect.poll(async () => (await notifications(page).innerText()).trim(), { message: scenario.code }).not.toBe("");
    await expect(page.getByText(scenario.code), scenario.code).toHaveCount(0);
    await expect.poll(() => reads).toBeGreaterThan(before);
    await dismissToasts(page);
  }

  for (const scenario of [
    { status: 409, code: "connector_disconnected" },
    { status: 409, code: "collection_paused" },
    { status: 404, code: "not_found" },
  ]) {
    scheduleError = scenario;
    await page.getByRole("button", { name: "Enable schedule" }).click();
    const dialog = page.getByRole("dialog", { name: "Enable schedule" });
    await dialog.getByRole("button", { name: "Enable schedule" }).click();
    await expect(dialog.getByRole("alert")).toBeVisible();
    await expect(dialog.getByText(scenario.code)).toHaveCount(0);
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toBeHidden();
  }
});

test("401 on Run again sends the member back to sign-in", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection() }));
  await page.route(`${path}/runs`, (route) => route.fulfill({ status: 401, json: { error: "unauthorized" } }));
  await page.goto("/cloudflare");

  await page.getByRole("button", { name: "Run again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" })).toHaveCount(0);
});

test("load failure recovers on Retry and malformed payloads fail decoding cleanly", async ({ page }) => {
  await mockSession(page, operator);
  let failing = true;
  let answer: unknown = connection();
  await page.route(path, (route) => (
    failing ? route.fulfill({ status: 500, json: { error: "internal" } }) : route.fulfill({ json: answer })
  ));
  await page.goto("/cloudflare");

  const failure = page.getByRole("alert");
  await expect(failure).toBeVisible();
  await expect(page.getByRole("region", { name: "Connection" })).toHaveCount(0);

  failing = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("region", { name: "Connection" })).toBeVisible();

  const latest = run();
  const malformed: [what: string, payload: unknown][] = [
    ["coverage", connection({ latestRun: { ...latest, checks: [{ ...latest.checks[0]!, coverage: "most" as never }] } })],
    ["coverage reason", connection({ latestRun: { ...latest, checks: [{ ...latest.checks[0]!, coverageReasons: ["unknown_reason" as never] }] } })],
    ["zero interval", connection({ schedule: { enabled: true, intervalHours: 0 } })],
    ["fractional interval", connection({ schedule: { enabled: true, intervalHours: 1.5 } })],
    ["unknown failure", connection({ latestRun: { ...latest, failure: "unexpected" as never } })],
  ];
  for (const [what, payload] of malformed) {
    answer = payload;
    await page.goto("/cloudflare");
    await expect(page.getByRole("alert"), what).toBeVisible();
    await expect(page.getByRole("region", { name: "Connection" }), what).toHaveCount(0);
  }
});

test("test-catalog load and refresh failures surface without false Not run rows and recover on Retry", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({ json: connection({ latestRun: null }, [], true) }));
  let catalogReads = 0;
  let releaseFirstRead: (() => void) | null = null;
  let failCatalog = true;
  await page.route(catalogPath, async (route) => {
    catalogReads += 1;
    if (catalogReads === 1) {
      await new Promise<void>((resolve) => { releaseFirstRead = resolve; });
    }
    if (failCatalog) return route.fulfill({ status: 500, json: { error: "internal" } });
    return route.fulfill({ json: defaultCatalog(operator) });
  });

  await page.goto("/cloudflare");
  await expect(page.getByRole("region", { name: "Tests" })).toBeVisible();
  await expect(testRow(page, "Cloudflare account enforces two-factor authentication")).not.toContainText("Not run");

  releaseFirstRead!();
  const loadNotice = page.getByRole("main").getByRole("alert");
  await expect(loadNotice).toBeVisible();
  await expect(testRow(page, "Cloudflare account enforces two-factor authentication")).not.toContainText("Not run");

  failCatalog = false;
  await page.getByRole("main").getByRole("button", { name: "Retry", exact: true }).click();
  await expect.poll(() => catalogReads).toBe(2);
  await expect(loadNotice).toHaveCount(0);
  await expect(testRow(page, "Cloudflare account enforces two-factor authentication")).toContainText("Passed");
});

test("compares run and catalog timestamps numerically when choosing the latest check result", async ({ page }) => {
  await mockSession(page, operator);
  await page.route(path, (route) => route.fulfill({
    json: connection({
      latestRun: run({
        finishedAt: "2026-12-07T09:00:00Z",
        checks: [
          checkSummary(
            "cloudflare-account-2fa-enforced",
            "Cloudflare account enforces two-factor authentication",
            "failed",
          ),
        ],
      }),
    }),
  }));
  await page.route(catalogPath, (route) => route.fulfill({
    json: {
      access: operator,
      entries: [
        catalogEntry(
          "cloudflare-account-2fa-enforced",
          "Cloudflare account enforces two-factor authentication",
          { result: "passed", checkId: "check-newer-fractional", checkedAt: "2026-12-07T09:00:00.500Z" },
        ),
      ],
      unknown: [],
    } satisfies TestCatalog,
  }));

  await page.goto("/cloudflare");
  const row = testRow(page, "Cloudflare account enforces two-factor authentication");
  await expect(row).toContainText("Passed");
  await expect(row.getByRole("link", { name: "Open check" })).toHaveAttribute("href", /check-newer-fractional/);
});

test("unconfigured server shows Not set up, no actions, and skips catalog read", { tag: "@matrix" }, async ({ page }) => {
  await mockSession(page, operator);
  let catalogReads = 0;
  await page.route(catalogPath, (route) => {
    catalogReads += 1;
    return route.fulfill({ json: defaultCatalog(operator) });
  });
  await page.route(path, (route) => route.fulfill({
    json: connection({
      configured: false, target: null, health: "not_configured", schedule: null, nextRunAt: null, latestRun: null,
    }, [], true),
  }));
  await page.goto("/cloudflare");

  const group = page.getByRole("group", { name: "Cloudflare" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(group.getByRole("heading")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  expect(catalogReads).toBe(0);
  await expectAccessible(page);
});

test("reviewers are refused the Cloudflare view and make no Cloudflare requests", async ({ page }) => {
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(`${path}**`, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.goto("/cloudflare");

  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Cloudflare", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Run (now|again)$/ })).toHaveCount(0);
  expect(reads).toBe(0);
});
