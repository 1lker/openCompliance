import { expect, test, type Locator, type Page } from "@playwright/test";
import { connectorTables, openConnectorGroups } from "./support/connectorList";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { clippedText, doubleTextSize, horizontalOverflow } from "./support/textZoom";

type Connection = components["schemas"]["AzureConnection"];
type Verification = components["schemas"]["AzureVerification"];
type TestResult = components["schemas"]["AzureTestResult"];

const connectionPath = "**/api/connectors/azure";
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;

const production = "11111111-2222-3333-4444-555555555555";
const staging = "66666666-7777-8888-9999-000000000000";
const tenant = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

const tests = [
  { ruleId: "azure-defender-plans-enabled", title: "Defender plans are on" },
  { ruleId: "azure-storage-secure-transfer", title: "Storage accounts require secure transfer" },
  { ruleId: "azure-nsg-no-rdp-from-internet", title: "No network security group allows RDP from the internet" },
];

function result(ruleId: string, overrides: Partial<TestResult> = {}): TestResult {
  const test = tests.find((item) => item.ruleId === ruleId)!;
  return {
    ruleId,
    title: test.title,
    result: "passed",
    coverage: "complete",
    coverageReasons: [],
    checkedAt: "2026-12-04T06:00:00Z",
    checkId: `check-${ruleId}`,
    ...overrides,
  };
}

const configured: Connection = {
  access: operator,
  configured: true,
  tests,
  tenantId: tenant,
  subscriptions: [production, staging],
  clientId: "12345678-90ab-cdef-1234-567890abcdef",
  credentialSource: "client_secret",
  schedule: { enabled: true, intervalHours: 24 },
  health: "degraded",
  disconnected: false,
  lastRun: {
    startedAt: "2026-12-04T05:59:00Z",
    finishedAt: "2026-12-04T06:00:00Z",
    complete: false,
    subscriptions: 2,
    requested: false,
    running: false,
  },
  nextRunAt: "2026-12-05T06:00:00Z",
  results: [
    {
      subscriptionId: production,
      subscriptionName: "Northwind Production",
      tests: [
        result("azure-defender-plans-enabled"),
        result("azure-storage-secure-transfer", { result: "failed" }),
        result("azure-nsg-no-rdp-from-internet", { result: "insufficient_evidence" }),
      ],
    },
    {
      subscriptionId: staging,
      subscriptionName: "Northwind Staging",
      tests: tests.map((test) => result(test.ruleId, {
        result: "insufficient_evidence",
        coverage: "unknown",
        coverageReasons: ["missing_permission"],
      })),
    },
  ],
};

const notConfigured: Connection = {
  ...configured,
  configured: false,
  tenantId: null,
  subscriptions: [],
  clientId: null,
  credentialSource: null,
  schedule: null,
  health: "not_configured",
  lastRun: null,
  nextRunAt: null,
  results: [],
};

const verification: Verification = {
  access: operator,
  checkedAt: "2026-12-04T09:00:00Z",
  credentialSource: "client_secret",
  credential: "accepted",
  health: "degraded",
  requiredPermissions: ["Microsoft.Resources/subscriptions/read", "Microsoft.Security/pricings/read"],
  subscriptions: [
    {
      subscriptionId: production,
      subscriptionName: "Northwind Production",
      access: "readable",
      missingPermissions: [],
      permissionsRead: true,
    },
    {
      subscriptionId: staging,
      subscriptionName: "Northwind Staging",
      access: "readable",
      missingPermissions: ["Microsoft.Security/pricings/read"],
      permissionsRead: true,
    },
  ],
};

const pageHeader = (page: Page) => page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
const menuItem = (page: Page, name: string) => page.getByRole("menuitem", { name, exact: true });

async function openConnectionMenu(page: Page) {
  await pageHeader(page).getByRole("button", { name: "Azure connection actions", exact: true }).click();
}

/** The value beside a fact's label, so a test pins the label and its value together. */
function fact(scope: Locator, label: string) {
  return scope.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

/** The sidebar from 1024 px; below that, the navigation drawer, opened. */
async function openNavigation(page: Page): Promise<Locator> {
  if ((page.viewportSize()?.width ?? 1440) >= 1024) {
    const sidebar = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await expect(sidebar).toBeVisible();
    return sidebar;
  }
  await navigationToggle(page).click();
  const drawer = page.getByRole("dialog", { name: "Navigation", exact: true });
  await expect(drawer).toBeVisible();
  return drawer;
}

async function openConnection(page: Page, connection: Connection) {
  await mockSession(page, operator);
  let reads = 0;
  let current = connection;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: current });
  });
  await page.goto("/azure");
  await expect(page.getByRole("heading", { name: "Azure", level: 1 })).toBeVisible();
  return {
    reads: () => reads,
    serve: (next: Connection) => {
      current = next;
    },
  };
}

test("an unconfigured connection says it is not set up and lists the tests it would run", async ({ page }) => {
  await openConnection(page, notConfigured);
  const group = page.getByRole("group", { name: "Azure" });
  await expectNotSetUp(group, { isOperator: true });
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(group.getByRole("heading")).toHaveCount(0);
  const tests = page.getByRole("list", { name: "Azure tests" });
  await expect(tests.getByRole("listitem")).toHaveCount(3);
  await expect(page.getByRole("button", { name: /Run|Verify/ })).toHaveCount(0);
  await expectAccessible(page);
});

test("with text at 200%, the tests an unconfigured connection would run show their whole names", { tag: "@narrow" }, async ({ page }) => {
  await openConnection(page, notConfigured);
  const tests = page.getByRole("list", { name: "Azure tests" });
  await expect(tests.getByRole("listitem")).toHaveCount(3);
  await doubleTextSize(page);
  await expect.poll(() => horizontalOverflow(page)).toBe(0);
  await expect.poll(() => clippedText(tests)).toEqual([]);
});

test("shows each subscription by name with its own results, coverage kept apart from the result", { tag: "@narrow" }, async ({ page }) => {
  const { reads } = await openConnection(page, configured);
  const production = page.getByRole("table", { name: "Tests in Northwind Production" });
  const staging = page.getByRole("table", { name: "Tests in Northwind Staging" });
  await expect(production.getByRole("row")).toHaveCount(4);
  await expect(production.getByRole("link", { name: "Defender plans are on" }))
    .toHaveAttribute("href", "/tests?rule=azure-defender-plans-enabled");
  await expect(production.getByRole("row").filter({ hasText: "secure transfer" })).toContainText("Failed");
  await expect(production.getByRole("row").filter({ hasText: "RDP" })).toContainText("Insufficient evidence");
  // An unreadable subscription leaves every test unproven and names why.
  for (const row of await staging.getByRole("row").filter({ hasText: /Defender|Storage|RDP/ }).all()) {
    await expect(row).toContainText("Insufficient evidence");
    await expect(row).toContainText("A permission is missing");
  }
  // Health sits beside the title in the header; the facts strip holds subscriptions, schedule, runs and tenant.
  await expect(pageHeader(page).locator('[data-status-tone="warning"]').first()).toContainText("Needs attention");
  const connection = page.getByRole("region", { name: "Connection" });
  await expect(connection).toContainText("2 subscriptions");
  await expect(connection).toContainText("Every 24 hours");
  await expect(page.getByRole("region", { name: "Access" })).toContainText("Client secret file");
  // Subscriptions read by name; a subscription's ID stands beside its heading as text, with no copy button.
  await expect(page.getByRole("heading", { name: "Northwind Production", level: 3 })).toBeVisible();
  for (const subscriptionId of configured.subscriptions) {
    await expect(page.getByText(subscriptionId, { exact: true })).toBeVisible();
  }
  await expect(page.getByRole("button", { name: "Copy subscription ID" })).toHaveCount(0);
  expect(reads()).toBe(1);
  await expectAccessible(page);
});

test("has no primary action and runs again from the page header", async ({ page }) => {
  const { reads, serve } = await openConnection(page, configured);
  let started = 0;
  await page.route("**/api/connectors/azure/runs", (route) => {
    started += 1;
    expect(route.request().method()).toBe("POST");
    serve({ ...configured, lastRun: { ...configured.lastRun!, finishedAt: null, complete: null, subscriptions: null, requested: true, running: true } });
    return route.fulfill({ status: 202, json: { access: operator, runId: "7" } });
  });
  // The run reads everything the connection tests, so it is the page's action: in the header, and not in the Tests section.
  const header = pageHeader(page);
  const run = header.getByRole("button", { name: "Run again" });
  await expect(run).toBeVisible();
  await expect(page.getByRole("region", { name: "Tests" }).getByRole("button", { name: /^Run/ })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Verify connection" })).toBeVisible();
  await expect(page.getByRole("button", { name: /^(Edit|Disable|Enable) schedule$/ })).toHaveCount(0);
  await run.click();
  await expect(page.getByLabel("Notifications").getByText("Run started.")).toBeVisible();
  expect(started).toBe(1);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Running since");
  await expect(header.getByRole("button", { name: "Run again" })).toBeDisabled();
  expect(reads()).toBe(2);
});

test("verification names the credential and each subscription's missing permissions", async ({ page }) => {
  await openConnection(page, configured);
  let verified = 0;
  await page.route("**/api/connectors/azure/verify", (route) => {
    verified += 1;
    return route.fulfill({ json: verification });
  });
  const response = page.waitForResponse("**/api/connectors/azure/verify");
  await page.getByRole("button", { name: "Verify connection" }).click();
  await response;
  const list = page.getByRole("list", { name: "Subscriptions verified" });
  await expect(list.getByRole("listitem")).toHaveCount(2);
  await expect(list.getByRole("listitem").nth(1)).toContainText("Missing Microsoft.Security/pricings/read");
  await expect(list.getByRole("listitem").nth(0)).toContainText("Readable");
  await expect(page.getByRole("region", { name: "Access" })).toContainText("Credential accepted");
  expect(verified).toBe(1);
  await expectAccessible(page);
});

test("after Verify, the identity the connection signed in as is a fact under Access", { tag: "@narrow" }, async ({ page }) => {
  await openConnection(page, configured);
  const identity = "oc-reader@example-project.onmicrosoft.com";
  await page.route("**/api/connectors/azure/verify", (route) => route.fulfill({ json: { ...verification, identity } }));
  const access = page.getByRole("region", { name: "Access" });
  await expect(access.getByText(identity)).toHaveCount(0);
  await access.getByRole("button", { name: "Verify connection" }).click();
  await expect(fact(access, "Identity used")).toContainText(identity);
  await expect.poll(() => horizontalOverflow(page)).toBe(0);
  await expectAccessible(page);
});

test("a verification that names no identity adds no identity fact", async ({ page }) => {
  await openConnection(page, configured);
  await page.route("**/api/connectors/azure/verify", (route) => route.fulfill({ json: { ...verification, identity: null } }));
  const access = page.getByRole("region", { name: "Access" });
  const verified = page.waitForResponse("**/api/connectors/azure/verify");
  await access.getByRole("button", { name: "Verify connection" }).click();
  await verified;
  await expect(page.getByRole("list", { name: "Subscriptions verified" })).toBeVisible();
  await expect(access.locator("dt", { hasText: /^Identity used$/ })).toHaveCount(0);
});

test("a later verify that fails does not leave the earlier identity on screen", async ({ page }) => {
  await openConnection(page, configured);
  const identity = "oc-reader@example-project.onmicrosoft.com";
  let posts = 0;
  await page.route("**/api/connectors/azure/verify", (route) => {
    posts += 1;
    return posts === 1
      ? route.fulfill({ json: { ...verification, identity } })
      : route.fulfill({ status: 502, json: { error: "upstream_error" } });
  });
  const access = page.getByRole("region", { name: "Access" });
  await access.getByRole("button", { name: "Verify connection" }).click();
  await expect(fact(access, "Identity used")).toContainText(identity);
  await access.getByRole("button", { name: "Verify connection" }).click();
  await expect(access.getByRole("alert").filter({ hasText: "could not be verified" })).toBeVisible();
  await expect(access.locator("dt", { hasText: /^Identity used$/ })).toHaveCount(0);
  await expect(access.getByText(identity)).toHaveCount(0);
  expect(posts).toBe(2);
});

test("a disconnected connector says the schedule stopped and cannot run", async ({ page }) => {
  await openConnection(page, { ...configured, disconnected: true, nextRunAt: null });
  await expect(page.getByRole("main").getByText("Azure is disconnected", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: "Open Connectors" })).toHaveAttribute("href", "/connectors");
  await expect(pageHeader(page).getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Stopped");
  await expectAccessible(page);
});

test("a run cut off by a restart no longer reads as running, and Run again starts a new one", async ({ page }) => {
  const cutOff: Connection = {
    ...configured,
    schedule: { enabled: false, intervalHours: 24 },
    nextRunAt: null,
    lastRun: { ...configured.lastRun!, finishedAt: null, complete: null, subscriptions: null, running: false },
  };
  await openConnection(page, cutOff);
  let started = 0;
  await page.route("**/api/connectors/azure/runs", (route) => {
    started += 1;
    return route.fulfill({ status: 202, json: { access: operator, runId: "8" } });
  });
  const connection = page.getByRole("region", { name: "Connection" });
  await expect(connection).not.toContainText("Running since");
  await expect(connection.locator("time").first()).toHaveAttribute("datetime", configured.lastRun!.startedAt);
  const run = page.getByRole("button", { name: "Run again" });
  await expect(run).toBeEnabled();
  await run.click();
  await expect(page.getByLabel("Notifications").getByText("Run started.")).toBeVisible();
  expect(started).toBe(1);
  await expectAccessible(page);
});

test("a configured connection with no run yet says the first run records the results", async ({ page }) => {
  await openConnection(page, { ...configured, health: "configured", lastRun: null, results: [] });
  await expect(page.getByRole("heading", { name: "No results yet" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Run now" })).toBeEnabled();
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("No run yet");
});

test("an operator enables the schedule from a day's interval, edits it and disables it through the shared dialog and header menu", async ({ page }) => {
  const { reads } = await openConnection(page, { ...configured, schedule: null, nextRunAt: null });
  const saved: unknown[] = [];
  await page.route("**/api/connectors/azure/schedule", (route) => {
    expect(route.request().method()).toBe("PUT");
    const body = route.request().postDataJSON() as { enabled: boolean; intervalHours: number };
    saved.push(body);
    return route.fulfill({ json: {
      ...configured,
      schedule: body,
      nextRunAt: body.enabled ? "2026-12-05T06:00:00Z" : null,
    } });
  });
  const facts = page.getByRole("region", { name: "Connection" });
  const header = pageHeader(page);
  await expect(facts).toContainText("Off");
  await openConnectionMenu(page);
  await expect(menuItem(page, "Edit schedule")).toHaveCount(0);
  await expect(menuItem(page, "Disable schedule")).toHaveCount(0);
  await page.keyboard.press("Escape");

  await header.getByRole("button", { name: "Enable schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(dialog.getByLabel("Interval (hours)")).toHaveValue("24");
  await expect(dialog.getByRole("textbox")).toHaveCount(1);
  await expectAccessible(page);
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(facts).toContainText("Every 24 hours");
  await expect(header.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);

  await openConnectionMenu(page);
  await menuItem(page, "Edit schedule").click();
  const edit = page.getByRole("dialog", { name: "Edit schedule" });
  await expect(edit.getByLabel("Interval (hours)")).toHaveValue("24");
  for (const invalid of ["0", "169", "1.5", ""]) {
    await edit.getByLabel("Interval (hours)").fill(invalid);
    await expect(edit.getByRole("button", { name: "Save schedule" })).toBeDisabled();
  }
  await edit.getByLabel("Interval (hours)").fill("12");
  await edit.getByRole("button", { name: "Save schedule" }).click();
  await expect(edit).toBeHidden();
  await expect(facts).toContainText("Every 12 hours");

  await openConnectionMenu(page);
  await menuItem(page, "Disable schedule").click();
  await expect(facts).toContainText("Off");
  await expect(header.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  expect(saved).toEqual([
    { enabled: true, intervalHours: 24 },
    { enabled: true, intervalHours: 12 },
    { enabled: false, intervalHours: 12 },
  ]);
  // The saved connection comes back with each change; nothing is read again.
  expect(reads()).toBe(1);
});

test("the header menu links out and confirms Disconnect", async ({ page }) => {
  const { serve } = await openConnection(page, configured);
  let disconnected = 0;
  await page.route("**/api/connectors/inventory/azure/disconnect", (route) => {
    disconnected += 1;
    expect(route.request().method()).toBe("POST");
    serve({ ...configured, disconnected: true, nextRunAt: null });
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          provider: "azure",
          collection: "disconnected",
          health: "disconnected",
          healthReason: null,
          resources: [production, staging],
          secretReference: { source: "file", reference: "/run/secrets/azure_client_secret" },
          previousSecretReference: null,
          rotatedAt: null,
          disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
          lastAttemptAt: "2026-12-04T06:00:00Z",
          lastCompleteRunAt: null,
          lastRunCoverage: "incomplete",
          nextRunAt: null,
          collectedResource: null,
          secretProblem: null,
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });
  await openConnectionMenu(page);
  await expect(menuItem(page, "Open Workspace settings")).toHaveAttribute("href", "/settings/workspace?section=server-health");
  await menuItem(page, "Disconnect").click();
  const confirm = page.getByRole("alertdialog", { name: "Disconnect Azure?" });
  await expect(confirm).toBeVisible();
  await confirm.getByRole("button", { name: "Disconnect" }).click();
  await expect(confirm).toBeHidden();
  expect(disconnected).toBe(1);
  await expect(page.getByRole("main").getByText("Azure is disconnected", { exact: true })).toBeVisible();
});

test("a disconnected connector cannot enable a schedule", async ({ page }) => {
  await openConnection(page, { ...configured, schedule: null, disconnected: true, nextRunAt: null });
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule" })).toBeDisabled();
});

test("an operator reaches it from Connectors, and a reviewer has no way to it", { tag: "@narrow" }, async ({ page }) => {
  await openConnection(page, configured);
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [] } }));
  const operatorNavigation = await openNavigation(page);
  await expect(operatorNavigation.getByRole("link", { name: "Azure", exact: true })).toHaveCount(0);
  await operatorNavigation.getByRole("link", { name: "Connectors", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();
  await openConnectorGroups(page);
  await connectorTables(page).getByRole("link", { name: "Azure", exact: true }).click();
  await expect(page).toHaveURL("/azure");
  await expect(page.getByRole("heading", { name: "Azure", level: 1 })).toBeVisible();
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/checks**", (route) => route.fulfill({ json: { access: reviewer, checks: [], nextCursor: null } }));
  await page.goto("/azure");
  const reviewerNavigation = await openNavigation(page);
  await expect(reviewerNavigation.getByRole("link", { name: "Azure", exact: true })).toHaveCount(0);
  await expect(reviewerNavigation.getByRole("link", { name: "Connectors", exact: true })).toHaveCount(0);
  expect(reads).toBe(0);
});
