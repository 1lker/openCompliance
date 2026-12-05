import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";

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

/** The fill of a button, which tells a primary action from a secondary one without reading its label. */
const fillOf = (button: Locator) => button.evaluate((element) => getComputedStyle(element).backgroundColor);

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
  await page.getByRole("button", { name: "Open navigation", exact: true }).click();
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
  await expect(page.getByRole("heading", { name: "Azure connection", level: 1 })).toBeVisible();
  return {
    reads: () => reads,
    serve: (next: Connection) => {
      current = next;
    },
  };
}

test("an unconfigured connection says it is not set up and lists the tests it would run", { tag: "@matrix" }, async ({ page }) => {
  await openConnection(page, notConfigured);
  await expectNotSetUp(page.getByRole("group", { name: "Azure connection" }), { isOperator: true });
  const tests = page.getByRole("list", { name: "Azure tests" });
  await expect(tests.getByRole("listitem")).toHaveCount(3);
  await expect(page.getByRole("button", { name: /Run|Verify/ })).toHaveCount(0);
  await expectAccessible(page);
});

test("shows each subscription by name with its own results, coverage kept apart from the result", { tag: "@matrix" }, async ({ page }) => {
  const { reads } = await openConnection(page, configured);
  const production = page.getByRole("table", { name: "Tests in Northwind Production" });
  const staging = page.getByRole("table", { name: "Tests in Northwind Staging" });
  await expect(production.getByRole("row")).toHaveCount(4);
  await expect(production.getByRole("row").filter({ hasText: "secure transfer" })).toContainText("Failed");
  await expect(production.getByRole("row").filter({ hasText: "RDP" })).toContainText("Insufficient evidence");
  // An unreadable subscription leaves every test unproven and names why.
  for (const row of await staging.getByRole("row").filter({ hasText: /Defender|Storage|RDP/ }).all()) {
    await expect(row).toContainText("Insufficient evidence");
    await expect(row).toContainText("A permission is missing");
  }
  // Health is its own fact beside the results.
  const connection = page.getByRole("region", { name: "Connection" });
  await expect(connection.locator('[data-status-form="attention"]').first()).toContainText("Needs attention");
  await expect(connection).toContainText("Client secret file");
  await expect(page.getByRole("region", { name: "Schedule" })).toContainText("Every 24 hours");
  // Subscriptions read by name; their IDs are only copyable facts.
  await expect(page.getByRole("heading", { name: "Northwind Production", level: 3 })).toBeVisible();
  await expect(page.getByRole("button", { name: "Copy subscription ID" })).toHaveCount(2);
  expect(reads()).toBe(1);
  await expectAccessible(page);
});

test("has no primary action and runs again from the page header", { tag: "@matrix" }, async ({ page }) => {
  const { reads, serve } = await openConnection(page, configured);
  let started = 0;
  await page.route("**/api/connectors/azure/runs", (route) => {
    started += 1;
    expect(route.request().method()).toBe("POST");
    serve({ ...configured, lastRun: { ...configured.lastRun!, finishedAt: null, complete: null, subscriptions: null, requested: true, running: true } });
    return route.fulfill({ status: 202, json: { access: operator, runId: "7" } });
  });
  // The run reads everything the connection tests, so it is the page's action: in the header, and not in the Results section.
  const header = page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
  const run = header.getByRole("button", { name: "Run again" });
  await expect(run).toBeVisible();
  await expect(page.getByRole("region", { name: "Results" }).getByRole("button", { name: /^Run/ })).toHaveCount(0);
  // Every action is secondary: the same fill, and no other labelled button on the screen.
  const verify = page.getByRole("button", { name: "Verify connection" });
  expect(await fillOf(run)).toBe(await fillOf(verify));
  const labelled = await page.getByRole("main").getByRole("button").evaluateAll((buttons) =>
    buttons.map((button) => button.getAttribute("aria-label") ?? button.textContent?.trim() ?? ""));
  expect(labelled.filter((label) => !label.startsWith("Copy "))).toEqual([
    "Run again", "Verify connection", "Edit schedule", "Disable schedule",
  ]);
  for (const name of ["Edit schedule", "Disable schedule"]) {
    expect(await fillOf(page.getByRole("button", { name }))).toBe(await fillOf(verify));
  }
  await run.click();
  await expect(page.getByLabel("Notifications").getByText("Run started.")).toBeVisible();
  expect(started).toBe(1);
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Running since");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  expect(reads()).toBe(2);
});

test("verification names the credential and each subscription's missing permissions", { tag: "@matrix" }, async ({ page }) => {
  await openConnection(page, configured);
  let verified = 0;
  await page.route("**/api/connectors/azure/verify", (route) => {
    verified += 1;
    return route.fulfill({ json: verification });
  });
  await page.getByRole("button", { name: "Verify connection" }).click();
  const list = page.getByRole("list", { name: "Subscriptions verified" });
  await expect(list.getByRole("listitem")).toHaveCount(2);
  await expect(list.getByRole("listitem").nth(1)).toContainText("Missing Microsoft.Security/pricings/read");
  await expect(list.getByRole("listitem").nth(0)).toContainText("Readable");
  await expect(page.getByRole("region", { name: "Connection" })).toContainText("Credential accepted");
  expect(verified).toBe(1);
  await expectAccessible(page);
});

test("a disconnected connector says the schedule stopped and cannot run", { tag: "@matrix" }, async ({ page }) => {
  await openConnection(page, { ...configured, disconnected: true, nextRunAt: null });
  await expect(page.getByText("Azure is disconnected")).toBeVisible();
  await expect(page.getByRole("link", { name: "Open Connections" })).toHaveAttribute("href", "/connectors");
  await expect(page.getByRole("button", { name: "Run again" })).toBeDisabled();
  await expect(page.getByRole("region", { name: "Schedule" })).toContainText("Stopped");
  await expectAccessible(page);
});

test("a run cut off by a restart no longer reads as running, and Run again starts a new one", { tag: "@matrix" }, async ({ page }) => {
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

test("an operator enables the schedule from a day's interval and disables it", { tag: "@matrix" }, async ({ page }) => {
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
  const schedule = page.getByRole("region", { name: "Schedule" });
  await expect(schedule).toContainText("Not set up");
  await expect(schedule.getByRole("button", { name: "Disable schedule" })).toHaveCount(0);
  await schedule.getByRole("button", { name: "Enable schedule" }).click();
  const drawer = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(drawer.getByLabel("Interval (hours)")).toHaveValue("24");
  await expectAccessible(page);
  await drawer.getByRole("button", { name: "Enable schedule" }).click();
  await expect(drawer).toBeHidden();
  await expect(schedule).toContainText("Every 24 hours");
  await schedule.getByRole("button", { name: "Disable schedule" }).click();
  await expect(schedule).toContainText("Off");
  await expect(schedule.getByRole("button", { name: "Enable schedule" })).toBeVisible();
  expect(saved).toEqual([{ enabled: true, intervalHours: 24 }, { enabled: false, intervalHours: 24 }]);
  // The saved connection comes back with each change; nothing is read again.
  expect(reads()).toBe(1);
});

test("a disconnected connector cannot enable a schedule", async ({ page }) => {
  await openConnection(page, { ...configured, schedule: null, disconnected: true, nextRunAt: null });
  await expect(page.getByRole("button", { name: "Enable schedule" })).toBeDisabled();
});

test("an operator reaches it from Connectors, and a reviewer has no way to it", { tag: "@matrix" }, async ({ page }) => {
  await openConnection(page, configured);
  await page.route(/\/api\/connectors\/inventory$/, (route) => route.fulfill({ json: { access: operator, connectors: [] } }));
  const operatorNavigation = await openNavigation(page);
  await expect(operatorNavigation.getByRole("link", { name: "Azure connection", exact: true })).toHaveCount(0);
  await operatorNavigation.getByRole("link", { name: "Connectors", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();
  await page.getByRole("table", { name: "Connectors" }).getByRole("link", { name: "Azure", exact: true }).click();
  await expect(page).toHaveURL("/azure");
  await expect(page.getByRole("heading", { name: "Azure connection", level: 1 })).toBeVisible();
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
  await expect(reviewerNavigation.getByRole("link", { name: "Azure connection", exact: true })).toHaveCount(0);
  await expect(reviewerNavigation.getByRole("link", { name: "Connectors", exact: true })).toHaveCount(0);
  expect(reads).toBe(0);
});
