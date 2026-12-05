import { readFileSync } from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { NOT_ENABLED } from "../src/connectors/providerDisplay";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

type Connector = components["schemas"]["ConnectorInventoryItem"];
type ResourceCheck = components["schemas"]["ConnectorResourceCheck"];
type GoogleCloud = components["schemas"]["GoogleCloudConnection"];
type Slack = components["schemas"]["SlackConnection"];
type EmailDomains = components["schemas"]["EmailDomains"];

const inventoryPath = /\/api\/connectors\/inventory$/;
const googleCloudPath = /\/api\/connectors\/google-cloud$/;
const slackPath = /\/api\/connectors\/slack$/;
const emailDomainsPath = /\/api\/email-domains$/;

/** Every connector the API contract names; the Connectors page lists each one. */
const contractProviders = (JSON.parse(readFileSync(new URL("../openapi.json", import.meta.url), "utf8")) as {
  components: { schemas: { ConnectorProvider: { enum: string[] } } };
}).components.schemas.ConnectorProvider.enum;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;

const github: Connector = {
  provider: "github",
  collection: "connected",
  health: "healthy",
  resources: ["northwind/payments-api", "northwind/web-portal"],
  secretReference: { source: "file", reference: "/run/secrets/github_app_key" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-03T06:00:00Z",
  lastCompleteRunAt: "2026-12-03T06:00:00Z",
  lastRunCoverage: "complete",
  nextRunAt: "2026-12-04T06:00:00Z",
  collectedResource: { resource: "northwind/payments-api", selected: true },
  secretProblem: null,
  actions: { validate: true, changeScope: true, rotateSecret: true },
};

const google: Connector = {
  provider: "google_workspace",
  collection: "connected",
  health: "degraded",
  resources: ["C01abc", "112233", "445566"],
  secretReference: { source: "file", reference: "/run/secrets/google_workspace_client_secret" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-02T15:20:00Z",
  lastCompleteRunAt: "2026-11-28T10:00:00Z",
  lastRunCoverage: "incomplete",
  nextRunAt: null,
  collectedResource: null,
  secretProblem: null,
  actions: { validate: false, changeScope: false, rotateSecret: false },
};

const googleCloudOff: GoogleCloud = {
  access: operator, configured: false, tests: [], scopeKind: null, scope: [], serviceAccount: null,
  credentialSource: null, schedule: null, health: "not_configured", lastRun: null, projects: [],
};
const googleCloudOn: GoogleCloud = {
  ...googleCloudOff,
  configured: true,
  tests: [{ ruleId: "google-cloud.bucket-not-public", title: "No Cloud Storage bucket is open to the public" }],
  scopeKind: "projects",
  scope: ["northwind-prod-421"],
  serviceAccount: "open-compliance-reader@northwind-prod-421.iam.gserviceaccount.com",
  credentialSource: "application_default",
  health: "verified",
  lastRun: { startedAt: "2026-12-04T08:59:00Z", finishedAt: "2026-12-04T09:00:00Z", complete: true, projects: 1, requested: false },
  projects: [{
    projectId: "northwind-prod-421",
    projectName: "Northwind production",
    tests: [{
      ruleId: "google-cloud.bucket-not-public", title: "No Cloud Storage bucket is open to the public", result: "passed",
      coverage: "complete", coverageReasons: [], checkedAt: "2026-12-04T09:00:00Z", checkId: "gcp-bucket-4f1c2a",
    }],
  }],
};
const slackOff: Slack = {
  configured: false, installMethod: null, requiredScopes: ["users:read"], connection: null, latestRun: null,
  health: "not_configured", enterpriseInstallOffered: false,
};
const noEmailDomains: EmailDomains = { access: operator, resolver: "1.1.1.1", running: false, schedule: null, lastRun: null, domains: [] };

/** What each connector the inventory does not report on reads on its own screen. */
type OwnReads = { googleCloud: GoogleCloud; slack: Slack; emailDomains: EmailDomains };
const ownDefaults: OwnReads = { googleCloud: googleCloudOff, slack: slackOff, emailDomains: noEmailDomains };

const lostAccess: ResourceCheck[] = [
  { resource: "northwind/payments-api", reachable: true, problem: null, missingPermissions: [] },
  {
    resource: "northwind/web-portal", reachable: false, problem: "missing_permission",
    missingPermissions: ["metadata:read", "pull_requests:read"],
  },
];

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

async function routeOwnReads(page: Page, own: Partial<OwnReads> = {}) {
  const reads = { ...ownDefaults, ...own };
  await page.route(googleCloudPath, (route) => route.fulfill({ json: reads.googleCloud }));
  await page.route(slackPath, (route) => route.fulfill({ json: reads.slack }));
  await page.route(emailDomainsPath, (route) => route.fulfill({ json: reads.emailDomains }));
}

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

async function openInventory(page: Page, connectors: Connector[], own: Partial<OwnReads> = {}) {
  await mockSession(page, operator);
  await routeOwnReads(page, own);
  let reads = 0;
  await page.route(inventoryPath, (route) => {
    reads += 1;
    return route.fulfill({ json: { access: operator, connectors } });
  });
  await page.goto("/?view=connectors");
  await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();
  return () => reads;
}

async function openMenu(page: Page, provider: string) {
  await page.getByRole("button", { name: `Actions for ${provider}` }).click();
}

test("lists every enabled connector with its selection, health and last complete run", async ({ page }) => {
  const reads = await openInventory(page, [github, google]);
  const table = page.getByRole("table", { name: "Connectors" });
  await expect(table.getByRole("row")).toHaveCount(1 + contractProviders.length);
  await expect(table).toContainText("northwind/payments-api");
  // A healthy connection is on; a degraded one asks for attention.
  const healthForm = (provider: string) =>
    table.getByRole("row").filter({ hasText: provider }).locator("[data-status-form]").first();
  await expect(healthForm("GitHub")).toHaveAttribute("data-status-form", "on");
  await expect(healthForm("Google Workspace")).toHaveAttribute("data-status-form", "attention");
  await expect(page.getByText(`${contractProviders.length} connectors`)).toBeVisible();
  await expect(page.getByRole("link", { name: "What each connector would test" })).toHaveAttribute("href", "/connector-coverage");
  expect(reads()).toBe(1);
  await expectAccessible(page);
});

test("tells a failing connection from a degraded one by the tone of its mark", async ({ page }) => {
  await openInventory(page, [{ ...github, health: "failing" }, google]);
  const table = page.getByRole("table", { name: "Connectors" });
  const mark = (provider: string) =>
    table.getByRole("row").filter({ hasText: provider }).locator("[data-status-form]").first();
  await expect(mark("GitHub")).toHaveAttribute("data-status-form", "failure");
  await expect(mark("Google Workspace")).toHaveAttribute("data-status-form", "attention");
  const iconColor = (provider: string) => mark(provider).locator("svg").first().evaluate((icon) => getComputedStyle(icon).color);
  expect(await iconColor("GitHub")).not.toBe(await iconColor("Google Workspace"));
  await expectAccessible(page);
});

test("names the Google Workspace customer account instead of printing Directory IDs, and shortens only the secret directory", async ({ page }) => {
  await openInventory(page, [github, google]);
  const row = page.getByRole("row").filter({ hasText: "Google Workspace" });
  await expect(row).toContainText("Customer account");
  await expect(row).not.toContainText("selected user");
  for (const id of google.resources) await expect(row).not.toContainText(id);
  await expect(row.getByRole("button", { name: /^Copy/ })).toHaveCount(0);
  await expect(row.locator("code")).toHaveText(["…/google_workspace_client_secret"]);
  await row.locator("code").hover();
  await expect(page.getByRole("tooltip")).toHaveText(google.secretReference.reference);
  await expectAccessible(page);
});

test("marks the repository runs collect and shows no next run when the configured one is not selected", async ({ page }) => {
  await openInventory(page, [{
    ...github,
    resources: ["northwind/web-portal", "northwind/docs"],
    collectedResource: { resource: "northwind/payments-api", selected: false },
    nextRunAt: null,
  }, google]);
  const row = page.getByRole("row").filter({ hasText: "GitHub" });
  await expect(row.getByText("Validated only", { exact: true })).toHaveCount(2);
  await expect(row.getByText("Collected", { exact: true })).toHaveCount(0);
  await expect(row.locator("code").filter({ hasText: "northwind/payments-api" })).toHaveCount(1);
  await expect(row.getByText(/^Next run/).locator("time")).toHaveCount(0);
  await expectAccessible(page);
});

test("marks the one selected repository that runs collect", async ({ page }) => {
  await openInventory(page, [github]);
  const row = page.getByRole("row").filter({ hasText: "GitHub" });
  await expect(row.getByText("Collected", { exact: true })).toHaveCount(1);
  await expect(row.getByText("Validated only", { exact: true })).toHaveCount(1);
  await expect(row.getByText(/^Collected/).locator("xpath=..")).toContainText("northwind/payments-api");
  await expect(row.getByText(/^Next run/).locator("time")).toHaveCount(1);
});

test("names each secret problem in the row", async ({ page }) => {
  await mockSession(page, operator);
  let connectors: Connector[] = [];
  await page.route(inventoryPath, (route) => route.fulfill({ json: { access: operator, connectors } }));
  const rows: string[] = [];
  for (const secretProblem of [null, "unreadable", "refused", "invalid_key"] as const) {
    connectors = [{ ...github, health: "failing", secretProblem }];
    await page.goto("/?view=connectors");
    rows.push(await page.getByRole("row").filter({ hasText: "GitHub" }).innerText());
  }
  expect(new Set(rows).size).toBe(4);
});

test("validate reports the repository the credential lost and the one it still reaches", async ({ page }) => {
  await openInventory(page, [github, google]);
  let validated = 0;
  await page.route("**/api/connectors/inventory/github/validate", (route) => {
    validated += 1;
    return route.fulfill({
      json: { access: operator, connector: { ...github, health: "degraded" }, resources: lostAccess },
    });
  });
  await page.getByRole("button", { name: "Validate GitHub" }).click();
  const result = page.getByRole("region", { name: "GitHub validation" });
  await expect(result.getByRole("listitem")).toHaveCount(2);
  await expect(result.getByRole("listitem").nth(1)).toContainText("northwind/web-portal");
  expect(validated).toBe(1);
  await expectAccessible(page);
});

test("rotates a secret reference in a drawer and keeps the previous one until a run completes", async ({ page }) => {
  await openInventory(page, [github]);
  let body: unknown;
  await page.route("**/api/connectors/inventory/github/secret-reference", async (route) => {
    body = route.request().postDataJSON();
    await route.fulfill({
      json: {
        access: operator,
        connector: {
          ...github,
          secretReference: { source: "file", reference: "github_app_key_2026" },
          previousSecretReference: "/run/secrets/github_app_key",
          rotatedAt: "2026-12-03T09:00:00Z",
        },
        resources: lostAccess.slice(0, 1),
      },
    });
  });
  await openMenu(page, "GitHub");
  await page.getByRole("menuitem", { name: "Rotate secret" }).click();
  const drawer = page.getByRole("dialog", { name: "Rotate secret" });
  await drawer.getByRole("textbox", { name: "Secret reference" }).fill("github_app_key_2026");
  await drawer.getByRole("button", { name: "Rotate secret" }).click();
  await expect(drawer).toBeHidden();
  expect(body).toEqual({ reference: "github_app_key_2026" });
  await expect(page.getByRole("table", { name: "Connectors" })).toContainText("Previous reference kept");
});

test("disconnect asks first, names the consequence and keeps the row", async ({ page }) => {
  await openInventory(page, [github, google]);
  let disconnected = 0;
  await page.route("**/api/connectors/inventory/github/disconnect", (route) => {
    disconnected += 1;
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          ...github, collection: "disconnected", health: "disconnected", nextRunAt: null,
          disconnected: { at: "2026-12-03T09:10:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });
  await openMenu(page, "GitHub");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect GitHub?" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(disconnected).toBe(1);
  const table = page.getByRole("table", { name: "Connectors" });
  await expect(table).toContainText("Priya Shah");
  await expect(table.getByRole("row")).toHaveCount(1 + contractProviders.length);
});

test("names who disconnected a connector, also after they left or with no name set", async ({ page }) => {
  const stopped = (by: { id: string; displayName: string; active: boolean }) => ({
    collection: "disconnected" as const, health: "disconnected" as const, nextRunAt: null,
    disconnected: { at: "2026-12-03T09:10:00Z", by },
    actions: { validate: false, changeScope: false, rotateSecret: false },
  });
  await openInventory(page, [
    { ...github, ...stopped({ id: "former-operator", displayName: "Marcus Lee", active: false }) },
    { ...google, ...stopped({ id: "new-operator", displayName: "", active: true }) },
  ]);
  const table = page.getByRole("table", { name: "Connectors" });
  await expect(table).toContainText("By Marcus Lee (left the workspace)");
  await expect(table).toContainText("By Name not set");
  await expect(table).not.toContainText("former-operator");
  await expect(table).not.toContainText("new-operator");
});

test("lists every connector with its state, and its name opens its own page", async ({ page }) => {
  const azure: Connector = {
    ...google, provider: "azure", resources: ["0b1f6471-1bf0-4dda-aec3-111122223333"],
    collection: "disconnected", health: "disconnected", lastRunCoverage: null,
    disconnected: { at: "2026-12-01T11:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
  };
  await openInventory(page, [github, azure], { googleCloud: googleCloudOn });
  const table = page.getByRole("table", { name: "Connectors" });
  const row = (name: string) => table.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
  const state = (name: string) => row(name).locator("[data-status-form]").first();
  const expected: [name: string, href: string, form: "on" | "plain", notEnabled: boolean][] = [
    ["GitHub", "/github", "on", false],
    ["Google Workspace", "/google-workspace", "plain", true],
    ["Google Cloud", "/google-cloud", "on", false],
    ["Slack", "/slack", "plain", true],
    ["Email domains", "/email-domains", "plain", false],
    ["Azure", "/azure", "plain", false],
    ["AWS", "/aws", "plain", true],
  ];
  for (const [name, href, form, notEnabled] of expected) {
    await expect(row(name).getByRole("link", { name, exact: true })).toHaveAttribute("href", href);
    await expect(state(name)).toHaveAttribute("data-status-form", form);
    await expect(row(name).getByText(NOT_ENABLED, { exact: true })).toHaveCount(notEnabled ? 1 : 0);
  }
  // Only a connector the inventory reports on carries its actions here; the others are set up on their own page.
  await expect(table.getByRole("button", { name: /^Actions for / })).toHaveCount(2);
  await expectAccessible(page);

  await row("Google Cloud").getByRole("link", { name: "Google Cloud", exact: true }).click();
  await expect(page).toHaveURL("/google-cloud");
  await expect(page.getByRole("heading", { name: "Google Cloud", level: 1 })).toBeVisible();
  await expect(page.getByRole("table", { name: "Google Cloud tests for Northwind production" })).toBeVisible();
});

test("every connector in the contract has a row, and the rail links to none of them", async ({ page }) => {
  await openInventory(page, [github, google]);
  const links = page.getByRole("table", { name: "Connectors" }).getByRole("row").getByRole("link");
  await expect(links).toHaveCount(contractProviders.length);
  const connectorPages = new Set(await links.evaluateAll((items) => items.map((item) => item.getAttribute("href"))));
  expect(connectorPages.size).toBe(contractProviders.length);

  const rail = await openNavigation(page);
  await expect(rail.getByRole("link", { name: "Connectors", exact: true })).toHaveAttribute("href", "/connectors");
  const railLinks = await rail.getByRole("link").evaluateAll((items) => items.map((item) => item.getAttribute("href")));
  expect(railLinks.filter((href) => connectorPages.has(href))).toEqual([]);
});

test("a link straight to each connector page still opens it", async ({ page }) => {
  await mockSession(page, operator);
  await page.route("**/api/connectors/**", (route) => route.fulfill({ status: 503, json: { error: "unavailable" } }));
  await routeOwnReads(page);
  const pages: [path: string, title: string][] = [
    ["/github", "GitHub connection"],
    ["/google-workspace", "Google Workspace"],
    ["/google-cloud", "Google Cloud"],
    ["/slack", "Slack"],
    ["/email-domains", "Email domains"],
    ["/azure", "Azure connection"],
    ["/aws", "AWS account"],
  ];
  for (const [path, title] of pages) {
    await page.goto(path);
    await expect(page).toHaveURL(path);
    await expect(page.getByRole("heading", { name: title, level: 1 })).toBeVisible();
    await expect(page.getByRole("heading", { name: "View unavailable" })).toHaveCount(0);
  }
});

test("reviewers have no connectors view", async ({ page }) => {
  await mockSession(page, reviewer);
  let reads = 0;
  await page.route(inventoryPath, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "operator_required" } });
  });
  await page.goto("/?view=connectors");
  await expect(page.getByRole("link", { name: "Connectors" })).toHaveCount(0);
  expect(reads).toBe(0);
});
