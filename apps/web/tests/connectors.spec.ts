import { readFileSync } from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { connectorTables, openConnectorGroups } from "./support/connectorList";

type Connector = components["schemas"]["ConnectorInventoryItem"];
type GoogleCloud = components["schemas"]["GoogleCloudConnection"];
type Slack = components["schemas"]["SlackConnection"];
type EmailDomains = components["schemas"]["EmailDomains"];
type PeopleJoinsStatus = components["schemas"]["PeopleJoinsStatus"];

const inventoryPath = /\/api\/connectors\/inventory$/;
const googleCloudPath = /\/api\/connectors\/google-cloud$/;
const slackPath = /\/api\/connectors\/slack$/;
const emailDomainsPath = /\/api\/email-domains$/;
const peopleJoinsPath = /\/api\/people-joins$/;

/** Every connector the API contract names; the Connectors page lists each one. */
const contractProviders = (JSON.parse(readFileSync(new URL("../openapi.json", import.meta.url), "utf8")) as {
  components: { schemas: { ConnectorProvider: { enum: string[] } } };
}).components.schemas.ConnectorProvider.enum;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

const github: Connector = {
  provider: "github",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: ["northwind/payments-api", "northwind/web-portal"],
  resourceName: null,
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
  actions: { changeScope: true, rotateSecret: true },
};

const google: Connector = {
  provider: "google_workspace",
  collection: "connected",
  health: "degraded",
  healthReason: null,
  resources: ["C01abc", "112233", "445566"],
  resourceName: null,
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
  actions: { changeScope: false, rotateSecret: false },
};

/** Google Cloud reads two projects through a service account it impersonates; the inventory names the setting that chooses it. */
const googleCloud: Connector = {
  provider: "google_cloud",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: ["northwind-prod-421", "northwind-staging-422"],
  resourceName: null,
  secretReference: { source: "setting", reference: "OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-04T08:59:00Z",
  lastCompleteRunAt: "2026-12-04T09:00:00Z",
  lastRunCoverage: "complete",
  nextRunAt: "2026-12-05T09:00:00Z",
  collectedResource: null,
  secretProblem: null,
  actions: { changeScope: false, rotateSecret: false },
};

/** What the Google Cloud page reads for itself. */
const googleCloudPage: GoogleCloud = {
  access: operator,
  schedule: null,
  configured: true,
  disconnected: false,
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
      coverage: "complete", coverageReasons: [], lapsed: false, checkedAt: "2026-12-04T09:00:00Z", checkId: "gcp-bucket-4f1c2a",
    }],
  }],
};
const slackOff: Slack = {
  configured: false, installMethod: null, requiredScopes: ["users:read"], connection: null, latestRun: null,
  health: "not_configured", enterpriseInstallOffered: false,
};
const noEmailDomains: EmailDomains = { access: operator, resolver: "1.1.1.1", running: false, schedule: null, lastRun: null, domains: [] };
const noPeopleJoins: PeopleJoinsStatus = {
  access: operator,
  health: "not_configured",
  hrRosterSources: null,
  connectedHrProviders: [],
  latestScreeningImport: null,
  latestTrainingImport: null,
  apiTrainingSnapshots: [],
  latestRun: null,
  importsAfterLatestRun: [],
  setupNote: "No direct pre-employment screening connector exists until a vendor confirms a read-only credential.",
};

/** What each connector the inventory does not report on reads on its own screen. */
type OwnReads = { slack: Slack; emailDomains: EmailDomains; peopleJoins: PeopleJoinsStatus };
const ownDefaults: OwnReads = {
  slack: slackOff,
  emailDomains: noEmailDomains,
  peopleJoins: noPeopleJoins,
};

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
  await page.route(slackPath, (route) => route.fulfill({ json: reads.slack }));
  await page.route(emailDomainsPath, (route) => route.fulfill({ json: reads.emailDomains }));
  await page.route(peopleJoinsPath, (route) => route.fulfill({ json: reads.peopleJoins }));
}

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

async function openInventory(
  page: Page,
  connectors: Connector[],
  own: Partial<OwnReads> = {},
  { keepFolded = false }: { keepFolded?: boolean } = {},
) {
  await mockSession(page, operator);
  await routeOwnReads(page, own);
  let reads = 0;
  await page.route(inventoryPath, (route) => {
    reads += 1;
    return route.fulfill({ json: { access: operator, connectors } });
  });
  await page.goto("/?view=connectors");
  await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();
  // The list folds Not connected; a test that reads every row opens every group.
  if (!keepFolded) await openConnectorGroups(page);
  return () => reads;
}

test("lists every connector with its state, and its name opens its own page", async ({ page }) => {
  const azure: Connector = {
    ...google, provider: "azure", resources: ["0b1f6471-1bf0-4dda-aec3-111122223333"],
    collection: "disconnected", health: "disconnected", lastRunCoverage: null,
    disconnected: { at: "2026-12-01T11:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
  };
  await openInventory(page, [github, azure, googleCloud]);
  await page.route(googleCloudPath, (route) => route.fulfill({ json: googleCloudPage }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: { access: operator, entries: [], unknown: [] } }));
  const table = connectorTables(page);
  const row = (name: string) => table.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
  const state = (name: string) => row(name).locator("[data-status-form]").first();
  // A group and each row agree on the connection state, including the disconnected account; a connected one is under Working.
  const expected: [name: string, href: string, group: string][] = [
    ["GitHub", "/github", "Connected"],
    ["Google Workspace", "/google-workspace", "Not connected"],
    ["Google Cloud", "/google-cloud", "Connected"],
    ["Slack", "/slack", "Not connected"],
    ["Email domains", "/email-domains", "Not connected"],
    ["Azure", "/azure", "Not connected"],
    ["AWS", "/aws", "Not connected"],
    ["Okta", "/okta", "Not connected"],
    ["Supabase", "/supabase", "Not connected"],
    ["Vercel", "/vercel", "Not connected"],
    ["Cloudflare", "/cloudflare", "Not connected"],
    ["Netlify", "/netlify", "Not connected"],
    ["Microsoft Intune", "/intune", "Not connected"],
    ["Jamf Pro", "/jamf-pro", "Not connected"],
    ["Kandji (Iru)", "/kandji", "Not connected"],
  ];
  for (const [name, href, group] of expected) {
    await expect(page.getByRole("table", { name: group === "Connected" ? "Working" : group, exact: true }).getByRole("link", { name, exact: true })).toHaveAttribute("href", href);
    await expect(state(name)).toHaveText(group);
    await expect(row(name).getByText(notEnabled, { exact: true })).toHaveCount(group === notEnabled ? 1 : 0);
  }
  // Only GitHub and Google Cloud are connected; every other connector, whether this server has its keys or not, is listed under Not connected.
  await expect(page.getByRole("table", { name: "Not connected", exact: true }).getByRole("row").filter({ has: page.getByRole("cell") }))
    .toHaveCount(contractProviders.length - 2);
  // Every connector carries its actions here: the inventory's, or Connect (in place, or a link to its own page). Only
  // email domains and people joins, which need no account and cannot be turned off, have none.
  await expect(table.getByRole("button", { name: /^Actions for / })).toHaveCount(contractProviders.length - 2);
  await expectAccessible(page);

  await row("Google Cloud").getByRole("link", { name: "Google Cloud", exact: true }).click();
  await expect(page).toHaveURL("/google-cloud");
  await expect(page.getByRole("heading", { name: "Google Cloud", level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Passed" }).getByRole("link", { name: "No Cloud Storage bucket is open to the public" })).toBeVisible();

  // A project that no run has read yet holds the pass back, as on Tests.
  const scope = { coverage: "complete", coverageReasons: [], lapsed: false, checkedAt: "2026-12-04T09:00:00Z" };
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: { access: operator, unknown: [], entries: [{
    provider: "google_cloud", ruleId: "google-cloud.bucket-not-public", state: "run", needed: true, scopes: [
      { ...scope, targetId: "northwind-prod-421", targetName: "Northwind production", result: "passed", checkId: "gcp-bucket-4f1c2a" },
      { ...scope, targetId: "northwind-data-77", targetName: "Northwind data", result: "insufficient_evidence", checkId: null, coverage: "unknown" },
    ],
  }] } }));
  await page.reload();
  await expect(page.getByRole("region", { name: "Insufficient evidence" }).getByText("Northwind data")).toBeVisible();
  await expect(page.getByRole("region", { name: "Passed" })).toHaveCount(0);

  // Read, it failed: the test says so, and the other project's own list keeps its pass.
  const [production] = googleCloudPage.projects;
  const [result] = production!.tests;
  await page.route("**/api/connectors/google-cloud", (route) => route.fulfill({ json: { ...googleCloudPage, scope: ["northwind-prod-421", "northwind-data-77"], projects: [
    production, { projectId: "northwind-data-77", projectName: "Northwind data", tests: [{ ...result, result: "failed", checkId: "gcp-bucket-77" }] },
  ] } }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: { access: operator, unknown: [], entries: [{
    provider: "google_cloud", ruleId: "google-cloud.bucket-not-public", state: "run", needed: true, scopes: [
      { ...scope, targetId: "northwind-prod-421", targetName: "Northwind production", result: "passed", checkId: "gcp-bucket-4f1c2a" },
      { ...scope, targetId: "northwind-data-77", targetName: "Northwind data", result: "failed", checkId: "gcp-bucket-77" },
    ],
  }] } }));
  await page.reload();
  await expect(page.getByRole("region", { name: "Failed" }).getByRole("listitem")).toHaveCount(1);
  await expect(page.getByRole("list", { name: "Google Cloud tests for Northwind production" })).toContainText("Passed");
  await expect(page.getByRole("list", { name: "Google Cloud tests for Northwind data" })).toContainText("Failed");

  // A saved credential stays write-only, and a refused replacement keeps the operator in the form.
  const ocean = "**/api/connectors/digitalocean";
  await page.route(ocean, (route) => route.fulfill({ json: {
    access: operator, configured: true, hasTokenFile: true, secretReference: null,
    health: "verified", disconnected: false, running: false, latestRun: null, nextRunAt: null,
    schedule: { enabled: true, intervalHours: 24 }, scopes: [],
    connection: {
      targetId: "team", targetName: "Northwind", plan: "standard", parameters: {},
      connectedAt: "2026-12-05T09:00:00Z", connectedBy: { id: operator.memberId, displayName: "Priya Shah" },
    },
  } }));
  const key = "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE";
  const settings = {
    access: operator, turnedOff: false, canSaveSecrets: true, unreadable: [], loadedAt: null,
    fields: [{ key, label: "Read-only token", hint: "", secret: true, optional: false, alternative: false, source: "app" }],
  };
  await page.route(ocean + "/settings", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: settings });
    expect(route.request().postDataJSON()).toEqual({ replace: true, changes: [{ key, value: "invalid" }] });
    return route.fulfill({ status: 409, json: { error: "secret_reference_unverified" } });
  });
  const form = page.waitForResponse(ocean + "/settings");
  await page.goto("/digitalocean");
  await form;
  await page.getByRole("button", { name: "DigitalOcean connection actions" }).click();
  await page.getByRole("menuitem", { name: "Change credentials" }).click();
  const drawer = page.getByRole("dialog", { name: "Change credentials" });
  const input = drawer.getByLabel("Read-only token", { exact: false }).first();
  await expect(input).toHaveValue("");
  await input.fill("invalid");
  await drawer.getByRole("button", { name: "Save credentials" }).click();
  await expect(drawer.getByRole("alert")).toBeVisible();
  await expect(input).toBeEditable();
});

/** An internal member who holds these presets, as the session serves them. */
const holder = (
  presets: NonNullable<WorkspaceAccess["presets"]>,
  capabilities: NonNullable<WorkspaceAccess["capabilities"]>,
): WorkspaceAccess => ({ ...operator, presets, capabilities });
const withoutAdministration: [who: string, access: WorkspaceAccess][] = [
  ["A compliance manager", holder(["compliance_manager"], [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ])],
  ["A control owner", holder(["control_owner"], [{ capability: "contribution", reach: "own_controls" }])],
  ["A contributor", holder(["contributor"], [{ capability: "contribution", reach: "assigned_work" }])],
];

for (const [who, access] of withoutAdministration) {
  test(`${who} is offered no Connectors, and none of its connectors is read for them`, async ({ page }) => {
    await mockSession(page, access);
    const reads: string[] = [];
    for (const path of [inventoryPath, googleCloudPath, slackPath, emailDomainsPath, peopleJoinsPath]) {
      await page.route(path, (route) => {
        reads.push(new URL(route.request().url()).pathname);
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      });
    }
    await page.goto("/connectors");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(connectorTables(page)).toHaveCount(0);
    const rail = await openNavigation(page);
    const connectorsLink = rail.getByRole("link", { name: "Connectors", exact: true });
    if (who === "A compliance manager") {
      await expect(connectorsLink).toHaveAttribute("href", "/connectors/coverage");
    } else if (who === "A control owner") {
      await expect(connectorsLink).toHaveAttribute("href", "/connectors/prowler-scans");
    } else {
      await expect(connectorsLink).toHaveCount(0);
    }
    expect(reads).toEqual([]);
  });
}

/** What a connector's row says while this server has not enabled it. */
const notEnabled = "Not connected";
