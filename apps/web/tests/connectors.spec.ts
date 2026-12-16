import { readFileSync } from "node:fs";
import { expect, test, type Locator, type Page } from "@playwright/test";
import { navigationToggle } from "./support/workspaceNavigation";
import type { WorkspaceAccess } from "../src/api";
import { providerDisplay } from "../src/connectors/providerDisplay";
import type { components } from "../src/generated/schema";
import { viewForPath } from "../src/routes/paths";
import { viewRequirements } from "../src/workspace-session/capabilities";
import { scanAccessibility } from "./support/accessibility";
import { coverage as sampleCoverage, mockConnectorCoverage, nothingConnected } from "./support/connectorCoverage";
import { connectorGroup, connectorRows, connectorTables, openConnectorGroups } from "./support/connectorList";
import { refusedSave } from "./support/refusedSave";
import { previewFramework } from "./support/frameworkCatalogue";
import { dismissToasts, notifications } from "./support/toast";
import { revealFilterCombobox } from "./support/filterBar";
import { settleReads } from "./support/settledReads";

type Connector = components["schemas"]["ConnectorInventoryItem"];
type ResourceCheck = components["schemas"]["ConnectorResourceCheck"];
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
const screenlessProviders = new Set(["sophos_central", "snowflake", "tenable_vm", "qualys_vmdr", "fleet"]);
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;

const github: Connector = {
  provider: "github",
  collection: "connected",
  health: "healthy",
  healthReason: null,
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
  healthReason: null,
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

/** Okta reads one org with a key file, and the inventory reports both: the org it reads and where the key file is. */
const okta: Connector = {
  provider: "okta",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: ["northwind.okta.com"],
  secretReference: { source: "file", reference: "/run/secrets/okta_service_app_key" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-05T09:00:00Z",
  lastCompleteRunAt: "2026-12-05T09:00:00Z",
  lastRunCoverage: "complete",
  nextRunAt: "2026-12-06T09:00:00Z",
  collectedResource: null,
  secretProblem: null,
  actions: { validate: false, changeScope: false, rotateSecret: false },
};

/** Rippling reads one company with an API token file; its settings name no company, so the inventory lists none. */
const rippling: Connector = {
  provider: "rippling",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: [],
  secretReference: { source: "file", reference: "/run/secrets/rippling_api_token" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-05T09:00:00Z",
  lastCompleteRunAt: "2026-12-05T09:00:00Z",
  lastRunCoverage: "complete",
  nextRunAt: "2026-12-06T09:00:00Z",
  collectedResource: null,
  secretProblem: null,
  actions: { validate: false, changeScope: false, rotateSecret: false },
};

/** JumpCloud reads one organization with an API key file sealed at rest; the inventory reports the key file reference. */
const jumpcloud: Connector = {
  provider: "jumpcloud",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: ["jumpcloud"],
  secretReference: { source: "file", reference: "/run/secrets/jumpcloud_api_key" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-05T09:00:00Z",
  lastCompleteRunAt: "2026-12-05T09:00:00Z",
  lastRunCoverage: "complete",
  nextRunAt: "2026-12-06T09:00:00Z",
  collectedResource: null,
  secretProblem: null,
  actions: { validate: false, changeScope: false, rotateSecret: false },
};

/** Microsoft Intune reads one tenant with a client secret or certificate file reported by the inventory. */
const intune: Connector = {
  provider: "intune",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: ["aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"],
  secretReference: { source: "file", reference: "/run/secrets/intune_client_secret" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-05T09:00:00Z",
  lastCompleteRunAt: "2026-12-05T09:00:00Z",
  lastRunCoverage: "complete",
  nextRunAt: "2026-12-06T09:00:00Z",
  collectedResource: null,
  secretProblem: null,
  actions: { validate: false, changeScope: false, rotateSecret: false },
};

/** Jamf Pro reads one server with an API client secret file reported by the inventory. */
const jamfPro: Connector = {
  provider: "jamf_pro",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: ["northwind.jamfcloud.com"],
  secretReference: { source: "file", reference: "/run/secrets/jamf_pro_client_secret" },
  previousSecretReference: null,
  rotatedAt: null,
  disconnected: null,
  lastAttemptAt: "2026-12-05T09:00:00Z",
  lastCompleteRunAt: "2026-12-05T09:00:00Z",
  lastRunCoverage: "complete",
  nextRunAt: "2026-12-06T09:00:00Z",
  collectedResource: null,
  secretProblem: null,
  actions: { validate: false, changeScope: false, rotateSecret: false },
};

/** PagerDuty reads one account with a server-managed API key or OAuth client secret file reported by the inventory. */
const pagerduty: Connector = {
  ...intune,
  provider: "pagerduty",
  resources: ["https://northwind.pagerduty.com"],
  secretReference: { source: "file", reference: "/run/secrets/pagerduty_oauth_client_secret" },
};

/** Google Cloud reads two projects through a service account it impersonates; the inventory names the setting that chooses it. */
const googleCloud: Connector = {
  provider: "google_cloud",
  collection: "connected",
  health: "healthy",
  healthReason: null,
  resources: ["northwind-prod-421", "northwind-staging-422"],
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
  actions: { validate: false, changeScope: false, rotateSecret: false },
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
      coverage: "complete", coverageReasons: [], checkedAt: "2026-12-04T09:00:00Z", checkId: "gcp-bucket-4f1c2a",
    }],
  }],
};
const slackOff: Slack = {
  configured: false, installMethod: null, requiredScopes: ["users:read"], connection: null, latestRun: null,
  health: "not_configured", enterpriseInstallOffered: false,
};
const slackNotConnected: Slack = { ...slackOff, configured: true, installMethod: "oauth" };
const slackConnected: Slack = {
  ...slackNotConnected,
  health: "verified",
  connection: {
    teamId: "T0123", teamName: "Northwind", plan: "not_enterprise", grantedScopes: ["users:read"], missingScopes: [],
    enterpriseInstall: false, enterpriseScopeMissing: false, ssoEnforcesMfa: false, intervalHours: 24, maxOwnersAndAdmins: null,
    nextRunAt: "2026-12-05T09:00:00Z", connectedAt: "2026-11-20T10:00:00Z",
    connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
  },
  latestRun: { trigger: "scheduled", finishedAt: "2026-12-04T09:00:00Z", complete: true, checks: [] },
};
const noEmailDomains: EmailDomains = { access: operator, resolver: "1.1.1.1", running: false, schedule: null, lastRun: null, domains: [] };
const emailDomain = (name: string, outcomes: string[]): EmailDomains["domains"][number] => ({
  name, sendsMail: true, selectors: [], dnssec: "validated", lastCheckedAt: "2026-12-04T06:00:00Z", addedAt: "2026-11-20T10:00:00Z",
  results: outcomes.map((outcome, index) => ({
    ruleId: `email.rule-${index}`, title: `Rule ${index}`, statement: "", howToFix: "", outcome, coverage: "complete",
    description: "", checkedAt: "2026-12-04T06:00:00Z", observations: [],
  })),
});
const listedEmailDomains = (complete: boolean): EmailDomains => ({
  ...noEmailDomains,
  lastRun: { finishedAt: "2026-12-04T06:00:00Z", complete },
  domains: [emailDomain("northwind.example", ["passed", "failed"]), emailDomain("northwind.test", ["insufficient_evidence"])],
});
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
const peopleJoinsReady: PeopleJoinsStatus = {
  ...noPeopleJoins,
  health: "verified",
  hrRosterSources: {
    providers: ["bamboohr", "deel"],
    sourceLabel: "BambooHR and Deel",
    asOf: "2026-12-04T06:00:00Z",
    complete: true,
    peopleCount: 12,
    conflictCount: 0,
  },
  connectedHrProviders: ["bamboohr", "deel"],
  latestScreeningImport: {
    id: "1",
    sourceKind: "screening_csv",
    sourceName: "Vendor screening export",
    fileName: "screening.csv",
    sourceSha256: "a".repeat(64),
    complete: true,
    recordCount: 12,
    importedByMemberId: operator.memberId,
    importedAt: "2026-12-04T06:05:00Z",
  },
  latestTrainingImport: {
    id: "2",
    sourceKind: "knowbe4_csv",
    sourceName: "KnowBe4 CSV export",
    fileName: "training.csv",
    sourceSha256: "b".repeat(64),
    complete: true,
    recordCount: 12,
    importedByMemberId: operator.memberId,
    importedAt: "2026-12-04T06:10:00Z",
  },
  latestRun: {
    id: "3",
    requestedByMemberId: operator.memberId,
    startedAt: "2026-12-04T06:14:00Z",
    finishedAt: "2026-12-04T06:15:00Z",
    complete: true,
    backgroundCheckId: "chk-bg-1",
    trainingOnHireCheckId: "chk-hire-1",
    trainingAnnualCheckId: "chk-annual-1",
    outcomes: {
      backgroundCheck: "passed",
      trainingOnHire: "passed",
      trainingAnnual: "passed",
    },
  },
};

/** What each connector the inventory does not report on reads on its own screen. */
type OwnReads = { slack: Slack; emailDomains: EmailDomains; peopleJoins: PeopleJoinsStatus };
const ownDefaults: OwnReads = {
  slack: slackOff,
  emailDomains: noEmailDomains,
  peopleJoins: noPeopleJoins,
};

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

async function openMenu(page: Page, provider: string) {
  await page.getByRole("button", { name: `Actions for ${provider}` }).click();
}

test("lists every enabled connector with its selection, health and last complete run", { tag: "@matrix" }, async ({ page }) => {
  const reads = await openInventory(page, [github, google]);
  const table = connectorTables(page);
  await expect(connectorRows(page)).toHaveCount(contractProviders.length);
  await expect(table.getByRole("row").filter({ hasText: "GitHub" })).toContainText("northwind/payments-api");
  // A healthy connection is done; a degraded one is a warning badge.
  const healthForm = (provider: string) =>
    table.getByRole("row").filter({ hasText: provider }).locator("[data-status-form]").first();
  await expect(healthForm("GitHub")).toHaveAttribute("data-status-form", "done");
  await expect(healthForm("Google Workspace")).toHaveAttribute("data-status-form", "badge");
  await expect(healthForm("Google Workspace")).toHaveAttribute("data-status-tone", "warning");
  await expect(page.getByText(`${contractProviders.length} connectors`)).toBeVisible();
  expect(reads()).toBe(1);
  await expectAccessible(page);
});

test("tells a failing connection from a degraded one by the tone of its mark", async ({ page }) => {
  await openInventory(page, [{ ...github, health: "failing" }, google]);
  const table = connectorTables(page);
  const mark = (provider: string) =>
    table.getByRole("row").filter({ hasText: provider }).locator("[data-status-form]").first();
  await expect(mark("GitHub")).toHaveAttribute("data-status-tone", "error");
  await expect(mark("GitHub").locator(".oc-status-badge")).toHaveText("Needs attention");
  await expect(mark("Google Workspace")).toHaveAttribute("data-status-tone", "warning");
  await expectAccessible(page);
});

test("groups the list by state: Needs attention and Connected open, Not connected folded", async ({ page }) => {
  await openInventory(page, [github, google, { ...okta, lastRunCoverage: "incomplete" }], {}, { keepFolded: true });
  await expect(page.getByRole("button", { name: /^(Needs attention|Connected|Not connected) \d+$/ })).toHaveText([
    "Needs attention 2", "Connected 1", `Not connected ${contractProviders.length - 3}`,
  ]);
  await expect(connectorGroup(page, "Needs attention")).toHaveAttribute("aria-expanded", "true");
  await expect(connectorGroup(page, "Connected")).toHaveAttribute("aria-expanded", "true");
  await expect(connectorGroup(page, "Not connected")).toHaveAttribute("aria-expanded", "false");
  const group = (name: string) => page.getByRole("table", { name, exact: true });
  // The broken connection first, then the connected one whose last run was incomplete.
  await expect(group("Needs attention").locator(".oc-mark-name")).toHaveText(["Google Workspace", "Okta"]);
  await expect(group("Connected").locator(".oc-mark-name")).toHaveText(["GitHub"]);
  await expect(group("Not connected")).toHaveCount(0);
  await expect(connectorRow(page, "Slack")).toHaveCount(0);

  // Okta keeps its Connected badge and every fact, and says why it needs attention, with a warning mark.
  const oktaRow = connectorRow(page, "Okta");
  await expect(statusOf(page, "Okta")).toContainText("Connected");
  await expect(oktaRow.getByText("Last run incomplete", { exact: true })).toBeVisible();
  await expect(oktaRow).toContainText("1 org");
  await expect(statusOf(page, "Google Workspace")).toContainText("Needs attention");

  await connectorGroup(page, "Not connected").click();
  await expect(connectorGroup(page, "Not connected")).toHaveAttribute("aria-expanded", "true");
  await expect(connectorRow(page, "Slack")).toBeVisible();
  await expect(connectorRow(page, "Slack").getByText(notEnabled, { exact: true })).toBeVisible();
  await connectorGroup(page, "Connected").click();
  await expect(connectorGroup(page, "Connected")).toHaveAttribute("aria-expanded", "false");
  await expect(connectorRow(page, "GitHub")).toHaveCount(0);
  await expectAccessible(page);
});

test("a search that leaves only Not connected rows opens that group, and a Status filter shows one list", async ({ page }) => {
  await openInventory(page, [github, google], {}, { keepFolded: true });
  const search = page.getByRole("textbox", { name: "Search connectors" });
  await search.fill("slack");
  await expect(page).toHaveURL(/q=slack/);
  await expect(connectorGroup(page, "Not connected")).toHaveAttribute("aria-expanded", "true");
  await expect(connectorGroup(page, "Connected")).toHaveCount(0);
  await expect(connectorRow(page, "Slack")).toBeVisible();

  // With the other groups back, Not connected folds again, as the reader left it.
  await search.fill("");
  await expect(connectorGroup(page, "Connected")).toHaveAttribute("aria-expanded", "true");
  await expect(connectorGroup(page, "Not connected")).toHaveAttribute("aria-expanded", "false");
  await expect(connectorRow(page, "Slack")).toHaveCount(0);

  await chooseStatus(page, "Not connected");
  await expect(page.getByRole("button", { name: /^(Needs attention|Connected|Not connected) \d+$/ })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Connectors", exact: true })).toBeVisible();
  await expect(connectorRow(page, "Slack")).toBeVisible();
  await expect(connectorRow(page, "GitHub")).toHaveCount(0);
});

test("the peek steps through the rows of the open groups only", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, google], {}, { keepFolded: true });
  // Google Workspace needs attention and GitHub is connected; Not connected is folded, so GitHub is the last open row.
  const peek = await openPeek(page, "Google Workspace");
  await peek.getByRole("button", { name: "Next" }).click();
  const githubPeek = page.getByRole("dialog", { name: "GitHub", exact: true });
  await expect(githubPeek).toBeVisible();
  await expect(githubPeek.getByRole("button", { name: "Next" })).toBeDisabled();
  await closePeek(page);

  await connectorGroup(page, "Not connected").click();
  const firstNotConnected = (await page.getByRole("table", { name: "Not connected", exact: true })
    .locator(".oc-mark-name").first().textContent())?.trim() ?? "";
  expect(firstNotConnected).not.toBe("");
  await (await openPeek(page, "GitHub")).getByRole("button", { name: "Next" }).click();
  await expect(page.getByRole("dialog", { name: firstNotConnected, exact: true })).toBeVisible();
  await expect(connectorRow(page, firstNotConnected).getByRole("link", { name: /^View tests for / }))
    .toHaveAttribute("aria-current", "true");
});

test("a connected GitHub with no repository selected and an incomplete last run is listed under Needs attention with that reason", async ({ page }) => {
  await openInventory(page, [{
    ...github,
    resources: ["northwind/web-portal", "northwind/docs"],
    collectedResource: { resource: "northwind/payments-api", selected: false },
    lastRunCoverage: "incomplete",
    nextRunAt: null,
  }, okta], {}, { keepFolded: true });
  const attention = page.getByRole("table", { name: "Needs attention", exact: true });
  await expect(attention.getByRole("row").filter({ hasText: "GitHub" })).toBeVisible();
  const row = connectorRow(page, "GitHub");
  await expect(statusOf(page, "GitHub")).toContainText("Connected");
  await expect(row.getByText("Last run incomplete", { exact: true })).toBeVisible();
  // The row still says that no run is scheduled.
  await expect(row).toContainText(/not selected/);
  await expect(row).toContainText(/no run is scheduled/);
});

/** Disconnects GitHub from its row's menu and confirms; the server answers that it is disconnected. */
async function disconnectGitHub(page: Page) {
  await page.route("**/api/connectors/inventory/github/disconnect", (route) => route.fulfill({
    json: {
      access: operator,
      connector: {
        ...github, collection: "disconnected", health: "disconnected", nextRunAt: null,
        disconnected: { at: "2026-12-03T09:10:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
        actions: { validate: false, changeScope: false, rotateSecret: false },
      },
    },
  }));
  await openMenu(page, "GitHub");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect GitHub?" });
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
}

test("focus stays on the list when a disconnect moves its row into a folded group", async ({ page }) => {
  await openInventory(page, [github, google], {}, { keepFolded: true });
  await disconnectGitHub(page);
  await expect(connectorRow(page, "GitHub")).toHaveCount(0);
  await expect(connectorGroup(page, "Not connected")).toBeFocused();
});

test("focus stays on the row when a disconnect moves it into an open group", async ({ page }) => {
  await openInventory(page, [github, google]);
  await disconnectGitHub(page);
  await expect(connectorRow(page, "GitHub")).toContainText("Priya Shah");
  await expect(page.getByRole("button", { name: "Actions for GitHub" })).toBeFocused();
});

test("focus stays on the page when a disconnect takes its row out of a filtered list", async ({ page }) => {
  await openInventory(page, [github, google], {}, { keepFolded: true });
  await page.goto("/connectors?status=connected");
  await expect(connectorRow(page, "GitHub")).toBeVisible();
  await disconnectGitHub(page);
  await expect(connectorRow(page, "GitHub")).toHaveCount(0);
  await expect(page.locator("body")).not.toBeFocused();
});

test("at 360 px, a broken connection's row names its reason under its name, and no line begins or ends with a separator", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await openInventory(page, [{ ...github, health: "failing", healthReason: "missing_permission" }, google]);
  const row = connectorTables(page).getByRole("row").filter({ hasText: "GitHub" });
  await expect(row.locator('[data-status-form="badge"]')).toHaveAttribute("data-status-tone", "error");
  const lines = (await row.innerText()).split("\n").map((line) => line.trim()).filter(Boolean);
  expect(lines.length).toBeGreaterThan(2);
  for (const line of lines) expect(line).not.toMatch(/^·|·$/);
});

test("names the Google Workspace customer account instead of printing Directory IDs, and shortens only the secret directory", { tag: "@tablet" }, async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, google]);
  const row = page.getByRole("row").filter({ hasText: "Google Workspace" });
  await expect(row).toContainText("Customer account");
  await expect(row).not.toContainText("selected user");
  for (const id of google.resources) await expect(row).not.toContainText(id);
  await expect(row.getByRole("button", { name: /^Copy/ })).toHaveCount(0);
  const secret = (await secretFact(page, "Google Workspace")).getByText("google_workspace_client_secret");
  await expect(secret).toHaveText("…/google_workspace_client_secret");
  await secret.hover();
  await expect(page.getByRole("tooltip")).toHaveText(google.secretReference.reference);
  await expectAccessible(page);
});

test("shows a next run only while the configured repository is selected", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, google]);
  await expect((await peekFactOf(page, "GitHub", "Next run")).locator("time")).toHaveCount(1);
  await openInventory(page, [{
    ...github,
    resources: ["northwind/web-portal", "northwind/docs"],
    collectedResource: { resource: "northwind/payments-api", selected: false },
    nextRunAt: null,
  }, google]);
  const nextRun = await peekFactOf(page, "GitHub", "Next run");
  await expect(nextRun).toHaveText("Not scheduled");
  await expect(nextRun.locator("time")).toHaveCount(0);
});

test("says which repository runs collect, and that the rest are only validated", async ({ page }) => {
  await openInventory(page, [github, google]);
  const row = page.getByRole("row").filter({ hasText: "GitHub" });
  await expect(row).toContainText("northwind/payments-api");
  await expect(row).toContainText(/collected/i);
  await expect(row).toContainText(/1 validated only/);
  // The other repository is counted, not listed: the GitHub screen names it.
  await expect(row).not.toContainText("northwind/web-portal");
});

test("says no run is scheduled while the configured repository is not selected", async ({ page }) => {
  await openInventory(page, [{
    ...github,
    resources: ["northwind/web-portal", "northwind/docs"],
    collectedResource: { resource: "northwind/payments-api", selected: false },
    nextRunAt: null,
  }, google]);
  const row = page.getByRole("row").filter({ hasText: "GitHub" });
  await expect(row).toContainText("northwind/payments-api");
  await expect(row).toContainText(/not selected/);
  await expect(row).toContainText(/no run is scheduled/);
  await expect(row).not.toContainText(/collected/i);
});

test("names each secret problem in the row", async ({ page }) => {
  await mockSession(page, operator);
  await routeOwnReads(page);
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
  await mockConnectorCoverage(page, everyConnectorCoverage());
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
  await expect(await secretFact(page, "GitHub")).toContainText("Previous reference kept");
});

test("a refused rotation keeps the drawer with the typed reference, and the retry after signing in again saves it", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github]);
  const refusal = await refusedSave(page, operator);
  await page.route("**/api/connectors/inventory/github/secret-reference", (route) => refusal.answer(route, () => route.fulfill({
    json: {
      access: operator,
      connector: { ...github, secretReference: { source: "file", reference: "github_app_key_2026" } },
      resources: lostAccess.slice(0, 1),
    },
  })));
  await openMenu(page, "GitHub");
  await page.getByRole("menuitem", { name: "Rotate secret" }).click();
  const drawer = page.getByRole("dialog", { name: "Rotate secret" });
  const reference = drawer.getByRole("textbox", { name: "Secret reference" });
  await reference.fill("github_app_key_2026");

  await refusal.run({
    drawer,
    submit: () => drawer.getByRole("button", { name: "Rotate secret" }).click(),
    expectKept: () => expect(reference).toHaveValue("github_app_key_2026"),
  });
  expect(refusal.bodies.at(-1)).toEqual({ reference: "github_app_key_2026" });
  await expect(connectorRow(page, "GitHub")).toBeVisible();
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
  await expect(connectorRow(page, "GitHub")).toContainText("Priya Shah");
  await expect(connectorRows(page)).toHaveCount(contractProviders.length);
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
  // Both are disconnected, so every connector is in the one Not connected group.
  const table = connectorTables(page);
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
  await openInventory(page, [github, azure, googleCloud]);
  await page.route(googleCloudPath, (route) => route.fulfill({ json: googleCloudPage }));
  const table = connectorTables(page);
  const row = (name: string) => table.getByRole("row").filter({ has: page.getByRole("link", { name, exact: true }) });
  const state = (name: string) => row(name).locator("[data-status-form]").first();
  const expected: [name: string, href: string, form: "done" | "plain" | null][] = [
    ["GitHub", "/github", "done"],
    ["Google Workspace", "/google-workspace", null],
    ["Google Cloud", "/google-cloud", "done"],
    ["Slack", "/slack", null],
    ["Email domains", "/email-domains", "plain"],
    ["Azure", "/azure", "plain"],
    ["AWS", "/aws", null],
    ["Okta", "/okta", null],
    ["Supabase", "/supabase", null],
    ["Vercel", "/vercel", null],
    ["Cloudflare", "/cloudflare", null],
    ["Netlify", "/netlify", null],
    ["Microsoft Intune", "/intune", null],
    ["Jamf Pro", "/jamf-pro", null],
    ["Kandji (Iru)", "/kandji", null],
  ];
  for (const [name, href, form] of expected) {
    await expect(row(name).getByRole("link", { name, exact: true })).toHaveAttribute("href", href);
    if (form) {
      await expect(state(name)).toHaveAttribute("data-status-form", form);
    } else {
      // A connector this server has not enabled says so quietly, with no connection status.
      await expect(row(name).getByText(notEnabled, { exact: true })).toBeVisible();
      await expect(state(name)).toHaveCount(0);
    }
  }
  // Every connector with no live connection says "Not connected", whether this server has its keys or not: only GitHub and Google Cloud are connected.
  await expect(table.getByText(notEnabled, { exact: true })).toHaveCount(contractProviders.length - 2);
  // A connector the inventory reports on carries its actions here, and one without its own page its Connect; the others are set up on their own page.
  await expect(table.getByRole("button", { name: /^Actions for / })).toHaveCount(3 + screenlessProviders.size);
  await expectAccessible(page);

  await row("Google Cloud").getByRole("link", { name: "Google Cloud", exact: true }).click();
  await expect(page).toHaveURL("/google-cloud");
  await expect(page.getByRole("heading", { name: "Google Cloud", level: 1 })).toBeVisible();
  await expect(page.getByRole("table", { name: "Google Cloud tests for Northwind production" })).toBeVisible();
});

test("Okta is listed from the inventory: its name opens its page, and its health, runs and key file are the inventory's", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, okta]);
  const row = connectorRow(page, "Okta");
  await expect(row.getByRole("link", { name: "Okta", exact: true })).toHaveAttribute("href", "/okta");
  await expect(statusOf(page, "Okta")).toHaveAttribute("data-status-form", "done");
  await expect(row).toContainText("1 org");
  await expect(row.locator("time[datetime='2026-12-05T09:00:00Z']")).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Actions for Okta" })).toBeVisible();
  await expectAccessible(page);
  const peek = await openPeek(page, "Okta");
  await expect(peekFact(peek, "Next run").locator("time[datetime='2026-12-06T09:00:00Z']")).toHaveCount(1);
  // The inventory says where the key file is, so the peek shows it; it is not a link to Okta's page, which would hide what the inventory has.
  const secret = peekFact(peek, "Secret reference");
  await expect(secret).toHaveText("…/okta_service_app_key");
  await expect(secret.getByRole("link")).toHaveCount(0);
  await closePeek(page);

  await row.getByRole("link", { name: "Okta", exact: true }).click();
  await expect(page).toHaveURL("/okta");
  await expect(page.getByRole("heading", { name: "Okta", level: 1 })).toBeVisible();
});

test("Rippling is listed from the inventory, never from its own page's read, with the inventory's health and runs", async ({ page }) => {
  let ownReads = 0;
  await page.route(/\/api\/connectors\/rippling$/, (route) => {
    ownReads += 1;
    return route.fulfill({ status: 500, json: { error: "internal" } });
  });
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, rippling]);
  const row = connectorRow(page, "Rippling");
  await expect(row.getByRole("link", { name: "Rippling", exact: true })).toHaveAttribute("href", "/rippling");
  await expect(statusOf(page, "Rippling")).toHaveAttribute("data-status-form", "done");
  await expect(row).toContainText(providerDisplay.rippling.resources);
  await expect(row.locator("time[datetime='2026-12-05T09:00:00Z']")).toHaveCount(1);
  await expect((await peekFactOf(page, "Rippling", "Next run")).locator("time[datetime='2026-12-06T09:00:00Z']")).toHaveCount(1);
  await closePeek(page);
  await expect(page.getByRole("button", { name: "Actions for Rippling" })).toBeVisible();
  await expect(page.getByRole("alert")).toHaveCount(0);
  expect(ownReads).toBe(0);

  await openInventory(page, [github]);
  await expect(statusOf(page, "Rippling")).toHaveCount(0);
  await expect(connectorRow(page, "Rippling").getByText(notEnabled, { exact: true })).toBeVisible();
  await expect(connectorTables(page).getByText(notEnabled, { exact: true })).toHaveCount(contractProviders.length - 1);
  await expect(page.getByRole("button", { name: "Actions for Rippling" })).toHaveCount(0);
  expect(ownReads).toBe(0);
});

test("Rippling disconnects and reconnects through the inventory from its actions menu", async ({ page }) => {
  await openInventory(page, [github, rippling]);
  const posted: string[] = [];
  await page.route(/\/api\/connectors\/inventory\/[a-z_]+\/(disconnect|reconnect)$/, (route) => {
    const path = new URL(route.request().url()).pathname;
    posted.push(path);
    const connector: Connector = path.endsWith("/disconnect")
      ? {
        ...rippling, collection: "disconnected", health: "disconnected", nextRunAt: null,
        disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
      }
      : rippling;
    return route.fulfill({ json: { access: operator, connector } });
  });
  await openMenu(page, "Rippling");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect Rippling?" });
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  await expect(connectorRow(page, "Rippling")).toContainText("Priya Shah");
  expect(posted).toEqual(["/api/connectors/inventory/rippling/disconnect"]);

  await openMenu(page, "Rippling");
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => posted).toEqual([
    "/api/connectors/inventory/rippling/disconnect", "/api/connectors/inventory/rippling/reconnect",
  ]);
  await expect(statusOf(page, "Rippling")).toHaveAttribute("data-status-form", "done");
});

test("Google Cloud is listed from the inventory, never from its own page's read, and disconnects and reconnects there", async ({ page }) => {
  let ownReads = 0;
  await page.route(googleCloudPath, (route) => {
    ownReads += 1;
    return route.fulfill({ status: 500, json: { error: "internal" } });
  });
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, googleCloud]);
  const row = connectorRow(page, "Google Cloud");
  await expect(row.getByRole("link", { name: "Google Cloud", exact: true })).toHaveAttribute("href", "/google-cloud");
  await expect(statusOf(page, "Google Cloud")).toHaveAttribute("data-status-form", "done");
  await expect(row).toContainText("2 projects");
  await expect(row.locator("time[datetime='2026-12-04T09:00:00Z']")).toHaveCount(1);
  const peek = await openPeek(page, "Google Cloud");
  await expect(peekFact(peek, "Next run").locator("time[datetime='2026-12-05T09:00:00Z']")).toHaveCount(1);
  await expect(peekFact(peek, "Secret reference")).toContainText("OPEN_COMPLIANCE_GCP_SERVICE_ACCOUNT");
  await closePeek(page);
  await expect(page.getByRole("alert")).toHaveCount(0);

  const posted: string[] = [];
  await page.route(/\/api\/connectors\/inventory\/[a-z_]+\/(disconnect|reconnect)$/, (route) => {
    const path = new URL(route.request().url()).pathname;
    posted.push(path);
    const connector: Connector = path.endsWith("/disconnect")
      ? {
        ...googleCloud, collection: "disconnected", health: "disconnected", nextRunAt: null,
        disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
      }
      : googleCloud;
    return route.fulfill({ json: { access: operator, connector } });
  });
  await openMenu(page, "Google Cloud");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect Google Cloud?" });
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  await expect(statusOf(page, "Google Cloud")).toHaveAttribute("data-status-form", "plain");
  await expect(row).toContainText("Priya Shah");
  expect(posted).toEqual(["/api/connectors/inventory/google_cloud/disconnect"]);

  await openMenu(page, "Google Cloud");
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => posted).toEqual([
    "/api/connectors/inventory/google_cloud/disconnect", "/api/connectors/inventory/google_cloud/reconnect",
  ]);
  await expect(statusOf(page, "Google Cloud")).toHaveAttribute("data-status-form", "done");
  expect(ownReads).toBe(0);
});

test("Microsoft Intune and Jamf Pro are listed from the inventory, never from their own pages, and disconnect and reconnect through the inventory", async ({ page }) => {
  let ownReads = 0;
  for (const ownPath of [/\/api\/connectors\/intune$/, /\/api\/connectors\/jamf-pro$/]) {
    await page.route(ownPath, (route) => {
      ownReads += 1;
      return route.fulfill({ status: 500, json: { error: "internal" } });
    });
  }
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, intune, jamfPro]);

  const intuneRow = connectorRow(page, "Microsoft Intune");
  await expect(intuneRow.getByRole("link", { name: "Microsoft Intune", exact: true })).toHaveAttribute("href", "/intune");
  await expect(statusOf(page, "Microsoft Intune")).toHaveAttribute("data-status-form", "done");
  await expect(intuneRow).toContainText("1 tenant");
  await expect(intuneRow.locator("time[datetime='2026-12-05T09:00:00Z']")).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Actions for Microsoft Intune" })).toBeVisible();
  {
    const peek = await openPeek(page, "Microsoft Intune");
    await expect(peekFact(peek, "Next run").locator("time[datetime='2026-12-06T09:00:00Z']")).toHaveCount(1);
    const secret = peekFact(peek, "Secret reference");
    await expect(secret).toHaveText("…/intune_client_secret");
    await expect(secret.getByRole("link")).toHaveCount(0);
    await closePeek(page);
  }

  const jamfRow = connectorRow(page, "Jamf Pro");
  await expect(jamfRow.getByRole("link", { name: "Jamf Pro", exact: true })).toHaveAttribute("href", "/jamf-pro");
  await expect(statusOf(page, "Jamf Pro")).toHaveAttribute("data-status-form", "done");
  await expect(jamfRow).toContainText("1 server");
  await expect(jamfRow.locator("time[datetime='2026-12-05T09:00:00Z']")).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Actions for Jamf Pro" })).toBeVisible();
  {
    const peek = await openPeek(page, "Jamf Pro");
    await expect(peekFact(peek, "Next run").locator("time[datetime='2026-12-06T09:00:00Z']")).toHaveCount(1);
    const secret = peekFact(peek, "Secret reference");
    await expect(secret).toHaveText("…/jamf_pro_client_secret");
    await expect(secret.getByRole("link")).toHaveCount(0);
    await closePeek(page);
  }
  await expect(page.getByRole("alert")).toHaveCount(0);
  expect(ownReads).toBe(0);

  const posted: string[] = [];
  await page.route(/\/api\/connectors\/inventory\/(intune|jamf_pro)\/(disconnect|reconnect)$/, (route) => {
    const path = new URL(route.request().url()).pathname;
    posted.push(path);
    const base = path.includes("/intune/") ? intune : jamfPro;
    const updated: Connector = path.endsWith("/disconnect")
      ? {
        ...base, collection: "disconnected", health: "disconnected", nextRunAt: null,
        disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
      }
      : base;
    return route.fulfill({ json: { access: operator, connector: updated } });
  });

  for (const [label, provider] of [["Microsoft Intune", "intune"], ["Jamf Pro", "jamf_pro"]] as const) {
    await openMenu(page, label);
    await page.getByRole("menuitem", { name: "Disconnect" }).click();
    const dialog = page.getByRole("alertdialog", { name: `Disconnect ${label}?` });
    await dialog.getByRole("button", { name: "Disconnect" }).click();
    await expect(dialog).toBeHidden();
    await expect(connectorRow(page, label)).toContainText("Priya Shah");
    await dismissToasts(page);

    await openMenu(page, label);
    await page.getByRole("menuitem", { name: "Reconnect" }).click();
    await expect(statusOf(page, label)).toHaveAttribute("data-status-form", "done");
    expect(posted).toContain(`/api/connectors/inventory/${provider}/disconnect`);
    expect(posted).toContain(`/api/connectors/inventory/${provider}/reconnect`);
    await dismissToasts(page);
  }
  expect(ownReads).toBe(0);
});

test("JumpCloud disconnects and reconnects through the inventory from its actions menu", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, jumpcloud]);
  const posted: string[] = [];
  await page.route(/\/api\/connectors\/inventory\/[a-z_]+\/(disconnect|reconnect)$/, (route) => {
    const path = new URL(route.request().url()).pathname;
    posted.push(path);
    const connector: Connector = path.endsWith("/disconnect")
      ? {
        ...jumpcloud, collection: "disconnected", health: "disconnected", nextRunAt: null,
        disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
      }
      : {
        ...jumpcloud, collection: "connected", health: "unchecked", nextRunAt: null,
        disconnected: null,
      };
    return route.fulfill({ json: { access: operator, connector } });
  });
  await openMenu(page, "JumpCloud");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect JumpCloud?" });
  await expect(dialog).toBeVisible();
  await expect(dialog).toContainText(/sealed.*API key/i);
  await expect(dialog).toContainText(/schedule/i);
  await expect(dialog).toContainText(/JumpCloud page/i);
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  await expect(connectorRow(page, "JumpCloud")).toContainText("Priya Shah");
  expect(posted).toEqual(["/api/connectors/inventory/jumpcloud/disconnect"]);
  await dismissToasts(page);

  await openMenu(page, "JumpCloud");
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => posted).toEqual([
    "/api/connectors/inventory/jumpcloud/disconnect", "/api/connectors/inventory/jumpcloud/reconnect",
  ]);
  await expect(notifications(page).getByText(/JumpCloud page/i)).toBeVisible();
  await expect(notifications(page)).not.toContainText("JumpCloud is connected again.");
  await expect(statusOf(page, "JumpCloud")).toHaveAttribute("data-status-form", "done");
  await expect(connectorRow(page, "JumpCloud")).toContainText("Not checked yet");
  await expect(await peekFactOf(page, "JumpCloud", "Next run")).toContainText("Not scheduled");
});

test("Azure DevOps, Bitbucket Cloud and GitLab are listed from the inventory with their selection counts, secret references and page links", async ({ page }) => {
  const azureDevOps: Connector = {
    ...okta,
    provider: "azure_devops",
    resources: ["northwind-org", "payments/api", "payments/web"],
    secretReference: { source: "file", reference: "/run/secrets/azure_devops_pat" },
  };
  const bitbucket: Connector = {
    ...okta,
    provider: "bitbucket",
    resources: ["northwind-ws", "northwind-ws/core"],
    secretReference: { source: "file", reference: "/run/secrets/bitbucket_token" },
  };
  const gitlab: Connector = {
    ...okta,
    provider: "gitlab",
    resources: ["https://gitlab.example.com", "northwind/api", "northwind/web", "northwind/infra"],
    secretReference: { source: "file", reference: "/run/secrets/gitlab_token" },
  };
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, azureDevOps, bitbucket, gitlab]);

  const cases = [
    ["Azure DevOps", "/azure-devops", "northwind-org · 2 repositories", "…/azure_devops_pat"],
    ["Bitbucket Cloud", "/bitbucket", "northwind-ws · 1 repository", "…/bitbucket_token"],
    ["GitLab", "/gitlab", "https://gitlab.example.com · 3 projects", "…/gitlab_token"],
  ] as const;
  for (const [label, href, expectedSelection, expectedSecret] of cases) {
    const row = connectorRow(page, label);
    await expect(row.getByRole("link", { name: label, exact: true })).toHaveAttribute("href", href);
    await expect(statusOf(page, label)).toHaveAttribute("data-status-form", "done");
    await expect(row).toContainText(expectedSelection);
    await expect(page.getByRole("button", { name: `Actions for ${label}` })).toBeVisible();
    await expect(await secretFact(page, label)).toHaveText(expectedSecret);
    await closePeek(page);
  }
  await expectAccessible(page);
});

test("Azure DevOps, Bitbucket Cloud and GitLab warn that disconnect removes credentials and point disconnected rows to their own page while other providers still reconnect here", async ({ page }) => {
  const makeCodeHost = (
    provider: "azure_devops" | "bitbucket" | "gitlab",
    resources: string[],
    secretFile: string,
  ): Connector => ({
    ...okta,
    provider,
    resources,
    secretReference: { source: "file", reference: secretFile },
  });
  const azureDevOps = makeCodeHost("azure_devops", ["northwind-org", "payments/api"], "/run/secrets/azure_devops_pat");
  const bitbucket = makeCodeHost("bitbucket", ["northwind-ws", "northwind-ws/core"], "/run/secrets/bitbucket_token");
  const gitlab = makeCodeHost("gitlab", ["https://gitlab.example.com", "northwind/api"], "/run/secrets/gitlab_token");
  const disconnectedOkta: Connector = {
    ...okta,
    collection: "disconnected",
    health: "disconnected",
    nextRunAt: null,
    disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
  };
  const disconnectedGoogle: Connector = {
    ...google,
    collection: "disconnected",
    health: "disconnected",
    nextRunAt: null,
    disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
  };
  const byProvider = new Map<string, Connector>([
    ["azure_devops", azureDevOps],
    ["bitbucket", bitbucket],
    ["gitlab", gitlab],
    ["okta", disconnectedOkta],
    ["google_workspace", disconnectedGoogle],
    ["github", github],
  ]);

  await openInventory(page, [github, disconnectedGoogle, disconnectedOkta, azureDevOps, bitbucket, gitlab]);

  const posted: string[] = [];
  await page.route(/\/api\/connectors\/inventory\/([a-z_]+)\/(disconnect|reconnect)$/, (route) => {
    const path = new URL(route.request().url()).pathname;
    posted.push(path);
    const match = /\/api\/connectors\/inventory\/([a-z_]+)\/(disconnect|reconnect)$/.exec(path);
    const provider = match?.[1] ?? "";
    const action = match?.[2] ?? "";
    if (action === "reconnect" && ["azure_devops", "bitbucket", "gitlab"].includes(provider)) {
      return route.fulfill({ status: 409, json: { error: "unsupported_for_provider" } });
    }
    const base = byProvider.get(provider)!;
    const connector: Connector = action === "disconnect"
      ? {
        ...base,
        collection: "disconnected",
        health: "disconnected",
        nextRunAt: null,
        disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
        actions: { validate: false, changeScope: false, rotateSecret: false },
      }
      : {
        ...base,
        collection: "connected",
        health: "healthy",
        nextRunAt: "2026-12-06T09:00:00Z",
        disconnected: null,
      };
    return route.fulfill({ json: { access: operator, connector } });
  });

  // Other inventory providers still offer Reconnect (Okta, Google Workspace) and GitHub keeps its existing actions.
  await openMenu(page, "GitHub");
  for (const action of ["Validate", "Change scope", "Rotate secret", "Disconnect"]) {
    await expect(page.getByRole("menuitem", { name: action, exact: true })).toBeVisible();
  }
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menuitem", { name: "Validate", exact: true })).toBeHidden();

  await openMenu(page, "Google Workspace");
  await expect(page.getByRole("menuitem", { name: "Reconnect", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.getByRole("menuitem", { name: "Reconnect", exact: true })).toBeHidden();

  await openMenu(page, "Okta");
  await page.getByRole("menuitem", { name: "Reconnect", exact: true }).click();
  await expect.poll(() => posted).toContain("/api/connectors/inventory/okta/reconnect");
  await expect(statusOf(page, "Okta")).toHaveAttribute("data-status-form", "done");
  await dismissToasts(page);

  const codeHosts = [
    ["azure_devops", "Azure DevOps", "/azure-devops"],
    ["bitbucket", "Bitbucket Cloud", "/bitbucket"],
    ["gitlab", "GitLab", "/gitlab"],
  ] as const;

  for (const [provider, label, href] of codeHosts) {
    await openMenu(page, label);
    await page.getByRole("menuitem", { name: "Disconnect", exact: true }).click();
    const dialog = page.getByRole("alertdialog", { name: `Disconnect ${label}?` });
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText(/credential/i);
    await expect(dialog).toContainText(/delet|remov|wip/i);
    await expect(dialog).toContainText(new RegExp(`${label}.*page`, "i"));
    await dialog.getByRole("button", { name: "Disconnect", exact: true }).click();
    await expect(dialog).toBeHidden();
    expect(posted).toContain(`/api/connectors/inventory/${provider}/disconnect`);
    await dismissToasts(page);

    await openMenu(page, label);
    await expect(page.getByRole("menuitem", { name: "Reconnect", exact: true })).toHaveCount(0);
    const openPage = page.getByRole("menuitem", { name: new RegExp(label, "i") });
    await expect(openPage).toHaveAttribute("href", href);
    if (provider === "gitlab") {
      await page.route("**/api/connectors/gitlab**", (route) => route.fulfill({ status: 503, json: { error: "unavailable" } }));
      await page.route("**/api/test-catalog/**", (route) => route.fulfill({ status: 503, json: { error: "unavailable" } }));
      await openPage.click();
      await expect(page).toHaveURL(href);
      await expect(page.getByRole("heading", { name: "GitLab", level: 1 })).toBeVisible();
    } else {
      await page.keyboard.press("Escape");
      await expect(openPage).toBeHidden();
    }
  }

  expect(posted.filter((path) => /\/(azure_devops|bitbucket|gitlab)\/reconnect$/.test(path))).toEqual([]);
});

test("no cell of the connectors table is left blank, whether the connector is connected, read on its own page or not enabled", { tag: "@narrow" }, async ({ page }) => {
  await openInventory(page, [github, google, googleCloud], {
    slack: slackConnected,
    emailDomains: listedEmailDomains(true),
    peopleJoins: peopleJoinsReady,
  });
  const rows = connectorRows(page);
  await expect(rows).toHaveCount(contractProviders.length);
  // Every group's table has the same columns.
  const headers = await connectorTables(page).first().getByRole("columnheader").allInnerTexts();
  for (let row = 0; row < contractProviders.length; row += 1) {
    const cells = rows.nth(row).getByRole("cell");
    await expect(cells).toHaveCount(headers.length);
    // Actions hold controls, not a value: a connector with no action has none to show.
    for (const [column, header] of headers.entries()) {
      if (header !== "Actions") await expect(cells.nth(column), `${header}, row ${row}`).not.toHaveText(/^\s*$/);
    }
  }
});

test("every connector in the contract has a row, and the rail links to none of them", { tag: "@narrow" }, async ({ page }) => {
  await openInventory(page, [github, google]);
  const table = connectorTables(page);
  await expect(connectorRows(page)).toHaveCount(contractProviders.length);
  const links = table.getByRole("row").getByRole("link");
  // Screenless connectors (Sophos Central, Snowflake, Tenable VM, Qualys VMDR, Fleet) have no standalone connection screen yet, so they render plain text with no /connectors self-link.
  await expect(links).toHaveCount(contractProviders.length - screenlessProviders.size);
  const connectorPages = new Set(await links.evaluateAll((items) => items.map((item) => item.getAttribute("href"))));
  expect(connectorPages.size).toBe(contractProviders.length - screenlessProviders.size);
  expect(connectorPages.has("/connectors")).toBe(false);

  const rail = await openNavigation(page);
  await expect(rail.getByRole("link", { name: "Connectors", exact: true })).toHaveAttribute("href", "/connectors");
  const railLinks = await rail.getByRole("link").evaluateAll((items) => items.map((item) => item.getAttribute("href")));
  expect(railLinks.filter((href) => connectorPages.has(href))).toEqual([]);
});

test("a link straight to each connector page still opens it", async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockSession(page, operator);
  await page.route("**/api/connectors/**", (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  await routeOwnReads(page);
  const pages: [path: string, title: string][] = [
    ["/github", "GitHub"],
    ["/google-workspace", "Google Workspace"],
    ["/google-cloud", "Google Cloud"],
    ["/slack", "Slack"],
    ["/email-domains", "Email domains"],
    ["/people-joins", "People joins"],
    ["/azure", "Azure"],
    ["/aws", "AWS"],
    ["/okta", "Okta"],
    ["/jumpcloud", "JumpCloud"],
    ["/supabase", "Supabase"],
    ["/vercel", "Vercel"],
    ["/cloudflare", "Cloudflare"],
    ["/netlify", "Netlify"],
    ["/heroku", "Heroku"],
    ["/render", "Render"],
    ["/digitalocean", "DigitalOcean"],
    ["/mongodb-atlas", "MongoDB Atlas"],
    ["/intune", "Microsoft Intune"],
    ["/jamf-pro", "Jamf Pro"],
    ["/kandji", "Kandji (Iru)"],
    ["/azure-devops", "Azure DevOps"],
    ["/bitbucket", "Bitbucket Cloud"],
    ["/gitlab", "GitLab"],
    ["/crowdstrike-falcon", "CrowdStrike Falcon"],
    ["/microsoft-defender-endpoint", "Microsoft Defender for Endpoint"],
    ["/datadog", "Datadog"],
    ["/knowbe4", "KnowBe4"],
    ["/pagerduty", "PagerDuty"],
    ["/bamboohr", "BambooHR"],
    ["/deel", "Deel"],
    ["/jira", "Jira Cloud"],
    ["/linear", "Linear"],
    ["/snyk", "Snyk"],
  ];
  for (const [path, title] of pages) {
    await page.goto(path, { waitUntil: "domcontentloaded" });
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

const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const connectorRow = (page: Page, name: string) =>
  connectorTables(page).getByRole("row").filter({
    has: page.locator(".oc-mark-name").filter({ hasText: new RegExp(`^\\s*${escapeRegex(name)}\\s*$`) }),
  });
const statusOf = (page: Page, name: string) => connectorRow(page, name).locator("[data-status-form]").first();

/** An internal member who holds these presets, as the session serves them. */
const holder = (
  presets: NonNullable<WorkspaceAccess["presets"]>,
  capabilities: NonNullable<WorkspaceAccess["capabilities"]>,
): WorkspaceAccess => ({ ...operator, presets, capabilities });
const administrator = holder(["administrator"], [{ capability: "workspace_administration", reach: "workspace" }]);
const withoutAdministration: [who: string, access: WorkspaceAccess][] = [
  ["A compliance manager", holder(["compliance_manager"], [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ])],
  ["A control owner", holder(["control_owner"], [{ capability: "contribution", reach: "own_controls" }])],
  ["A contributor", holder(["contributor"], [{ capability: "contribution", reach: "assigned_work" }])],
];

test("every connector page a row links to needs the capability that Connectors needs", () => {
  const needed = viewRequirements.connectors?.requires;
  expect(needed).toBeDefined();
  for (const provider of Object.keys(providerDisplay) as (keyof typeof providerDisplay)[]) {
    const { href } = providerDisplay[provider].setup;
    if (href === null) {
      expect(screenlessProviders.has(provider), provider).toBe(true);
      continue;
    }
    const view = viewForPath(href);
    expect(view, href).toBeDefined();
    expect(viewRequirements[view!]?.requires, `${provider}: ${href}`).toBe(needed);
  }
  // Connector coverage admits whoever Connectors admits, and program management too; its panel offers a
  // connector's page only to those who may open it.
  expect(viewRequirements["connector-coverage"]?.requires.split(" | ")).toContain(needed);
});

test("an Administrator, who holds only workspace administration, reads every connector and opens the page each row links to", { tag: "@narrow" }, async ({ page }) => {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await mockSession(page, administrator);
  await routeOwnReads(page, {
    slack: slackConnected,
    emailDomains: { ...listedEmailDomains(true), access: administrator },
    peopleJoins: { ...peopleJoinsReady, access: administrator },
  });
  await page.route(inventoryPath, (route) => route.fulfill({ json: { access: administrator, connectors: [github, google, googleCloud, okta, pagerduty] } }));
  await page.goto("/connectors");
  await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();
  await openConnectorGroups(page);
  // Every read was answered, so no row says it could not be read.
  await expect(page.getByRole("alert")).toHaveCount(0);
  for (const name of ["GitHub", "Google Cloud", "Slack", "Email domains", "Okta", "PagerDuty", "People joins"]) {
    await expect(statusOf(page, name), name).toHaveAttribute("data-status-form", "done");
  }
  const rail = await openNavigation(page);
  await expect(rail.getByRole("link", { name: "Connectors", exact: true })).toHaveAttribute("href", "/connectors");
  await expect(rail.getByRole("link", { name: "GitHub connection", exact: true })).toHaveCount(0);

  // The Slack row also links to its page from the secret reference cell, so the pages are counted, not the links.
  const links = connectorTables(page).getByRole("row").getByRole("link");
  const hrefs = [...new Set(await links.evaluateAll((items) => items.map((item) => item.getAttribute("href") ?? "")))];
  expect(hrefs).toHaveLength(contractProviders.length - screenlessProviders.size);
  expect(hrefs).not.toContain("/connectors");
  await page.route("**/api/connectors/**", (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  for (const href of hrefs) {
    await page.goto(href, { waitUntil: "domcontentloaded" });
    await expect(page, href).toHaveURL(href);
    await expect(page.getByRole("heading", { level: 1 }), href).toBeVisible();
    await expect(page.getByRole("heading", { name: "View unavailable" }), href).toHaveCount(0);
  }
});

for (const [who, access] of withoutAdministration) {
  test(`${who} is offered no Connectors, and none of its connectors is read for them`, { tag: "@narrow" }, async ({ page }) => {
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

/** A coverage read that names every connector, so each row's test count opens its peek. */
function everyConnectorCoverage() {
  const view = sampleCoverage();
  const listed = new Set<string>(view.connectors.map((connector) => connector.provider));
  const unlisted = contractProviders.filter((provider) => !listed.has(provider)).map((provider) => ({
    provider: provider as Connector["provider"],
    state: "not_set_up" as const,
    lastCompleteRunAt: null,
    tests: [],
    manualWithout: [],
  }));
  return { ...view, connectors: [...view.connectors, ...unlisted] };
}

/** Opens a connector's peek from its row's test count. */
async function openPeek(page: Page, name: string) {
  await connectorRow(page, name).getByRole("link", { name: new RegExp(`^View tests for ${escapeRegex(name)}:`) }).click();
  const peek = page.getByRole("dialog", { name, exact: true });
  await expect(peek).toBeVisible();
  return peek;
}
const peekFact = (peek: Locator, label: string) =>
  peek.locator("dt", { hasText: new RegExp(`^${escapeRegex(label)}$`) }).locator("xpath=following-sibling::dd[1]");
/** One fact of a connector's peek, which stays open. */
async function peekFactOf(page: Page, name: string, label: string) {
  return peekFact(await openPeek(page, name), label);
}
/** The Secret reference fact of a connector's peek, which stays open. */
async function secretFact(page: Page, name: string) {
  return peekFactOf(page, name, "Secret reference");
}
/** Picks a value in the Status filter above the list, from the Filters popover when the row folded it there. */
async function chooseStatus(page: Page, name: string) {
  await (await revealFilterCombobox(page, /^Status/)).click();
  await page.getByRole("option", { name, exact: true }).click();
}
async function closePeek(page: Page) {
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
}

test("an enabled Slack connector reads as connected with its last run, and one nobody connected as not connected", async ({ page }) => {
  await openInventory(page, [github], { slack: slackConnected });
  await expect(statusOf(page, "Slack")).toHaveAttribute("data-status-form", "done");
  await expect(connectorRow(page, "Slack").locator("time[datetime='2026-12-04T09:00:00Z']")).toHaveCount(1);

  await openInventory(page, [github], { slack: slackNotConnected });
  await expect(statusOf(page, "Slack")).toHaveAttribute("data-status-form", "plain");
  await expect(connectorRow(page, "Slack").locator("time")).toHaveCount(0);
});

test("email domains count the listed domains, and a run that read only part of its records needs attention", async ({ page }) => {
  await openInventory(page, [github], { emailDomains: listedEmailDomains(true) });
  await expect(statusOf(page, "Email domains")).toHaveAttribute("data-status-form", "done");
  await expect(connectorRow(page, "Email domains")).toContainText("2 domains, 1 failed, 1 insufficient evidence");
  await expect(connectorRow(page, "Email domains").locator("time[datetime='2026-12-04T06:00:00Z']")).toHaveCount(1);

  await openInventory(page, [github], { emailDomains: listedEmailDomains(false) });
  await expect(statusOf(page, "Email domains")).toHaveAttribute("data-status-tone", "warning");
  await expect(connectorRow(page, "Email domains").locator("time[datetime='2026-12-04T06:00:00Z']")).toHaveCount(1);

  await openInventory(page, [github], { emailDomains: noEmailDomains });
  await expect(statusOf(page, "Email domains")).toHaveAttribute("data-status-form", "plain");
  await expect(connectorRow(page, "Email domains")).toContainText("No domain is listed yet");
});

test("a connector whose own read has not answered says nothing about its secret reference yet", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github]);
  let answer: () => void = () => {};
  const held = new Promise<void>((resolve) => { answer = resolve; });
  await page.route(slackPath, async (route) => {
    await held;
    await route.fulfill({ json: slackConnected });
  });
  await page.reload();
  const secret = await secretFact(page, "Slack");
  await expect(secret).toHaveCount(0);
  answer();
  await expect(secret.getByRole("link")).toBeVisible();
});

test("only a read that failed says Not available for its secret reference, and Retry replaces it with what the read says", async ({ page }) => {
  const answered = {
    slack: slackConnected,
    emailDomains: listedEmailDomains(true),
    peopleJoins: peopleJoinsReady,
  };
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github], answered);
  for (const name of ["Slack", "Email domains", "People joins"]) {
    const peek = await openPeek(page, name);
    await expect(peek, name).not.toContainText("Not available");
    await closePeek(page);
  }
  let readable = false;
  await page.route(slackPath, (route) => (
    readable ? route.fulfill({ json: slackConnected }) : route.fulfill({ status: 404, json: { error: "not_found" } })
  ));
  await page.reload();
  await expect(await secretFact(page, "Slack")).toHaveText("Not available");
  await closePeek(page);
  // The other connectors that answered keep what they read.
  for (const name of ["Email domains", "People joins"]) {
    const peek = await openPeek(page, name);
    await expect(peek, name).not.toContainText("Not available");
    await closePeek(page);
  }
  readable = true;
  await page.getByRole("button", { name: "Retry" }).click();
  const secret = await secretFact(page, "Slack");
  await expect(secret.getByRole("link")).toBeVisible();
  await expect(secret).not.toContainText("Not available");
});

test("with no connector enabled in the inventory, a connector read on its own page still shows its secret reference", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  // Slack is connected; no connector the inventory reports is enabled.
  await openInventory(page, [], { slack: slackConnected });
  await expect((await secretFact(page, "Slack")).getByRole("link", { name: "On the Slack page" })).toBeVisible();
});

test("with no connector enabled in the inventory, a read that failed still says Not available for its secret reference", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, []);
  await page.route(slackPath, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.reload();
  await expect(await secretFact(page, "Slack")).toHaveText("Not available");
});

test("with no connector enabled in the inventory, the secret reference waits for a read that has one to show", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, []);
  let answer: () => void = () => {};
  const held = new Promise<void>((resolve) => { answer = resolve; });
  await page.route(slackPath, async (route) => {
    await held;
    await route.fulfill({ json: slackConnected });
  });
  await page.reload();
  // Slack has not answered yet, so its peek names no secret reference until it does.
  const secret = await secretFact(page, "Slack");
  await expect(secret).toHaveCount(0);
  answer();
  await expect(secret.getByRole("link", { name: "On the Slack page" })).toBeVisible();
});

test("a connector with no credential, or none stored yet, names no secret reference", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  // Email domains reads public DNS; Slack is set up on this server but nobody has connected it.
  await openInventory(page, [github], { slack: slackNotConnected, emailDomains: listedEmailDomains(true), peopleJoins: peopleJoinsReady });
  for (const name of ["Email domains", "People joins", "Slack"]) {
    const peek = await openPeek(page, name);
    await expect(peekFact(peek, "Secret reference"), name).toHaveCount(0);
    await closePeek(page);
  }
  // Okta is not set up on this server, so it is not in the inventory and has no credential here either.
  await expect(connectorRow(page, "Okta").getByText(notEnabled, { exact: true })).toBeVisible();
  await expect(await secretFact(page, "Okta")).toHaveCount(0);
});

test("a connected Slack's credential is shown on its own page, and its peek links there", async ({ page }) => {
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github], { slack: slackConnected });
  const link = (await secretFact(page, "Slack")).getByRole("link", { name: "On the Slack page" });
  await expect(link).toHaveAttribute("href", "/slack");
  await link.click();
  await expect(page).toHaveURL("/slack");
  await expect(page.getByRole("heading", { name: "Slack", level: 1 })).toBeVisible();
});

test("a connector that cannot be read says so, the page names it, and Retry reads it again", async ({ page }) => {
  await openInventory(page, [github]);
  let reads = 0;
  let readable = false;
  // The answer follows whether Retry was pressed, not how many times Slack was asked: a window focus can read it again.
  await page.route(slackPath, (route) => {
    reads += 1;
    return readable ? route.fulfill({ json: slackConnected }) : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.reload();
  const notice = page.getByRole("alert").filter({ hasText: "Slack" });
  await expect(notice).toBeVisible();
  // The read failed, so the row shows no connection status.
  await expect(statusOf(page, "Slack")).toHaveCount(0);
  // Only the connector that failed is named; the others were read.
  await expect(notice).not.toContainText("Email domains");
  const readsBeforeRetry = reads;
  readable = true;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(statusOf(page, "Slack")).toHaveAttribute("data-status-form", "done");
  await expect(connectorRow(page, "Slack").locator("time[datetime='2026-12-04T09:00:00Z']")).toHaveCount(1);
  await expect(page.getByRole("alert")).toHaveCount(0);
  expect(reads).toBeGreaterThan(readsBeforeRetry);
});

test("a connector read the workspace scope refuses reads as not available and is not asked again", async ({ page }) => {
  await page.clock.install();
  await openInventory(page, [github]);
  let reads = 0;
  // An answer for another workspace is refused by the scope check, which is not a response the app retries.
  await page.route(emailDomainsPath, (route) => {
    reads += 1;
    return route.fulfill({ json: { ...listedEmailDomains(true), access: { ...operator, workspaceId: "other" } } });
  });
  await page.reload();
  await expect(page.getByRole("alert").filter({ hasText: "Email domains" })).toBeVisible();
  await expect(statusOf(page, "Email domains")).toHaveCount(0);
  // No second read follows: a refused read is not retried on the backoff the app gives a read that failed.
  const settled = reads;
  await page.clock.fastForward(2_500);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(reads).toBe(settled);
});

test("a connector read the server refuses goes through the access path, once", async ({ page }) => {
  await page.clock.install();
  await openInventory(page, [github]);
  let reads = 0;
  await page.route(slackPath, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.reload();
  await expect(page.getByRole("heading", { name: "View unavailable" })).toBeVisible();
  await expect(connectorTables(page)).toHaveCount(0);
  const settled = reads;
  await page.clock.fastForward(2_500);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  expect(reads).toBe(settled);
});

test("the header offers to validate a connector only when the inventory lets an operator validate one", async ({ page }) => {
  await openInventory(page, [{ ...github, collection: "disconnected", health: "disconnected", actions: { validate: false, changeScope: false, rotateSecret: false } }, google]);
  await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();
  await expect(connectorRow(page, "GitHub")).toBeVisible();
  await expect(page.getByRole("button", { name: /^Validate/ })).toHaveCount(0);

  await openInventory(page, [github, google]);
  await expect(page.getByRole("button", { name: "Validate GitHub" })).toBeVisible();
});

test("the public demo operator opens Connectors, sees every connector as not enabled, and reads nothing private", { tag: "@narrow" }, async ({ page }) => {
  const demoOperator = { workspaceId: "demo", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
  await mockSession(page, demoOperator);
  let privateReads = 0;
  for (const path of [inventoryPath, googleCloudPath, slackPath, emailDomainsPath, peopleJoinsPath]) {
    await page.route(path, (route) => {
      privateReads += 1;
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });
  }
  await page.goto("/?view=connectors");
  await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();
  // Nothing is connected, so Not connected is the only group, and it is open.
  const links = connectorTables(page).getByRole("row").getByRole("link");
  await expect(links).toHaveCount(contractProviders.length - screenlessProviders.size);
  await expect(connectorRow(page, "GitHub")).not.toContainText("Not available");
  await expect(connectorTables(page).getByText(notEnabled, { exact: true })).toHaveCount(contractProviders.length);
  await expect(page.getByRole("button", { name: /^Actions for|^Validate/ })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "What each connector would test" })).toHaveCount(0);
  await expect(page.getByRole("alert")).toHaveCount(0);
  expect(privateReads).toBe(0);
  const rail = await openNavigation(page);
  await expect(rail.getByRole("link", { name: "Connectors", exact: true })).toBeVisible();
  await expectAccessible(page);
});

test("Heroku, Render, DigitalOcean and MongoDB Atlas are listed from the inventory with their links, targets, secret references and disconnect/reconnect actions", async ({ page }) => {
  const platformConnectors: Connector[] = [
    { ...rippling, provider: "heroku", resources: ["northwind-heroku"], secretReference: { source: "file", reference: "/run/secrets/heroku_token" } },
    { ...rippling, provider: "render", resources: ["tea-northwind"], secretReference: { source: "file", reference: "/run/secrets/render_token" } },
    { ...rippling, provider: "digitalocean", resources: ["team-northwind"], secretReference: { source: "file", reference: "/run/secrets/digitalocean_token" } },
    { ...rippling, provider: "mongodb_atlas", resources: ["507f1f77bcf86cd799439011"], secretReference: { source: "file", reference: "/run/secrets/mongodb_atlas_secret" } },
  ];
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, ...platformConnectors]);

  const cases = [
    { label: "Heroku", href: "/heroku", resourceText: "1 account", secretFile: "…/heroku_token" },
    { label: "Render", href: "/render", resourceText: "1 workspace", secretFile: "…/render_token" },
    { label: "DigitalOcean", href: "/digitalocean", resourceText: "1 team", secretFile: "…/digitalocean_token" },
    { label: "MongoDB Atlas", href: "/mongodb-atlas", resourceText: "1 organization", secretFile: "…/mongodb_atlas_secret" },
  ] as const;

  for (const item of cases) {
    const row = connectorRow(page, item.label);
    await expect(row.getByRole("link", { name: item.label, exact: true })).toHaveAttribute("href", item.href);
    await expect(statusOf(page, item.label)).toHaveAttribute("data-status-form", "done");
    await expect(row).toContainText(item.resourceText);
    await expect(page.getByRole("button", { name: `Actions for ${item.label}` })).toBeVisible();
    const secret = await secretFact(page, item.label);
    await expect(secret).toHaveText(item.secretFile);
    await expect(secret.getByRole("link")).toHaveCount(0);
    await closePeek(page);
  }

  const posted: string[] = [];
  await page.route(/\/api\/connectors\/inventory\/mongodb_atlas\/(disconnect|reconnect)$/, (route) => {
    const path = new URL(route.request().url()).pathname;
    posted.push(path);
    const base = platformConnectors[3]!;
    const updated: Connector = path.endsWith("/disconnect")
      ? {
        ...base, collection: "disconnected", health: "disconnected", nextRunAt: null,
        disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
      }
      : base;
    return route.fulfill({ json: { access: operator, connector: updated } });
  });
  await openMenu(page, "MongoDB Atlas");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  const dialog = page.getByRole("alertdialog", { name: "Disconnect MongoDB Atlas?" });
  await dialog.getByRole("button", { name: "Disconnect" }).click();
  await expect(dialog).toBeHidden();
  expect(posted).toEqual(["/api/connectors/inventory/mongodb_atlas/disconnect"]);

  await openMenu(page, "MongoDB Atlas");
  await page.getByRole("menuitem", { name: "Reconnect" }).click();
  await expect.poll(() => posted).toEqual([
    "/api/connectors/inventory/mongodb_atlas/disconnect",
    "/api/connectors/inventory/mongodb_atlas/reconnect",
  ]);
  await expect(statusOf(page, "MongoDB Atlas")).toHaveAttribute("data-status-form", "done");
  await expectAccessible(page);
});

test("CrowdStrike Falcon, Microsoft Defender for Endpoint, Datadog, KnowBe4, 1Password, PagerDuty, BambooHR, Deel, Jira Cloud, Linear and Snyk are listed from the inventory with links, targets, secret references and disconnect/reconnect actions", async ({ page }) => {
  let datadogOwnReads = 0;
  await page.route(/\/api\/connectors\/datadog$/, (route) => {
    datadogOwnReads += 1;
    return route.fulfill({ status: 500, json: { error: "internal" } });
  });
  const falcon: Connector = {
    ...intune,
    provider: "crowdstrike_falcon",
    resources: ["https://api.crowdstrike.com"],
    secretReference: { source: "file", reference: "/run/secrets/crowdstrike_falcon_client_secret" },
  };
  const defender: Connector = {
    ...intune,
    provider: "microsoft_defender_endpoint",
    resources: ["bbbbbbbb-cccc-dddd-eeee-ffffffffffff"],
    secretReference: { source: "file", reference: "/run/secrets/defender_client_secret" },
  };
  const datadog: Connector = {
    ...intune,
    provider: "datadog",
    resources: ["datadoghq.com"],
    secretReference: { source: "file", reference: "/run/secrets/datadog_app_key" },
  };
  const knowbe4: Connector = {
    ...intune,
    provider: "knowbe4",
    resources: ["https://us.api.knowbe4.com"],
    secretReference: { source: "file", reference: "/run/secrets/knowbe4_reporting_api_key" },
  };
  const onepassword: Connector = {
    ...intune,
    provider: "onepassword",
    resources: ["WX52YXL2MVEPBK43P3R4XMWKXI"],
    secretReference: { source: "file", reference: "/run/secrets/onepassword_client_secret" },
  };
  const bamboohr: Connector = {
    ...intune,
    provider: "bamboohr",
    resources: ["northwind"],
    secretReference: { source: "file", reference: "/run/secrets/bamboohr_api_key" },
  };
  const deel: Connector = {
    ...intune,
    provider: "deel",
    resources: ["deel"],
    secretReference: { source: "file", reference: "/run/secrets/deel_token" },
  };
  const jira: Connector = {
    ...intune,
    provider: "jira",
    resources: ["https://northwind.atlassian.net"],
    secretReference: { source: "file", reference: "/run/secrets/jira_token" },
  };
  const linear: Connector = {
    ...intune,
    provider: "linear",
    resources: ["northwind-eng"],
    secretReference: { source: "file", reference: "/run/secrets/linear_token" },
  };
  const snyk: Connector = {
    ...intune,
    provider: "snyk",
    resources: ["SNYK-US-01:11111111-2222-4333-8444-555555555501"],
    secretReference: { source: "setting", reference: "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE" },
  };
  await mockConnectorCoverage(page, everyConnectorCoverage());
  await openInventory(page, [github, falcon, defender, datadog, knowbe4, onepassword, pagerduty, bamboohr, deel, jira, linear, snyk]);

  const cases = [
    { label: "CrowdStrike Falcon", href: "/crowdstrike-falcon", resourceText: "1 tenant", secretFile: "…/crowdstrike_falcon_client_secret" },
    { label: "Microsoft Defender for Endpoint", href: "/microsoft-defender-endpoint", resourceText: "1 tenant", secretFile: "…/defender_client_secret" },
    { label: "Datadog", href: "/datadog", resourceText: "1 site", secretFile: "…/datadog_app_key" },
    { label: "KnowBe4", href: "/knowbe4", resourceText: "1 account", secretFile: "…/knowbe4_reporting_api_key" },
    { label: "1Password", href: "/onepassword", resourceText: "1 account", secretFile: "…/onepassword_client_secret" },
    { label: "PagerDuty", href: "/pagerduty", resourceText: "1 account", secretFile: "…/pagerduty_oauth_client_secret" },
    { label: "BambooHR", href: "/bamboohr", resourceText: "1 company", secretFile: "…/bamboohr_api_key" },
    { label: "Deel", href: "/deel", resourceText: "Organization", secretFile: "…/deel_token" },
    { label: "Jira Cloud", href: "/jira", resourceText: "1 site", secretFile: "…/jira_token" },
    { label: "Linear", href: "/linear", resourceText: "1 workspace", secretFile: "…/linear_token" },
    { label: "Snyk", href: "/snyk", resourceText: "1 organization", secretFile: "Setting OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE" },
  ] as const;

  for (const item of cases) {
    const row = connectorRow(page, item.label);
    await expect(row.getByRole("link", { name: item.label, exact: true })).toHaveAttribute("href", item.href);
    await expect(statusOf(page, item.label)).toHaveAttribute("data-status-form", "done");
    await expect(row).toContainText(item.resourceText);
    await expect(page.getByRole("button", { name: `Actions for ${item.label}` })).toBeVisible();
    const secret = await secretFact(page, item.label);
    await expect(secret).toHaveText(item.secretFile);
    await expect(secret.getByRole("link")).toHaveCount(0);
    await closePeek(page);
  }
  expect(datadogOwnReads).toBe(0);

  const posted: string[] = [];
  const byProvider: Record<string, Connector> = { crowdstrike_falcon: falcon, pagerduty, snyk };
  await page.route(/\/api\/connectors\/inventory\/(crowdstrike_falcon|pagerduty|snyk)\/(disconnect|reconnect)$/, (route) => {
    const path = new URL(route.request().url()).pathname;
    posted.push(path);
    const providerKey = path.includes("/pagerduty/")
      ? "pagerduty"
      : path.includes("/snyk/")
        ? "snyk"
        : "crowdstrike_falcon";
    const base = byProvider[providerKey]!;
    const updated: Connector = path.endsWith("/disconnect")
      ? {
        ...base, collection: "disconnected", health: "disconnected", nextRunAt: null,
        disconnected: { at: "2026-12-05T10:00:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
      }
      : base;
    return route.fulfill({ json: { access: operator, connector: updated } });
  });
  for (const target of [
    { label: "CrowdStrike Falcon", provider: "crowdstrike_falcon" },
    { label: "PagerDuty", provider: "pagerduty" },
    { label: "Snyk", provider: "snyk" },
  ] as const) {
    await openMenu(page, target.label);
    await page.getByRole("menuitem", { name: "Disconnect" }).click();
    const dialog = page.getByRole("alertdialog", { name: `Disconnect ${target.label}?` });
    await dialog.getByRole("button", { name: "Disconnect" }).click();
    await expect(dialog).toBeHidden();
    await expect.poll(() => posted).toContain(`/api/connectors/inventory/${target.provider}/disconnect`);

    await openMenu(page, target.label);
    await page.getByRole("menuitem", { name: "Reconnect" }).click();
    await expect.poll(() => posted).toContain(`/api/connectors/inventory/${target.provider}/reconnect`);
    await expect(statusOf(page, target.label)).toHaveAttribute("data-status-form", "done");
  }
  expect(posted).toEqual([
    "/api/connectors/inventory/crowdstrike_falcon/disconnect",
    "/api/connectors/inventory/crowdstrike_falcon/reconnect",
    "/api/connectors/inventory/pagerduty/disconnect",
    "/api/connectors/inventory/pagerduty/reconnect",
    "/api/connectors/inventory/snyk/disconnect",
    "/api/connectors/inventory/snyk/reconnect",
  ]);
  await expect(statusOf(page, "CrowdStrike Falcon")).toHaveAttribute("data-status-form", "done");
  expect(datadogOwnReads).toBe(0);
  await expectAccessible(page);
});

test("loading connector cells stay decorative without unnamed status live regions", async ({ page }) => {
  let releaseOwnReads!: () => void;
  const ownReadsHeld = new Promise<void>((resolve) => { releaseOwnReads = resolve; });
  await mockSession(page, operator);
  await page.route(inventoryPath, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
  await page.route(slackPath, async (route) => {
    await ownReadsHeld;
    return route.fulfill({ json: ownDefaults.slack });
  });
  await page.route(emailDomainsPath, async (route) => {
    await ownReadsHeld;
    return route.fulfill({ json: ownDefaults.emailDomains });
  });
  await page.route(peopleJoinsPath, async (route) => {
    await ownReadsHeld;
    return route.fulfill({ json: ownDefaults.peopleJoins });
  });

  await page.goto("/?view=connectors");
  // A row still reading its state waits in the open Connected group, so its pending status is in view.
  const table = connectorTables(page);
  const slackRow = table.getByRole("row").filter({ hasText: "Slack" });
  const emailDomainsRow = table.getByRole("row").filter({ hasText: "Email domains" });
  const peopleJoinsRow = table.getByRole("row").filter({ hasText: "People joins" });
  await expect(slackRow).toBeVisible();
  await expect(emailDomainsRow).toBeVisible();
  await expect(peopleJoinsRow).toBeVisible();

  try {
    for (const loadingRow of [slackRow, emailDomainsRow, peopleJoinsRow]) {
      await expect(loadingRow.getByRole("status")).toHaveCount(0);
      await expect(loadingRow.locator('[aria-busy="true"]')).toHaveCount(0);
    }
    await expect(table.locator('[aria-busy="true"]')).toHaveCount(0);
  } finally {
    releaseOwnReads();
  }

  // Slack answers that nobody connected it, so it moves to the folded Not connected group.
  await expect(connectorRow(page, "Slack")).toHaveCount(0);
  await openConnectorGroups(page);
  await expect(slackRow).toContainText(notEnabled);
});

test("loads a not_configured inventory connector without offering a Disconnect action", async ({ page }) => {
  const herokuNotConfigured: Connector = {
    provider: "heroku",
    collection: "not_configured",
    health: "unchecked",
    healthReason: null,
    resources: [],
    secretReference: { source: "file", reference: "/run/secrets/heroku_token" },
    previousSecretReference: null,
    rotatedAt: null,
    disconnected: null,
    lastAttemptAt: null,
    lastCompleteRunAt: null,
    lastRunCoverage: null,
    nextRunAt: null,
    collectedResource: null,
    secretProblem: null,
    actions: { validate: false, changeScope: false, rotateSecret: false },
  };
  await openInventory(page, [github, herokuNotConfigured]);
  await expect(page.getByText("Connectors could not be loaded")).toHaveCount(0);

  const herokuRow = connectorRow(page, "Heroku");
  await expect(herokuRow).toBeVisible();
  const herokuStatus = statusOf(page, "Heroku");
  await expect(herokuStatus).toHaveAttribute("data-status-form", "plain");
  await expect(herokuStatus).toHaveText("Not connected");
  await expect(herokuRow.getByText("Not checked yet")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Actions for GitHub" })).toBeVisible();
  await expect(herokuRow.getByRole("button", { name: /Disconnect/i })).toHaveCount(0);
  // Its only action is turning it off: there is no connection to disconnect.
  await page.getByRole("button", { name: "Actions for Heroku" }).click();
  await expect(page.getByRole("menuitem", { name: "Turn off" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: /Disconnect/i })).toHaveCount(0);
});

test("a connector without its own page is connected from its row, and the key is sent once", async ({ page }) => {
  await openInventory(page, [github]);
  const saves: unknown[] = [];
  const settings = {
    access: operator,
    provider: "fleet",
    fields: [
      { key: "OPEN_COMPLIANCE_FLEET_URL", label: "Server address", hint: "", secret: false, optional: false, source: "unset" },
      { key: "OPEN_COMPLIANCE_FLEET_TEAM_ID", label: "Team ID", hint: "", secret: false, optional: true, source: "unset" },
      { key: "OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE", label: "API token", hint: "", secret: true, optional: false, source: "unset" },
    ],
    turnedOff: false,
    canSaveSecrets: true,
    singleSignOn: true,
    unreadable: [],
  };
  await page.route("**/api/connectors/fleet/settings", async (route) => {
    if (route.request().method() === "PUT") saves.push(route.request().postDataJSON());
    await route.fulfill({ json: settings });
  });

  await expect(connectorRow(page, "Fleet").getByText(notEnabled, { exact: true })).toBeVisible();
  await openMenu(page, "Fleet");
  await expect(page.getByRole("menuitem")).toHaveText(["Connect"]);
  await page.getByRole("menuitem", { name: "Connect" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect Fleet" });
  await drawer.getByLabel("Server address").fill("https://fleet.example.com");
  await drawer.getByLabel("API token").fill("fleet-example-token");
  await drawer.getByRole("button", { name: "Save and connect" }).click();
  await expect(drawer).toBeHidden();
  expect(saves).toEqual([{
    changes: [
      { key: "OPEN_COMPLIANCE_FLEET_URL", value: "https://fleet.example.com" },
      { key: "OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE", value: "fleet-example-token" },
    ],
  }]);
  await expect(page.getByRole("region", { name: "Notifications" }).getByText("Fleet settings saved. The server is connecting it.")).toBeVisible();

  // A connector with its own page is still connected there, so its row offers no Connect.
  await expect(page.getByRole("button", { name: "Actions for Kandji" })).toHaveCount(0);
});

test("People joins reports local HR roster and import sources and links its name to its screen on Connectors", async ({ page }) => {
  await openInventory(page, [github], { peopleJoins: peopleJoinsReady });
  const header = page.locator("header").filter({ has: page.getByRole("heading", { name: "Connectors", level: 1 }) });
  await expect(header.locator("[data-mark]")).toHaveCount(0);

  const row = connectorRow(page, "People joins");
  await expect(row.getByRole("link", { name: "People joins", exact: true })).toHaveAttribute("href", "/people-joins");
  await expect(row.locator(".oc-mark-name")).toHaveText("People joins");
  await expect(statusOf(page, "People joins")).toHaveAttribute("data-status-form", "done");
  await expect(row).toContainText("BambooHR and Deel roster · screening import · training records");
  await expect(row.locator("time[datetime='2026-12-04T06:15:00Z']")).toHaveCount(1);

  await openInventory(page, [], { peopleJoins: peopleJoinsReady });
  await expect(statusOf(page, "People joins")).toHaveAttribute("data-status-form", "done");

  await openInventory(page, [github], { peopleJoins: noPeopleJoins });
  await expect(statusOf(page, "People joins")).toHaveAttribute("data-status-form", "plain");
  await expect(connectorRow(page, "People joins")).toContainText(providerDisplay.people_joins.resources);
});

test("searches connectors via URL ?q=, restores the filter across reload, and recovers from empty matches", async ({ page }) => {
  await openInventory(page, [github, google]);
  const table = connectorTables(page);
  const search = page.getByRole("textbox", { name: "Search connectors" });
  await expect(connectorRows(page)).toHaveCount(contractProviders.length);

  const initialHeaders = await table.first().getByRole("columnheader").allInnerTexts();

  await search.fill("google");
  await expect(page).toHaveURL(/\/connectors\?q=google$/);
  await expect(connectorRows(page)).toHaveCount(2);
  await expect(connectorRow(page, "Google Workspace")).toBeVisible();
  await expect(connectorRow(page, "Google Cloud")).toBeVisible();

  await page.reload();
  await expect(page).toHaveURL(/\/connectors\?q=google$/);
  await expect(search).toHaveValue("google");
  // Loaded again, the list folds Not connected, where Google Cloud is.
  await expect(connectorRow(page, "Google Workspace")).toBeVisible();
  await expect(connectorRow(page, "Google Cloud")).toHaveCount(0);
  await openConnectorGroups(page);
  await expect(connectorRows(page)).toHaveCount(2);
  await expect(connectorRow(page, "Google Cloud")).toBeVisible();

  await search.fill("zzzz-no-match");
  await expect(page).toHaveURL(/\/connectors\?q=zzzz-no-match$/);
  await expect(page.getByRole("heading", { name: "No connectors match" })).toBeVisible();
  await expect(table.getByRole("columnheader")).toHaveCount(0);
  await page.getByRole("button", { name: "Clear search", exact: true }).click();

  await expect(page).toHaveURL(/\/connectors$/);
  await expect(search).toHaveValue("");
  await openConnectorGroups(page);
  await expect(connectorRows(page)).toHaveCount(contractProviders.length);
  expect(await table.first().getByRole("columnheader").allInnerTexts()).toEqual(initialHeaders);
});

test("pins active and zero-setup connectors first, filters by status and category, and inspects coverage in place", async ({ page }) => {
  await mockConnectorCoverage(page, sampleCoverage());
  await openInventory(page, [{ ...github, health: "healthy" }, google]);

  const table = connectorTables(page);
  await expect(table.locator("tbody tr .oc-mark-name").first()).toBeVisible();
  const firstFourNames = await table.locator("tbody tr .oc-mark-name").evaluateAll((els) =>
    els.slice(0, 4).map((el) => el.textContent?.trim()),
  );
  // Failing/degraded first (Needs attention), then healthy connected (Connected), then zero-setup ready tools alphabetically.
  expect(firstFourNames).toEqual(["Google Workspace", "GitHub", "Email domains", "People joins"]);

  // Active-framework counts appear in the Covers column; clicking Covers opens the peek while the name link stays on /github.
  const githubRow = connectorRow(page, "GitHub");
  await expect(githubRow.getByRole("link", { name: "GitHub", exact: true })).toHaveAttribute("href", "/github");
  const coversLink = githubRow.getByRole("link", { name: /^View tests for GitHub/ });
  await expect(coversLink).toHaveAttribute("href", "/connectors/coverage?peek=connector%3Agithub");
  await expect(githubRow).toContainText("1 test");
  await expect(githubRow).toContainText("3 requirements");
  await expect(connectorRow(page, "Email domains")).toContainText("No credentials required");
  // The active frameworks' requirement counts are named with the test count; the peek lists each one.
  await expect(coversLink).toHaveAccessibleName(/2 SOC 2/);
  await coversLink.click();
  const peek = page.getByRole("dialog", { name: "GitHub" });
  await expect(peek).toBeVisible();
  await expect(peek.getByRole("link", { name: "Open connection" })).toHaveAttribute("href", "/github");
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);

  // Filter by status and category, then clear.
  await chooseStatus(page, "Needs attention");
  await expect(connectorRows(page)).toHaveCount(1);
  await expect(connectorRow(page, "Google Workspace")).toBeVisible();

  await (await revealFilterCombobox(page, /^Category/)).click();
  await page.getByRole("option", { name: "Cloud & hosting", exact: true }).click();
  await expect(page.getByRole("heading", { name: "No connectors match" })).toBeVisible();
  await page.getByRole("button", { name: "Clear filters", exact: true }).click();
  await openConnectorGroups(page);
  await expect(connectorRows(page)).toHaveCount(contractProviders.length);
});

test("aligns pin order and Status filter with Health for secret problems, disconnected inventory rows, and revoked own-read connections", async ({ page }) => {
  const githubSecretProblem: Connector = { ...github, collection: "connected", health: "healthy", secretProblem: "unreadable" };
  const oktaDisconnected: Connector = { ...okta, collection: "connected", health: "disconnected", secretProblem: null };
  const googleHealthy: Connector = { ...google, collection: "connected", health: "healthy" };
  const slackRevoked: Slack = { ...slackConnected, health: "revoked" };

  await openInventory(page, [githubSecretProblem, oktaDisconnected, googleHealthy], { slack: slackRevoked });
  const table = connectorTables(page);

  await expect(statusOf(page, "GitHub")).toHaveAttribute("data-status-tone", "error");
  await expect(statusOf(page, "Slack")).toHaveAttribute("data-status-tone", "warning");
  await expect(statusOf(page, "Google Workspace")).toHaveAttribute("data-status-form", "done");
  await expect(statusOf(page, "Okta")).toHaveAttribute("data-status-form", "plain");

  const firstSixNames = await table.locator("tbody tr .oc-mark-name").evaluateAll((els) =>
    els.slice(0, 6).map((el) => el.textContent?.trim()),
  );
  // Needs attention rows pin first, alphabetically: the secret problem, Google Workspace (connected, with an incomplete
  // last run) and the revoked own read. Ready rows follow alphabetically.
  expect(firstSixNames).toEqual(["GitHub", "Google Workspace", "Slack", "Email domains", "Okta", "People joins"]);

  // The Needs attention filter lists the rows of the Needs attention group.
  await chooseStatus(page, "Needs attention");
  await expect(connectorRows(page)).toHaveCount(3);
  await expect(connectorRow(page, "GitHub")).toBeVisible();
  await expect(connectorRow(page, "Slack")).toBeVisible();
  await expect(connectorRow(page, "Google Workspace")).toBeVisible();
  await expect(connectorRow(page, "Okta")).toHaveCount(0);

  await chooseStatus(page, "Connected");
  await expect(connectorRows(page)).toHaveCount(3);
  await expect(connectorRow(page, "GitHub")).toBeVisible();
  await expect(connectorRow(page, "Slack")).toBeVisible();
  await expect(connectorRow(page, "Google Workspace")).toBeVisible();
  await expect(connectorRow(page, "Okta")).toHaveCount(0);

  await chooseStatus(page, "Not connected");
  await expect(connectorRow(page, "Okta")).toBeVisible();
  await expect(connectorRow(page, "GitHub")).toHaveCount(0);
  await expect(connectorRow(page, "Slack")).toHaveCount(0);
  await expect(connectorRow(page, "Google Workspace")).toHaveCount(0);
});

test("opens ConnectorPeek from a plain Covers link, highlights the active row, and returns focus on Escape after direct open or stepping", { tag: "@webkit" }, async ({ page }) => {
  await mockConnectorCoverage(page, sampleCoverage());
  await openInventory(page, [{ ...github, health: "healthy" }, google]);

  const googleRow = connectorRow(page, "Google Workspace");
  const githubRow = connectorRow(page, "GitHub");
  const googleCovers = googleRow.getByRole("link", { name: /^View tests for Google Workspace/ });
  const githubCovers = githubRow.getByRole("link", { name: /^View tests for GitHub/ });

  await expect(githubCovers).toHaveAttribute("href", "/connectors/coverage?peek=connector%3Agithub");
  await expect(githubCovers).not.toHaveClass(/oc-row-trigger/);

  // Opening a non-first row directly highlights that row and restores focus to it on Escape (including WebKit).
  await githubCovers.click();
  const githubPeek = page.getByRole("dialog", { name: "GitHub" });
  await expect(githubPeek).toBeVisible();
  await expect(githubCovers).toHaveAttribute("aria-current", "true");
  await expect(githubRow.locator('[aria-current="true"]:not(.oc-row-trigger)')).toHaveCount(1);
  await page.keyboard.press("Escape");
  await expect(githubPeek).toHaveCount(0);
  await expect(githubCovers).toBeFocused();

  // Opening Row 1, stepping Next (J) to Row 2, and pressing Escape moves active highlight and returns focus to Row 2.
  await googleCovers.click();
  await expect(page.getByRole("dialog", { name: "Google Workspace" })).toBeVisible();
  await expect(googleCovers).toHaveAttribute("aria-current", "true");
  await page.keyboard.press("j");
  await expect(page.getByRole("dialog", { name: "GitHub" })).toBeVisible();
  await expect(githubCovers).toHaveAttribute("aria-current", "true");
  await expect(googleCovers).not.toHaveAttribute("aria-current", "true");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toHaveCount(0);
  await expect(githubCovers).toBeFocused();
});

test("invalidates connector coverage after connector actions and framework changes and refetches coverage on Retry", async ({ page }) => {
  const initialCoverage = sampleCoverage();
  const soc2OnlyCoverage = {
    ...initialCoverage,
    frameworks: initialCoverage.frameworks.filter((fw) => fw.framework === "aicpa-soc2-security"),
    connectors: initialCoverage.connectors.map((connector) => ({
      ...connector,
      tests: connector.tests.map((item) => ({
        ...item,
        requirements: item.requirements.filter((req) => req.framework === "aicpa-soc2-security"),
      })),
    })),
  };
  let currentCoverage = soc2OnlyCoverage;
  let coverageReads = 0;

  await mockSession(page, operator);
  await routeOwnReads(page);
  await page.route(inventoryPath, (route) => route.fulfill({ json: { access: operator, connectors: [github] } }));
  await page.route(/\/api\/connector-coverage(?:\?|$)/, (route) => {
    coverageReads += 1;
    return route.fulfill({ json: currentCoverage });
  });
  await page.route("**/api/connectors/inventory/github/disconnect", (route) => {
    currentCoverage = {
      ...currentCoverage,
      connectors: currentCoverage.connectors.map((connector) => (
        connector.provider === "github"
          ? {
            ...connector,
            state: "not_set_up",
            lastCompleteRunAt: null,
            tests: connector.tests.map((item) => ({ ...item, covers: false, lastCompleteRunAt: null })),
          }
          : connector
      )),
    };
    return route.fulfill({
      json: {
        access: operator,
        connector: {
          ...github,
          collection: "disconnected",
          health: "disconnected",
          nextRunAt: null,
          disconnected: { at: "2026-12-03T09:10:00Z", by: { id: "priya-shah", displayName: "Priya Shah", active: true } },
          actions: { validate: false, changeScope: false, rotateSecret: false },
        },
      },
    });
  });

  await page.goto("/connectors");
  await expect(connectorRow(page, "GitHub").getByRole("link", { name: /^View tests for GitHub: .*2 SOC 2/ })).toBeVisible();
  const readsBeforeDisconnect = coverageReads;

  await openMenu(page, "GitHub");
  await page.getByRole("menuitem", { name: "Disconnect" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Disconnect" }).click();
  await expect(statusOf(page, "GitHub")).toHaveAttribute("data-status-form", "plain");
  await expect.poll(() => coverageReads).toBeGreaterThan(readsBeforeDisconnect);

  await connectorRow(page, "GitHub").getByRole("link", { name: /^View tests for GitHub/ }).click();
  const peek = page.getByRole("dialog", { name: "GitHub" });
  await expect(peek).toBeVisible();
  await expect(peek.locator('[data-status-form="plain"]', { hasText: "Not connected" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(peek).toHaveCount(0);

  // Activating a framework on /frameworks invalidates connector coverage so returning to /connectors updates Covers.
  const recordedAt = "2026-12-03T10:00:00Z";
  const soc2Pack = {
    origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security",
    sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 33, mappedRequirementCount: 5,
    active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
    recorded: { recordedByMemberId: operator.memberId, recordedAt },
  };
  let isoPack = {
    origin: "shipped", framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001",
    sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 100, mappedRequirementCount: 0,
    active: false, activation: null as { active: boolean; recordedByMemberId: string; recordedAt: string } | null, recorded: null,
  };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Pack, isoPack], nextBefore: null } }),
  );
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/activation", (route) => {
    isoPack = { ...isoPack, active: true, activation: { active: true, recordedByMemberId: operator.memberId, recordedAt } };
    currentCoverage = { ...nothingConnected(), frameworks: initialCoverage.frameworks, connectors: initialCoverage.connectors };
    return route.fulfill({ json: { access: operator, pack: isoPack } });
  });

  const rail = await openNavigation(page);
  await rail.getByRole("link", { name: "Frameworks", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Frameworks", level: 1 })).toBeVisible();
  await previewFramework(page, "Security", "ISO/IEC 27001");
  await page.getByRole("dialog", { name: "ISO/IEC 27001", exact: true }).getByRole("button", { name: "Activate ISO/IEC 27001", exact: true }).click();
  await page.getByRole("alertdialog", { name: "Activate ISO/IEC 27001?" }).getByRole("button", { name: "Activate ISO/IEC 27001" }).click();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);

  const readsBeforeReturn = coverageReads;
  await rail.getByRole("link", { name: "Connectors", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Connectors", level: 1 })).toBeVisible();
  await expect.poll(() => coverageReads).toBeGreaterThan(readsBeforeReturn);
  await expect(connectorRow(page, "GitHub").getByRole("link", { name: /^View tests for GitHub: .*1 ISO 27001/ })).toBeVisible();

  // Retry after simultaneous inventory + coverage failures refetches both.
  await page.unrouteAll({ behavior: "wait" });
  await mockSession(page, operator);
  await routeOwnReads(page);
  let failBoth = true;
  await page.route(inventoryPath, (route) =>
    failBoth ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fulfill({ json: { access: operator, connectors: [github] } }),
  );
  await page.route(/\/api\/connector-coverage(?:\?|$)/, (route) =>
    failBoth ? route.fulfill({ status: 500, json: { error: "unavailable" } }) : route.fulfill({ json: initialCoverage }),
  );
  // Retry refetches coverage only once its read has failed, so let that failure land and the page take it in
  // (React commits, TanStack Query passes on what it batched) before pressing it.
  const coverageFailed = page.waitForResponse((res) => /\/api\/connector-coverage(?:\?|$)/.test(res.url()) && res.status() === 500);
  await page.goto("/connectors");
  await expect(page.getByText("Connectors could not be loaded")).toBeVisible();
  await coverageFailed;
  await settleReads(page);
  failBoth = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(connectorRow(page, "GitHub").getByRole("link", { name: /^View tests for GitHub/ })).toBeVisible();
});

test("only a failed coverage read reports unavailable tests", async ({ page }) => {
  let release!: () => void;
  const pending = new Promise<void>((resolve) => { release = resolve; });
  await page.route(/\/api\/connector-coverage(?:\?|$)/, async (route) => {
    await pending;
    await route.fulfill({ status: 500, json: { error: "internal" } });
  });
  await openInventory(page, [github]);
  const row = connectorRow(page, "GitHub");
  await expect(row).toContainText("Private key");
  await expect(row).not.toContainText("Not available");
  release();
  await expect(row).toContainText("Tests: Not available");
  const view = sampleCoverage();
  await mockConnectorCoverage(page, {
    ...view, frameworks: [], connectors: view.connectors.map((item) => ({
      ...item, manualWithout: [], tests: item.tests.map((entry) => ({ ...entry, requirements: [] })),
    })),
  });
  await page.reload();
  await expect(row).toContainText("1 test");
  await expect(row).not.toContainText("Not available");
  await expect(row).not.toContainText("0 requirements");
});

test("the connector catalogue survives reload, returns to the filtered inventory on Back and closes from the rail", async ({ page }) => {
  await mockConnectorCoverage(page);
  await openInventory(page, [github, google]);
  const search = page.getByRole("textbox", { name: "Search connectors" });
  await search.fill("github");
  await expect(page).toHaveURL(/q=github/);
  await (await revealFilterCombobox(page, /^Category/)).click();
  await page.getByRole("option", { name: "Code & delivery", exact: true }).click();
  await expect(page).toHaveURL(/category=code/);
  const inventory = page.url();
  await page.getByRole("link", { name: "Add connector" }).click();
  const grid = page.getByRole("group", { name: "Available connectors" });
  await expect(grid).toBeVisible();
  await expect(search).toHaveValue("");
  const identity = page.getByRole("button", { name: "Identity & workspace" });
  await identity.click();
  await expect(identity).toHaveAttribute("aria-pressed", "true");
  await search.fill("okta");
  await expect(grid.getByRole("link", { name: "Connect Okta" })).toBeVisible();
  await expect(grid.getByRole("link")).toHaveCount(1);
  const catalogue = page.url();

  await page.reload();
  await expect(search).toHaveValue("okta");
  await expect(identity).toHaveAttribute("aria-pressed", "true");
  await expect(grid.getByRole("link", { name: "Connect Okta" })).toBeVisible();
  await page.goBack();
  await expect(page).toHaveURL(inventory);
  await expect(search).toHaveValue("github");
  await expect(connectorRow(page, "GitHub")).toBeVisible();

  await page.goto(catalogue);
  await expect(search).toHaveValue("okta");
  await (await openNavigation(page)).getByRole("link", { name: "Connectors", exact: true }).click();
  await expect(page).toHaveURL(/\/connectors$/);
  await expect(connectorRow(page, "GitHub")).toBeVisible();
  await expect(search).toHaveValue("");
});
