import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { expectOneToastOnly, notifications } from "./support/toast";
import { violationsOnPage } from "./support/recordsInWords";
import { horizontalOverflow } from "./support/textZoom";

type Connection = components["schemas"]["GoogleCloudConnection"];
type Verification = components["schemas"]["GoogleCloudVerification"];

const connectionPath = /\/api\/connectors\/google-cloud$/;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" } satisfies WorkspaceAccess;

const tests: Connection["tests"] = [
  { ruleId: "google-cloud.iam-basic-roles-not-used", title: "No one holds the basic Owner, Editor or Viewer roles on the project" },
  { ruleId: "google-cloud.bucket-not-public", title: "No Cloud Storage bucket is open to the public" },
  { ruleId: "google-cloud.fw-no-public-ssh", title: "No firewall rule opens SSH to the internet" },
  { ruleId: "google-cloud.sql-ssl-enforced", title: "Cloud SQL instances only accept encrypted connections" },
];

const result = (ruleId: string, outcome: "passed" | "failed" | "insufficient_evidence") => ({
  ruleId,
  title: tests.find((test) => test.ruleId === ruleId)!.title,
  result: outcome,
  coverage: outcome === "insufficient_evidence" ? "unknown" as const : "complete" as const,
  coverageReasons: outcome === "insufficient_evidence" ? ["source_unavailable" as const] : [],
  checkedAt: "2026-12-04T09:00:00Z",
  checkId: `gcp-${ruleId.slice(13)}-4f1c2a`,
});

export const connected: Connection = {
  access: operator,
  configured: true,
  disconnected: false,
  tests,
  scopeKind: "projects",
  scope: ["northwind-prod-421", "northwind-data-118"],
  serviceAccount: "open-compliance-reader@northwind-prod-421.iam.gserviceaccount.com",
  credentialSource: "application_default",
  schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-05T08:59:00Z" },
  health: "verified",
  lastRun: { startedAt: "2026-12-04T08:59:00Z", finishedAt: "2026-12-04T09:00:00Z", complete: false, projects: 2, requested: false },
  projects: [
    {
      projectId: "northwind-prod-421",
      projectName: "Northwind production",
      tests: [
        result("google-cloud.iam-basic-roles-not-used", "failed"),
        result("google-cloud.bucket-not-public", "passed"),
        result("google-cloud.fw-no-public-ssh", "passed"),
        result("google-cloud.sql-ssl-enforced", "passed"),
      ],
    },
    {
      projectId: "northwind-data-118",
      projectName: "Northwind data platform",
      tests: [
        result("google-cloud.iam-basic-roles-not-used", "passed"),
        result("google-cloud.bucket-not-public", "passed"),
        result("google-cloud.fw-no-public-ssh", "insufficient_evidence"),
      ],
    },
  ],
};

export const notConfigured: Connection = {
  access: operator,
  configured: false,
  disconnected: false,
  tests,
  scopeKind: null,
  scope: [],
  serviceAccount: null,
  credentialSource: null,
  schedule: null,
  health: "not_configured",
  lastRun: null,
  projects: [],
};

const verification: Verification = {
  access: operator,
  checkedAt: "2026-12-04T09:05:00Z",
  credential: "accepted",
  health: "degraded",
  requiredPermissions: ["cloudsql.instances.list", "compute.firewalls.list"],
  projects: [
    { projectId: "northwind-prod-421", projectName: "Northwind production", reachable: true, missingPermissions: [] },
    { projectId: "northwind-data-118", projectName: "Northwind data platform", reachable: true, missingPermissions: ["compute.firewalls.list"] },
  ],
  projectsComplete: true,
};

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

function fact(page: Page, label: string) {
  return page.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
}

async function mockSession(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function open(page: Page, connection: Connection) {
  await mockSession(page, operator);
  let reads = 0;
  await page.route(connectionPath, (route) => {
    reads += 1;
    return route.fulfill({ json: connection });
  });
  await page.goto("/google-cloud");
  await expect(page.getByRole("heading", { name: "Google Cloud", level: 1 })).toBeVisible();
  return () => reads;
}

test.describe("Google Cloud connection", () => {
  test("shows health beside the title, facts strip, Tests table, Projects tables, and Run again in the header", { tag: "@narrow" }, async ({ page }) => {
    const reads = await open(page, connected);
    const header = pageHeader(page);
    await expect(header.getByText("Connected", { exact: true })).toBeVisible();
    await expect(header.getByRole("button", { name: "Run again", exact: true })).toBeVisible();
    await expect(header.getByText(/What Open Compliance reads from Google Cloud.*\.$/)).toBeVisible();

    await expect(fact(page, "Projects")).toHaveText("2 projects");
    await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");

    const summary = page.getByRole("table", { name: "Google Cloud tests", exact: true });
    await expect(summary.getByRole("row")).toHaveCount(tests.length + 1);
    await expect(summary.getByRole("link", { name: tests[0]!.title })).toHaveAttribute("href", /\/tests\?rule=google-cloud\.iam-basic-roles-not-used/);

    await expect(page.getByRole("heading", { name: "Northwind production", level: 3 })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Northwind data platform", level: 3 })).toBeVisible();
    const production = page.getByRole("table", { name: "Google Cloud tests for Northwind production" });
    await expect(production.getByRole("row")).toHaveCount(tests.length + 1);
    await expect(production.getByText("Failed")).toHaveCount(1);
    const data = page.getByRole("table", { name: "Google Cloud tests for Northwind data platform" });
    await expect(data.getByText("Insufficient evidence")).toHaveCount(1);
    await expect(data.getByText("The source was unavailable")).toBeVisible();
    await expect(data.getByText("Not run", { exact: true })).toHaveCount(1);
    await expect(page.locator("main").getByRole("button", { name: /Run (now|again)/ })).toHaveCount(0);
    await expect(header.getByRole("button", { name: "Run again", exact: true })).toHaveCount(1);
    expect(await violationsOnPage(page, "Google Cloud")).toEqual([]);
    expect(reads()).toBe(1);
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(results.violations.map(({ id }) => id)).toEqual([]);
  });

  test("Verify connection names the missing permission per project under Access", async ({ page }) => {
    await open(page, connected);
    let posts = 0;
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, (route) => {
      posts += 1;
      expect(route.request().method()).toBe("POST");
      return route.fulfill({ json: verification });
    });
    await page.getByRole("region", { name: "Access", exact: true }).getByRole("button", { name: "Verify connection" }).click();
    const missing = page.getByRole("list", { name: "Projects with missing access" });
    await expect(missing.getByRole("listitem")).toHaveCount(1);
    await expect(missing).toContainText("Northwind data platform");
    await expect(missing).toContainText("compute.firewalls.list");
    expect(posts).toBe(1);
  });

  test("after Verify, the identity used and the source identity that impersonates it are facts under Access", { tag: "@narrow" }, async ({ page }) => {
    await open(page, connected);
    const identity = "oc-reader@example-project.iam.gserviceaccount.com";
    const sourceIdentity = "oc-runner@example-host.iam.gserviceaccount.com";
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, (route) =>
      route.fulfill({ json: { ...verification, identity, sourceIdentity } }));
    const access = page.getByRole("region", { name: "Access", exact: true });
    await expect(access.getByText(identity)).toHaveCount(0);
    await access.getByRole("button", { name: "Verify connection" }).click();
    await expect(fact(page, "Identity used")).toContainText(identity);
    await expect(fact(page, "Source identity")).toContainText(sourceIdentity);
    await expect.poll(() => horizontalOverflow(page)).toBe(0);
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(results.violations.map(({ id }) => id)).toEqual([]);
  });

  test("on the host identity, Verify shows which identity the host answered as", async ({ page }) => {
    await open(page, { ...connected, credentialSource: "host_identity", serviceAccount: null });
    const identity = "oc-host@example-project.iam.gserviceaccount.com";
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, (route) =>
      route.fulfill({ json: { ...verification, identity, sourceIdentity: null } }));
    const access = page.getByRole("region", { name: "Access", exact: true });
    await access.getByRole("button", { name: "Verify connection" }).click();
    await expect(fact(page, "Identity used")).toContainText(identity);
    // With nothing to impersonate there is no source identity fact.
    await expect(access.locator("dt", { hasText: /^Source identity$/ })).toHaveCount(0);
  });

  test("a later Verify that fails does not leave the earlier identity on screen", async ({ page }) => {
    await open(page, connected);
    const identity = "oc-reader@example-project.iam.gserviceaccount.com";
    let posts = 0;
    let releaseFailure = () => {};
    const failureHeld = new Promise<void>((resolve) => { releaseFailure = resolve; });
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, async (route) => {
      posts += 1;
      if (posts === 1) return route.fulfill({ json: { ...verification, identity } });
      await failureHeld;
      return route.fulfill({ status: 502, json: { error: "upstream_error" } });
    });
    const access = page.getByRole("region", { name: "Access", exact: true });
    await access.getByRole("button", { name: "Verify connection" }).click();
    await expect(access.locator("dd").filter({ hasText: identity })).toHaveCount(1);
    await access.getByRole("button", { name: "Verify connection" }).click();
    // While the second verify is still in flight, the first one's identity is already gone.
    await expect.poll(() => posts).toBe(2);
    await expect(access.locator("dd").filter({ hasText: identity })).toHaveCount(0);
    releaseFailure();
    await expect(notifications(page).getByRole("button", { name: "Retry" })).toBeVisible();
    await expect(access.locator("dd").filter({ hasText: identity })).toHaveCount(0);
    expect(posts).toBe(2);
  });

  test("a verify whose identity is the configured service account does not show it twice", async ({ page }) => {
    await open(page, connected);
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, (route) =>
      route.fulfill({ json: { ...verification, identity: connected.serviceAccount!.toUpperCase() } }));
    const access = page.getByRole("region", { name: "Access", exact: true });
    await access.getByRole("button", { name: "Verify connection" }).click();
    await expect(notifications(page).getByText("Connection verified")).toBeVisible();
    await expect(fact(page, "Service account")).toContainText(connected.serviceAccount!);
    await expect(access.locator("dt", { hasText: /^Identity used$/ })).toHaveCount(0);
  });

  test("a disconnected connection says so, shows no next run and offers no run, schedule or verify", async ({ page }) => {
    await open(page, { ...connected, disconnected: true, schedule: { enabled: true, intervalHours: 24, nextRunAt: null } });
    const notice = page.getByRole("main").getByText("Google Cloud is disconnected");
    await expect(notice).toBeVisible();
    await expect(page.getByRole("main").getByRole("link", { name: "Open Connectors" })).toHaveAttribute("href", "/connectors");
    await expect(fact(page, "Next run")).toHaveText("Stopped");
    await expect(pageHeader(page).getByRole("button", { name: "Run again", exact: true })).toBeDisabled();
    await expect(page.getByRole("region", { name: "Access", exact: true }).getByRole("button", { name: "Verify connection" })).toBeDisabled();
  });

  test("a verify refused because the connector was disconnected meanwhile says to reconnect", async ({ page }) => {
    await open(page, connected);
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, (route) =>
      route.fulfill({ status: 409, json: { error: "connector_disconnected" } }));
    await page.getByRole("region", { name: "Access", exact: true }).getByRole("button", { name: "Verify connection" }).click();
    await expect(notifications(page).getByText("This connector is disconnected. Reconnect it on Connectors to collect.")).toBeVisible();
    await expect(notifications(page).getByRole("button", { name: "Retry" })).toHaveCount(0);
  });

  test("a refused credential is named and never confirmed as verified", async ({ page }) => {
    await open(page, connected);
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, (route) =>
      route.fulfill({ json: { ...verification, credential: "refused", health: "revoked", projects: [], projectsComplete: false } }));
    await page.getByRole("button", { name: "Verify connection" }).click();
    await expect(page.getByRole("main").getByRole("status").filter({ hasText: "Workspace settings" })).toBeVisible();
    await expect(page.getByRole("list", { name: "Projects with missing access" })).toHaveCount(0);
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
    const setupCheck = page.getByRole("main").getByRole("status").getByRole("link", { name: "Open Workspace settings" });
    await expect(setupCheck).toHaveAttribute("href", "/settings/workspace?section=server-health");
    await setupCheck.click();
    await expect(page).toHaveURL(/\/settings\/workspace\?section=server-health$/);
  });

  test("enables and disables the schedule from the header actions and menu using the shared dialog", async ({ page }) => {
    let state: Connection = { ...connected, schedule: null, lastRun: null };
    await open(page, state);
    await page.unroute(connectionPath);
    await page.route(connectionPath, (route) => route.fulfill({ json: state }));
    const bodies: unknown[] = [];
    await page.route(/\/api\/connectors\/google-cloud\/schedule$/, (route) => {
      expect(route.request().method()).toBe("PUT");
      const sent = route.request().postDataJSON() as { intervalHours: number; enabled: boolean };
      bodies.push(sent);
      state = {
        ...state,
        schedule: { enabled: sent.enabled, intervalHours: sent.intervalHours, nextRunAt: sent.enabled ? "2026-12-05T09:10:00Z" : null },
      };
      return route.fulfill({ json: state });
    });

    const header = pageHeader(page);
    await expect(header.getByRole("button", { name: "Run now", exact: true })).toBeVisible();
    await header.getByRole("button", { name: "Enable schedule", exact: true }).click();
    const dialog = page.getByRole("dialog", { name: "Enable schedule" });
    await expect(dialog.getByRole("textbox", { name: "Interval (hours)" })).toHaveValue("24");
    await dialog.getByRole("button", { name: "Enable schedule" }).click();
    await expect(dialog).toHaveCount(0);
    await expect(header.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
    await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");
    await expectOneToastOnly(page);

    await header.getByRole("button", { name: "Google Cloud actions" }).click();
    await expect(page.getByRole("menuitem", { name: "Open Workspace settings" })).toHaveAttribute("href", "/settings/workspace?section=server-health");
    await expect(page.getByRole("menuitem", { name: "Edit schedule" })).toBeVisible();
    await page.getByRole("menuitem", { name: "Disable schedule" }).click();
    await expect(fact(page, "Schedule")).toHaveText("Off");
    await expect(header.getByRole("button", { name: "Enable schedule", exact: true })).toBeVisible();
    expect(bodies).toEqual([
      { intervalHours: 24, enabled: true },
      { intervalHours: 24, enabled: false },
    ]);
  });

  test("Run again starts one run and confirms it with a toast", async ({ page }) => {
    const reads = await open(page, connected);
    let posts = 0;
    await page.route(/\/api\/connectors\/google-cloud\/runs$/, (route) => {
      posts += 1;
      return route.fulfill({ status: 202, json: { access: operator, runId: "42" } });
    });
    await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
    await expectOneToastOnly(page);
    expect(posts).toBe(1);
    await expect.poll(reads).toBe(2);
  });

  test("shows Not set up without repeating the page title when the server has no Google Cloud connection", async ({ page }) => {
    await open(page, notConfigured);
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    const group = page.getByRole("group", { name: "Google Cloud", exact: true });
    await expectNotSetUp(group, { isOperator: true });
    await expect(group.getByRole("heading")).toHaveCount(0);
    await expect(page.getByRole("button", { name: /Run (now|again)/ })).toHaveCount(0);
  });

  test("is in operator navigation only and reviewers never read the connection", async ({ page }) => {
    await mockSession(page, reviewer);
    let reads = 0;
    await page.route(connectionPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });
    await page.goto("/google-cloud");
    await expect(page.getByRole("link", { name: "Google Cloud" })).toHaveCount(0);
    expect(reads).toBe(0);
  });

  test("distinguishes host_identity from key_file and application_default in Access facts", async ({ page }) => {
    await open(page, { ...connected, credentialSource: "host_identity", serviceAccount: null });
    await expect(fact(page, "Credential")).not.toHaveText("Application default credentials");
    await expect(fact(page, "Service account")).not.toHaveText("Key file on the server");

    await page.unrouteAll({ behavior: "ignoreErrors" });
    await open(page, { ...connected, credentialSource: "host_identity" });
    await expect(fact(page, "Service account")).toHaveText(connected.serviceAccount!);
    await expect(fact(page, "Credential")).not.toHaveText("Application default credentials");
  });
});
