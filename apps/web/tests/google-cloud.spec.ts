import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { expectNotSetUp } from "./support/notSetUp";
import { expectOneToastOnly, notifications } from "./support/toast";
import { violationsOnPage } from "./support/recordsInWords";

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
  test("shows each test's result per project, with Run now in the page header", { tag: "@matrix" }, async ({ page }) => {
    const reads = await open(page, connected);
    await expect(page.getByRole("heading", { name: "Northwind production", level: 3 })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Northwind data platform", level: 3 })).toBeVisible();
    const production = page.getByRole("table", { name: "Google Cloud tests for Northwind production" });
    await expect(production.getByRole("row")).toHaveCount(tests.length + 1);
    await expect(production.getByText("Failed")).toHaveCount(1);
    const data = page.getByRole("table", { name: "Google Cloud tests for Northwind data platform" });
    await expect(data.getByText("Insufficient evidence")).toHaveCount(1);
    await expect(data.getByText("The source was unavailable")).toBeVisible();
    await expect(data.getByText("Not run", { exact: true })).toHaveCount(1);
    await expect(page.getByRole("link", { name: tests[0]!.title }).first()).toHaveAttribute("href", /\/tests\?rule=google-cloud\.iam-basic-roles-not-used/);
    await expect(page.locator("main").getByRole("button", { name: "Run now" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(1);
    expect(await violationsOnPage(page, "Google Cloud")).toEqual([]);
    expect(reads()).toBe(1);
    const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
    expect(results.violations.map(({ id }) => id)).toEqual([]);
  });

  test("Verify connection names the missing permission per project", async ({ page }) => {
    await open(page, connected);
    let posts = 0;
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, (route) => {
      posts += 1;
      expect(route.request().method()).toBe("POST");
      return route.fulfill({ json: verification });
    });
    await page.getByRole("button", { name: "Verify connection" }).click();
    const missing = page.getByRole("list", { name: "Projects with missing access" });
    await expect(missing.getByRole("listitem")).toHaveCount(1);
    await expect(missing).toContainText("Northwind data platform");
    await expect(missing).toContainText("compute.firewalls.list");
    expect(posts).toBe(1);
  });

  test("a refused credential is named and never confirmed as verified", async ({ page }) => {
    await open(page, connected);
    await page.route(/\/api\/connectors\/google-cloud\/verify$/, (route) =>
      route.fulfill({ json: { ...verification, credential: "refused", health: "revoked", projects: [], projectsComplete: false } }));
    await page.getByRole("button", { name: "Verify connection" }).click();
    await expect(page.getByRole("main").getByRole("status").filter({ hasText: "Setup check" })).toBeVisible();
    await expect(page.getByRole("list", { name: "Projects with missing access" })).toHaveCount(0);
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
    const setupCheck = page.getByRole("main").getByRole("status").getByRole("link", { name: "Open Setup check" });
    await expect(setupCheck).toHaveAttribute("href", "/setup-check");
    await setupCheck.click();
    await expect(page).toHaveURL(/\/setup-check(?:\?|$)/);
  });

  test("the schedule opens in the shared drawer with a day prefilled and starts when saved", async ({ page }) => {
    const unscheduled: Connection = { ...connected, schedule: null };
    await open(page, unscheduled);
    let body: unknown;
    await page.route(/\/api\/connectors\/google-cloud\/schedule$/, (route) => {
      expect(route.request().method()).toBe("PUT");
      body = route.request().postDataJSON();
      return route.fulfill({ json: { ...connected, schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-05T09:10:00Z" } } });
    });
    await page.getByRole("button", { name: "Enable schedule" }).click();
    const drawer = page.getByRole("dialog", { name: "Enable schedule" });
    await expect(drawer.getByRole("textbox", { name: "Interval (hours)" })).toHaveValue("24");
    await drawer.getByRole("button", { name: "Enable schedule" }).click();
    await expect(drawer).toHaveCount(0);
    expect(body).toEqual({ intervalHours: 24, enabled: true });
    await expect(page.getByRole("button", { name: "Edit schedule" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Disable schedule" })).toBeVisible();
    await expectOneToastOnly(page);
  });

  test("Run now starts one run and confirms it with a toast", async ({ page }) => {
    const reads = await open(page, connected);
    let posts = 0;
    await page.route(/\/api\/connectors\/google-cloud\/runs$/, (route) => {
      posts += 1;
      return route.fulfill({ status: 202, json: { access: operator, runId: "42" } });
    });
    await page.getByRole("button", { name: "Run now" }).click();
    await expectOneToastOnly(page);
    expect(posts).toBe(1);
    await expect.poll(reads).toBe(2);
  });

  test("shows Not set up when the server has no Google Cloud connection", async ({ page }) => {
    await open(page, notConfigured);
    await expectNotSetUp(page.getByRole("group", { name: "Google Cloud" }), { isOperator: true });
    await expect(page.getByRole("button", { name: "Run now" })).toHaveCount(0);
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
});
