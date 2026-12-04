import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { SlackConnection } from "../src/slack-connection/transport";
import { routeChecks } from "./support/checkRoutes";
import { expectNotSetUp } from "./support/notSetUp";

const operatorAccess: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const reviewerAccess: WorkspaceAccess = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" };

const notConfigured: SlackConnection = {
  configured: false,
  installMethod: null,
  requiredScopes: ["users:read"],
  connection: null,
  latestRun: null,
  health: "not_configured",
};

const notConnected: SlackConnection = { ...notConfigured, configured: true, installMethod: "oauth" };

const connected: SlackConnection = {
  ...notConnected,
  health: "verified",
  connection: {
    teamId: "T0NORTHWIND",
    teamName: "Northwind",
    plan: "not_enterprise",
    grantedScopes: ["users:read"],
    missingScopes: [],
    enterpriseInstall: false,
    enterpriseScopeMissing: false,
    ssoEnforcesMfa: false,
    intervalHours: 24,
    maxOwnersAndAdmins: 3,
    nextRunAt: "2026-12-05T09:00:00Z",
    connectedAt: "2026-12-04T09:00:00Z",
    connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
  },
  latestRun: {
    trigger: "scheduled",
    finishedAt: "2026-12-04T09:00:00Z",
    complete: true,
    checks: [
      {
        ruleId: "slack.admins-2fa-or-sso",
        checkId: "slack-admins-2fa-1",
        outcome: "passed",
        description: "Two-factor authentication for 3 active owners and admins in Slack Northwind.",
      },
      {
        ruleId: "slack.all-users-2fa-or-sso",
        checkId: "slack-members-2fa-1",
        outcome: "insufficient_evidence",
        description: "Two-factor authentication for 42 active members in Slack Northwind.",
      },
      {
        ruleId: "slack.owner-admin-count",
        checkId: "slack-owner-admin-count-1",
        outcome: "failed",
        description: "4 active owners and admins in Slack Northwind (limit 3).",
      },
    ],
  },
};

/** An Enterprise workspace connected through the workspace install, without admin.users:read. */
const enterpriseWithoutScope: SlackConnection = {
  ...connected,
  connection: { ...connected.connection!, plan: "enterprise", enterpriseScopeMissing: true },
};

/** Slack's approval page, answered locally so no test reaches Slack. */
const approvalPage = "https://slack.test/oauth/v2/authorize?state=approved";

async function open(page: Page, access: WorkspaceAccess, reply: () => SlackConnection) {
  let reads = 0;
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/connectors/slack", (route) => {
    reads += 1;
    return route.fulfill({ json: reply() });
  });
  await page.route("https://slack.test/**", (route) => route.fulfill({ contentType: "text/html", body: "<title>Slack</title>" }));
  await page.goto("/slack");
  return () => reads;
}

test.describe("Slack connection", () => {
  test("says Slack is not set up when the server has no Slack app for this workspace", async ({ page }) => {
    await open(page, operatorAccess, () => notConfigured);
    await expectNotSetUp(page.getByRole("group", { name: "Slack" }), { isOperator: true });
    await expect(page.getByRole("button", { name: "Connect Slack" })).toHaveCount(0);
  });

  test("connects through a drawer that sends the schedule and opens Slack's approval page", async ({ page }) => {
    await open(page, operatorAccess, () => notConnected);
    let sent: unknown;
    await page.route("**/api/connectors/slack/start", (route) => {
      sent = route.request().postDataJSON();
      return route.fulfill({ json: { authorizationUrl: approvalPage } });
    });
    await page.getByRole("button", { name: "Connect Slack" }).click();
    const drawer = page.getByRole("dialog", { name: "Connect Slack" });
    await expect(drawer.getByLabel("Run every (hours)")).toHaveValue("24");
    await expect(drawer.getByLabel("Our identity provider enforces MFA")).toHaveCount(0);
    await drawer.getByLabel("Most owners and admins").fill("3");
    await drawer.getByRole("button", { name: "Continue to Slack" }).click();
    await expect(page).toHaveURL(approvalPage);
    expect(sent).toEqual({ intervalHours: 24, maxOwnersAndAdmins: 3, enterpriseInstall: false, ssoEnforcesMfa: false });
  });

  test("connects an Enterprise organization with the operator's MFA confirmation", async ({ page }) => {
    await open(page, operatorAccess, () => notConnected);
    let sent: unknown;
    await page.route("**/api/connectors/slack/start", (route) => {
      sent = route.request().postDataJSON();
      return route.fulfill({ json: { authorizationUrl: approvalPage } });
    });
    await page.getByRole("button", { name: "Connect Slack" }).click();
    const drawer = page.getByRole("dialog", { name: "Connect Slack" });
    await drawer.getByLabel("Enterprise organization").check();
    await drawer.getByLabel("Our identity provider enforces MFA").check();
    await drawer.getByRole("button", { name: "Continue to Slack" }).click();
    await expect(page).toHaveURL(approvalPage);
    expect(sent).toEqual({ intervalHours: 24, maxOwnersAndAdmins: null, enterpriseInstall: true, ssoEnforcesMfa: true });
  });

  test("offers an Enterprise workspace connected without the admin scope a reconnect", async ({ page }) => {
    await open(page, operatorAccess, () => enterpriseWithoutScope);
    let sent: unknown;
    await page.route("**/api/connectors/slack/start", (route) => {
      sent = route.request().postDataJSON();
      return route.fulfill({ json: { authorizationUrl: approvalPage } });
    });
    await page.getByRole("button", { name: "Reconnect" }).click();
    const drawer = page.getByRole("dialog", { name: "Reconnect Slack" });
    await expect(drawer.getByLabel("Enterprise organization")).toBeChecked();
    await drawer.getByRole("button", { name: "Continue to Slack" }).click();
    await expect(page).toHaveURL(approvalPage);
    expect(sent).toEqual({ intervalHours: 24, maxOwnersAndAdmins: 3, enterpriseInstall: true, ssoEnforcesMfa: false });
  });

  test("shows the team, the plan and each test with its result, and runs the tests now", async ({ page }) => {
    const reads = await open(page, operatorAccess, () => connected);
    let runs = 0;
    await page.route("**/api/connectors/slack/run", (route) => {
      runs += 1;
      return route.fulfill({ json: connected });
    });
    const main = page.getByRole("main");
    await expect(main.getByText("Northwind", { exact: true })).toBeVisible();
    await expect(main.getByText("Free, Pro or Business+")).toBeVisible();
    const table = page.getByRole("table", { name: "Slack tests" });
    await expect(table.getByRole("row")).toHaveCount(4);
    await expect(table.getByText("Failed", { exact: true })).toBeVisible();
    await expect(table.getByText("Insufficient evidence", { exact: true })).toBeVisible();
    await page.getByRole("button", { name: "Run now" }).click();
    await expect.poll(() => runs).toBe(1);
    expect(reads()).toBe(1);
  });

  test("disconnects only after confirming", async ({ page }) => {
    let state = connected;
    await open(page, operatorAccess, () => state);
    let disconnects = 0;
    await page.route("**/api/connectors/slack/disconnect", (route) => {
      disconnects += 1;
      state = notConnected;
      return route.fulfill({ json: notConnected });
    });
    await page.getByRole("button", { name: "Slack connection actions" }).click();
    await page.getByRole("menuitem", { name: "Disconnect" }).click();
    const dialog = page.getByRole("alertdialog");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    expect(disconnects).toBe(0);
    await page.getByRole("button", { name: "Slack connection actions" }).click();
    await page.getByRole("menuitem", { name: "Disconnect" }).click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Disconnect" }).click();
    await expect.poll(() => disconnects).toBe(1);
    await expect(page.getByRole("button", { name: "Connect Slack" })).toBeVisible();
  });

  test("is an operator screen: a reviewer neither sees it in navigation nor reads it", async ({ page }) => {
    const reads = await open(page, reviewerAccess, () => connected);
    await expect(page.getByRole("link", { name: "Slack" })).toHaveCount(0);
    expect(reads()).toBe(0);
  });
});
