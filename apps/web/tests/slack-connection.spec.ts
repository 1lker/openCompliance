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

async function open(page: Page, access: WorkspaceAccess, reply: () => SlackConnection) {
  let reads = 0;
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/connectors/slack", (route) => {
    reads += 1;
    return route.fulfill({ json: reply() });
  });
  await page.goto("/?view=slack");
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
      return route.fulfill({ json: { authorizationUrl: "/?view=slack&approved=1" } });
    });
    await page.getByRole("button", { name: "Connect Slack" }).click();
    const drawer = page.getByRole("dialog", { name: "Connect Slack" });
    await drawer.getByLabel("Run every (hours)").fill("24");
    await drawer.getByLabel("Most owners and admins").fill("3");
    await drawer.getByRole("button", { name: "Continue to Slack" }).click();
    await expect(page).toHaveURL(/approved=1/);
    expect(sent).toEqual({ intervalHours: 24, maxOwnersAndAdmins: 3 });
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
