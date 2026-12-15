import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { SlackConnection } from "../src/slack-connection/transport";
import { routeChecks } from "./support/checkRoutes";
import { expectNotSetUp } from "./support/notSetUp";
import { overlayExitSeen, watchOverlayExit } from "./support/overlayExit";
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

const operatorAccess: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };
const reviewerAccess: WorkspaceAccess = { workspaceId: "northwind", memberId: "marcus-lee", role: "reviewer" };

const notConfigured: SlackConnection = {
  configured: false,
  installMethod: null,
  requiredScopes: ["users:read", "users:read.email"],
  connection: null,
  latestRun: null,
  health: "not_configured",
  enterpriseInstallOffered: false,
};

/** The server accepts the workspace's team ID (T…). */
const notConnected: SlackConnection = { ...notConfigured, configured: true, installMethod: "oauth" };

/** The server accepts the Enterprise organization's ID (E…). */
const notConnectedOrganization: SlackConnection = { ...notConnected, enterpriseInstallOffered: true };

const connected: SlackConnection = {
  ...notConnected,
  health: "verified",
  connection: {
    teamId: "T0NORTHWIND",
    teamName: "Northwind",
    plan: "not_enterprise",
    grantedScopes: ["users:read", "users:read.email"],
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
      {
        ruleId: "slack.leavers-deactivated",
        checkId: "slack-leavers-deactivated-1",
        outcome: "passed",
        description: "Slack accounts of the 2 people who left, from the Rippling roster, in Slack Northwind.",
      },
    ],
  },
};

/** An Enterprise workspace connected through the workspace install, without admin.users:read, on a server that accepts the organization. */
const enterpriseWithoutScope: SlackConnection = {
  ...connected,
  enterpriseInstallOffered: true,
  connection: { ...connected.connection!, plan: "enterprise", enterpriseScopeMissing: true },
};

/** The same workspace on a server that accepts only the workspace, where an org-level install cannot succeed. */
const enterpriseWithoutScopeOnWorkspaceServer: SlackConnection = { ...enterpriseWithoutScope, enterpriseInstallOffered: false };

/** The Enterprise organization install, which reads one workspace of the organization. */
const organizationInstall: SlackConnection = {
  ...connected,
  enterpriseInstallOffered: true,
  connection: {
    ...connected.connection!,
    plan: "enterprise",
    grantedScopes: ["admin.users:read", "users:read", "users:read.email"],
    enterpriseInstall: true,
  },
};

/** Slack's approval page, answered locally so no test reaches Slack. */
const approvalPage = "https://slack.test/oauth/v2/authorize?state=approved";

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

function fact(page: Page, label: string) {
  return page.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
}

async function open(page: Page, access: WorkspaceAccess, reply: () => SlackConnection, path = "/slack") {
  let reads = 0;
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access, checks: [] } }));
  await page.route("**/api/connectors/slack", (route) => {
    reads += 1;
    return route.fulfill({ json: reply() });
  });
  await page.route("https://slack.test/**", (route) => route.fulfill({ contentType: "text/html", body: "<title>Slack</title>" }));
  await page.goto(path);
  return () => reads;
}

test.describe("Slack connection", () => {
  test("says Slack is not set up without repeating the page title when the server has no Slack app", async ({ page }) => {
    await open(page, operatorAccess, () => notConfigured);
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    const group = page.getByRole("group", { name: "Slack", exact: true });
    await expectNotSetUp(group, { isOperator: true, inSetupCheck: false });
    await expect(group.getByRole("heading")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Connect Slack" })).toHaveCount(0);
  });

  test("connects through a drawer that sends the schedule and opens Slack's approval page", async ({ page }) => {
    await open(page, operatorAccess, () => notConnected);
    let sent: unknown;
    await page.route("**/api/connectors/slack/start", (route) => {
      sent = route.request().postDataJSON();
      return route.fulfill({ json: { authorizationUrl: approvalPage } });
    });
    await pageHeader(page).getByRole("button", { name: "Connect Slack" }).click();
    const drawer = page.getByRole("dialog", { name: "Connect Slack" });
    await expect(drawer.getByLabel("Run every (hours)")).toHaveValue("24");
    await expect(drawer.getByLabel("Our identity provider enforces MFA")).toHaveCount(0);
    // The server accepts only the workspace, so an org-level install is not offered.
    await expect(drawer.getByLabel("Enterprise organization")).toHaveCount(0);
    await drawer.getByLabel("Most owners and admins").fill("3");
    await drawer.getByRole("button", { name: "Continue to Slack" }).click();
    await expect(page).toHaveURL(approvalPage);
    expect(sent).toEqual({ intervalHours: 24, maxOwnersAndAdmins: 3, enterpriseInstall: false, ssoEnforcesMfa: false });
  });

  test("connects an Enterprise organization with the operator's MFA confirmation", async ({ page }) => {
    await open(page, operatorAccess, () => notConnectedOrganization);
    let sent: unknown;
    await page.route("**/api/connectors/slack/start", (route) => {
      sent = route.request().postDataJSON();
      return route.fulfill({ json: { authorizationUrl: approvalPage } });
    });
    await pageHeader(page).getByRole("button", { name: "Connect Slack" }).click();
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

  test("shows the Enterprise install as not set up, never as a banner, where the server accepts only the workspace", async ({ page }) => {
    await open(page, operatorAccess, () => enterpriseWithoutScopeOnWorkspaceServer);
    await expect(page.getByRole("table", { name: "Slack tests" })).toBeVisible();
    await expect(page.getByRole("button", { name: "Reconnect" })).toHaveCount(0);
    await expectNotSetUp(page.getByRole("group", { name: "Slack Enterprise install" }), { isOperator: true, inSetupCheck: false });
    await expect(page.getByRole("main").locator("[role=alert]")).toHaveCount(0);
  });

  test("says which workspace an organization install reads under Access", async ({ page }) => {
    await open(page, operatorAccess, () => organizationInstall);
    await expect(page.getByRole("region", { name: "Access", exact: true }).getByText("Tests read", { exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Reconnect" })).toHaveCount(0);
  });

  test("an install Slack refused comes back to this screen with an error toast", async ({ page }) => {
    await page.clock.install();
    await open(page, operatorAccess, () => notConnected, "/slack?slackError=slack_team_mismatch");
    await expect(page).toHaveURL(/\/slack$/);
    // The toast stays after the URL is cleaned.
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
    await page.clock.fastForward(500);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(1);
    await expect(pageHeader(page).getByRole("button", { name: "Connect Slack" })).toBeVisible();
  });

  test("a refusal of the install's completion comes back to this screen and says why", async ({ page }) => {
    await open(page, operatorAccess, () => notConnected);
    const toastAt = async (path: string) => {
      await page.goto(path);
      await expect(page).toHaveURL(/\/slack$/);
      await expectOneToastOnly(page);
      const text = (await notifications(page).innerText()).trim();
      await dismissToasts(page);
      return text;
    };
    const unnamed = await toastAt("/slack?slackError=unnamed_reason");
    const reasons = ["slack_session_ended", "slack_role_not_allowed", "slack_origin_refused"];
    const said = new Set<string>();
    for (const reason of reasons) {
      const text = await toastAt(`/slack?slackError=${reason}`);
      // Each refusal names its own reason, in words: never the generic answer, the code or a status.
      expect(text).not.toBe(unnamed);
      expect(text).not.toContain(reason);
      expect(text).not.toMatch(/\b[1-5]\d\d\b/);
      said.add(text);
    }
    expect(said.size).toBe(reasons.length);
  });

  test("a run that fails in place reports one error toast and no page banner", async ({ page }) => {
    await open(page, operatorAccess, () => connected);
    await page.route("**/api/connectors/slack/run", (route) => route.fulfill({ status: 502, json: { error: "slack_unavailable" } }));
    await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
    await expectOneToastOnly(page);
    await expect(page.getByRole("main").locator("[role=alert]")).toHaveCount(0);
  });

  test("shows health in header, facts strip, Tests table with links, Access section, and Run again", async ({ page }) => {
    const reads = await open(page, operatorAccess, () => connected);
    let runs = 0;
    await page.route("**/api/connectors/slack/run", (route) => {
      runs += 1;
      return route.fulfill({ json: connected });
    });
    const header = pageHeader(page);
    await expect(header.getByText("Connected", { exact: true })).toBeVisible();
    await expect(header.getByRole("button", { name: "Run again", exact: true })).toBeVisible();

    await expect(fact(page, "Workspace")).toHaveText("Northwind");
    await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");
    await expect(fact(page, "Plan")).toHaveText("Free, Pro or Business+");

    const table = page.getByRole("table", { name: "Slack tests" });
    await expect(table.getByRole("row")).toHaveCount(5);
    await expect(table.getByRole("link", { name: "Owners and admins use two-factor authentication" }))
      .toHaveAttribute("href", /\/tests\?rule=slack\.admins-2fa-or-sso/);
    await expect(table.getByRole("link", { name: "Accounts of people who left are deactivated" }))
      .toHaveAttribute("href", /\/tests\?rule=slack\.leavers-deactivated/);
    await expect(table.getByText("slack.leavers-deactivated")).toHaveCount(0);
    await expect(table.getByText("Failed", { exact: true })).toBeVisible();
    await expect(table.getByText("Insufficient evidence", { exact: true })).toBeVisible();

    const accessRegion = page.getByRole("region", { name: "Access", exact: true });
    const permissions = accessRegion.getByRole("list", { name: "Slack permissions" });
    await expect(permissions.getByText("users:read", { exact: true })).toBeVisible();
    await expect(permissions.getByText("users:read.email", { exact: true })).toBeVisible();

    await header.getByRole("button", { name: "Run again", exact: true }).click();
    await expect.poll(() => runs).toBe(1);
    await expectOneToastOnly(page);
    expect(reads()).toBe(1);
  });

  test("shows Run now and Not run rows before the first run", async ({ page }) => {
    await open(page, operatorAccess, () => ({ ...connected, latestRun: null }));
    await expect(pageHeader(page).getByRole("button", { name: "Run now", exact: true })).toBeVisible();
    await expect(fact(page, "Latest run")).toHaveText("No run yet");
    const table = page.getByRole("table", { name: "Slack tests" });
    await expect(table.getByRole("row")).toHaveCount(5);
    await expect(table.getByRole("link", { name: "Accounts of people who left are deactivated" }))
      .toHaveAttribute("href", /\/tests\?rule=slack\.leavers-deactivated/);
    await expect(table.getByText("slack.leavers-deactivated")).toHaveCount(0);
    await expect(table.getByText("Not run", { exact: true }).first()).toBeVisible();
    await expect(table.getByText("Not run yet", { exact: true }).first()).toBeVisible();
  });

  test("disconnects from the header menu only after confirming, and lists links out", async ({ page }) => {
    let state = connected;
    await open(page, operatorAccess, () => state);
    let disconnects = 0;
    await page.route("**/api/connectors/slack/disconnect", (route) => {
      disconnects += 1;
      state = notConnected;
      return route.fulfill({ json: notConnected });
    });
    const header = pageHeader(page);
    await header.getByRole("button", { name: "Slack connection actions" }).click();
    await expect(page.getByRole("menuitem", { name: "Open Workspace settings" })).toHaveAttribute("href", "/settings/workspace?section=server-health");
    await page.getByRole("menuitem", { name: "Disconnect" }).click();
    const dialog = page.getByRole("alertdialog");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    expect(disconnects).toBe(0);
    await header.getByRole("button", { name: "Slack connection actions" }).click();
    await page.getByRole("menuitem", { name: "Disconnect" }).click();
    await page.getByRole("alertdialog").getByRole("button", { name: "Disconnect" }).click();
    await expect.poll(() => disconnects).toBe(1);
    await expect(header.getByRole("button", { name: "Connect Slack" })).toBeVisible();
  });

  test("the disconnect confirmation closes with the shared exit instead of vanishing", async ({ page }) => {
    await open(page, operatorAccess, () => connected);
    await pageHeader(page).getByRole("button", { name: "Slack connection actions" }).click();
    await page.getByRole("menuitem", { name: "Disconnect" }).click();
    const dialog = page.getByRole("alertdialog");
    await expect(dialog).toBeVisible();
    await watchOverlayExit(dialog);
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toHaveCount(0);
    expect(await overlayExitSeen(page)).toBe(true);
  });

  test("a failed initial read shows a non-dismissable load failure with Retry and recovers when retried", async ({ page }) => {
    let reads = 0;
    await page.route("**/api/session", (route) => route.fulfill({ json: operatorAccess }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await routeChecks(page, (route) => route.fulfill({ json: { access: operatorAccess, checks: [] } }));
    await page.route("**/api/connectors/slack", (route) => {
      reads += 1;
      return reads === 1
        ? route.fulfill({ status: 500, json: { error: "internal_error" } })
        : route.fulfill({ json: connected });
    });
    await page.goto("/slack");
    const main = page.getByRole("main");
    const failure = main.getByRole("alert").filter({ hasText: "Could not load Slack" });
    await expect(failure.getByRole("heading", { name: "Could not load Slack", level: 2 })).toBeVisible();
    await expect(main.getByRole("button", { name: /dismiss|close/i })).toHaveCount(0);
    await main.getByRole("button", { name: "Retry", exact: true }).click();
    await expect(page.getByRole("table", { name: "Slack tests" })).toBeVisible();
    expect(reads).toBe(2);
  });

  test("is an operator screen: a reviewer neither sees it in navigation nor reads it", async ({ page }) => {
    const reads = await open(page, reviewerAccess, () => connected);
    await expect(page.getByRole("link", { name: "Slack" })).toHaveCount(0);
    expect(reads()).toBe(0);
  });
});
