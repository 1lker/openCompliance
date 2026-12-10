import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { routeChecks } from "./support/checkRoutes";
import { connector, routeInventory } from "./support/connectorInventory";
import { googleLatestReply, googleStatusReply } from "./support/google-contract";
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

const workspaceId = "northwind";
const operator: WorkspaceAccess = { workspaceId, memberId: "priya-shah", role: "operator" };
const administratorOnly: WorkspaceAccess = {
  workspaceId,
  memberId: "ada-lovelace",
  role: "operator",
  presets: ["administrator"],
  capabilities: [
    { capability: "workspace_administration", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "legal_hold", reach: "workspace" },
  ],
};
const complianceManager: WorkspaceAccess = {
  workspaceId,
  memberId: "nina-cho",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
    { capability: "test_settings", reach: "workspace" },
    { capability: "privacy", reach: "workspace" },
  ],
};
const contributor: WorkspaceAccess = {
  workspaceId,
  memberId: "sam-patel",
  role: "operator",
  presets: ["contributor"],
  capabilities: [{ capability: "contribution", reach: "assigned_work" }],
};
const reviewer: WorkspaceAccess = { workspaceId, memberId: "marcus-lee", role: "reviewer" };
const tester: WorkspaceAccess = { workspaceId, memberId: "elena-garcia", role: "tester" };
const participant: WorkspaceAccess = { workspaceId, memberId: "tom-okafor", role: "participant" };

/** The two connectors whose sign-in finishes on a page the browser submits, so a refusal comes back as a redirect. */
const connections = [
  {
    name: "Slack",
    path: "/slack",
    param: "slackError",
    sessionEnded: "slack_session_ended",
    roleNotAllowed: "slack_role_not_allowed",
    connectAction: "Connect Slack",
  },
  {
    name: "Google Workspace",
    path: "/google-workspace",
    param: "consentError",
    sessionEnded: "google_session_ended",
    roleNotAllowed: "google_role_not_allowed",
    connectAction: "Connect Google Workspace",
  },
] as const;
type Connection = (typeof connections)[number];

/**
 * The session the page's `/api/session` answers with: no session is a 401, a posted access code signs in
 * `signsInAs` (an operator unless the test says otherwise) and a delete signs out.
 */
async function routeSession(
  page: Page,
  initial: WorkspaceAccess | undefined,
  { oidc, signsInAs = operator }: { oidc: boolean; signsInAs?: WorkspaceAccess },
) {
  let current = initial;
  await page.route("**/api/session", (route) => {
    const method = route.request().method();
    if (method === "POST" || method === "DELETE") {
      current = method === "POST" ? signsInAs : undefined;
      return route.fulfill({ status: 204 });
    }
    return current ? route.fulfill({ json: current }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: current ?? operator, checks: [] } }));
  await page.route("**/api/policy-acknowledgements*", (route) =>
    route.fulfill({ json: { access: participant, assignments: [], nextBefore: null } }));
  const emptyGroup = { total: 0, items: [], nextCursor: null };
  await page.route("**/api/my-work*", (route) =>
    route.fulfill({
      json: {
        access: current ?? operator,
        asOf: "2026-12-10T12:00:00Z",
        dueSoonDays: 7,
        asked: ["evidence_request", "remediation_task"],
        groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
      },
    }));
}

/** What an operator's connector screen reads, with the connector not connected yet. Returns the number of reads. */
async function routeConnectorScreen(page: Page, access: WorkspaceAccess) {
  let reads = 0;
  const count = (reply: unknown) => (route: Route) => {
    reads += 1;
    return route.fulfill({ json: reply });
  };
  await page.route("**/api/connectors/slack", count({
    configured: true,
    installMethod: "oauth",
    requiredScopes: ["users:read"],
    connection: null,
    latestRun: null,
    health: "not_configured",
    enterpriseInstallOffered: false,
  }));
  await page.route("**/api/connectors/google-workspace/**", count(googleLatestReply(null, "not_configured")));
  await page.route("**/api/connectors/google-workspace/status", count(googleStatusReply()));
  await routeInventory(page, access, () => [connector("google_workspace")]);
  return () => reads;
}

const returnedPath = (connection: Connection, reason: string) => `${connection.path}?${connection.param}=${reason}`;

/** Nothing a person reads names an HTTP status or the server's reason code. */
function expectNoCodes(text: string, ...codes: string[]) {
  expect(text).not.toMatch(/\b[1-5]\d\d\b/);
  for (const code of codes) expect(text).not.toContain(code);
}

for (const connection of connections) {
  test.describe(`${connection.name}: a completion the guard refused`, () => {
    test("tells a person who lands signed out what happened and what to do, on the sign-in screen", async ({ page }) => {
      await routeSession(page, undefined, { oidc: true });
      await page.goto(returnedPath(connection, connection.sessionEnded));
      await expect(page.getByRole("heading", { level: 1, name: /^Sign in to view/ })).toBeVisible();
      const notice = page.getByRole("main").getByRole("alert");
      await expect(notice).toHaveCount(1);
      const text = await notice.innerText();
      expect(text).toContain(connection.name);
      expectNoCodes(text, connection.sessionEnded, connection.param);
      // The ordinary sign-in screen says none of it.
      await page.goto(connection.path);
      await expect(page.getByRole("heading", { level: 1, name: /^Sign in to view/ })).toBeVisible();
      await expect(page.getByRole("main").getByRole("alert")).toHaveCount(0);
    });

    test("says only that audit access ended when it did, not to connect again", async ({ page }) => {
      await routeSession(page, undefined, { oidc: true });
      await page.route("**/api/session", (route) => route.fulfill({
        status: 401,
        json: {
          error: "access_ended",
          accessEnded: { engagementTitle: "FY2026 SOC 2 Type II", endedOn: "2027-03-31", reason: "ended", invitedByDisplayName: "Ilker Yoru" },
        },
      }));
      await page.goto(returnedPath(connection, connection.sessionEnded));
      await expect(page.getByRole("heading", { level: 1, name: /^Sign in to view/ })).toBeVisible();
      // One warning, as DESIGN.md 4.5 asks, and it is the one about the person's access.
      const notice = page.getByRole("main").getByRole("alert");
      await expect(notice).toHaveCount(1);
      await expect(notice).toContainText("Your access to FY2026 SOC 2 Type II has ended");
      await expect(page.getByRole("main")).not.toContainText("was not connected");
      await expect(page.getByRole("main")).not.toContainText(`connect ${connection.name} again`);
    });

    test("does not say it again once the person has signed in", async ({ page }) => {
      await page.clock.install();
      await routeSession(page, undefined, { oidc: false });
      const reads = await routeConnectorScreen(page, operator);
      await page.goto(returnedPath(connection, connection.sessionEnded));
      await expect(page.getByRole("main").getByRole("alert")).toHaveCount(1);
      await page.getByLabel("Access code").fill("one-time-code");
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await expect(page.getByRole("heading", { level: 1, name: connection.name, exact: true })).toBeVisible();
      await expect(page).toHaveURL(connection.path);
      await page.clock.fastForward(500);
      await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
      await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
      expect(reads()).toBeGreaterThan(0);
    });

    for (const [role, access, back] of [
      ["reviewer", reviewer, { name: "Go to My work", href: "/my-work" }],
      ["tester", tester, { name: "Go to My work", href: "/my-work" }],
      ["participant", participant, { name: "Go to My work", href: "/my-work" }],
      ["contributor", contributor, { name: "Go to My work", href: "/my-work" }],
      ["compliance manager", complianceManager, { name: "Go to Home", href: "/" }],
    ] as const) {
      test(`tells a ${role} why ${connection.name} was not connected, cleans the address, and links to their start screen`, async ({ page }) => {
        await page.clock.install();
        await routeSession(page, access, { oidc: true });
        const reads = await routeConnectorScreen(page, access);
        await page.goto(returnedPath(connection, connection.roleNotAllowed));
        const main = page.getByRole("main");
        // The denied state is the page's one warning banner (DESIGN.md 4.5), not an "unavailable" empty state.
        const denied = main.getByRole("alert").filter({ hasText: connection.name });
        await expect(denied).toHaveCount(1);
        await expect(denied.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
        await expect(denied).toContainText(connection.name);
        const text = await denied.innerText();
        expect(text).not.toMatch(/\boperator\b/i);
        expectNoCodes(text, connection.roleNotAllowed, connection.param);
        const link = denied.getByRole("link", { name: back.name, exact: true });
        await expect(link).toHaveAttribute("href", back.href);
        // The reason is cleaned from the address, and the member stays on the connector's own address.
        await expect(page).toHaveURL(connection.path);
        // The explanation outlasts the cleaned address.
        await page.clock.fastForward(500);
        await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
        await expect(denied).toContainText(connection.name);
        expect(reads()).toBe(0);
      });
    }

    test("drops the refusal banner for an internal member without workspace administration after leaving the view", async ({ page }) => {
      await routeSession(page, contributor, { oidc: true });
      const reads = await routeConnectorScreen(page, contributor);
      await page.goto(returnedPath(connection, connection.roleNotAllowed));
      const main = page.getByRole("main");
      const denied = main.getByRole("alert").filter({ hasText: connection.name });
      await expect(denied).toHaveCount(1);
      await expect(page).toHaveURL(connection.path);
      await denied.getByRole("link", { name: "Go to My work", exact: true }).click();
      await expect(page).toHaveURL("/my-work");
      await expect(page.getByRole("heading", { level: 1, name: "My work", exact: true })).toBeVisible();
      // Returning in-app without a refusal parameter shows the ordinary unavailable view, not the past refusal.
      await page.goBack();
      await expect(page).toHaveURL(connection.path);
      await expect(main.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
      await expect(main.getByRole("alert")).not.toContainText(connection.name);
      expect(reads()).toBe(0);
    });

    test("lets an administrator-only internal member reach the screen and reports the refusal as a toast", async ({ page }) => {
      await routeSession(page, administratorOnly, { oidc: true });
      const reads = await routeConnectorScreen(page, administratorOnly);
      await page.goto(returnedPath(connection, connection.roleNotAllowed));
      await expect(page).toHaveURL(connection.path);
      await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
      await expect(page.getByRole("button", { name: connection.connectAction, exact: true }).first()).toBeVisible();
      await expectOneToastOnly(page);
      const text = (await notifications(page).innerText()).trim();
      expect(text).toContain(connection.name);
      expect(text).not.toMatch(/\boperator\b/i);
      expectNoCodes(text, connection.roleNotAllowed, connection.param);
      await dismissToasts(page);
      expect(reads()).toBeGreaterThan(0);
    });

    test("heads a participant's page with the connector they were turned away from, and marks none of their own views", { tag: "@narrow" }, async ({ page }) => {
      await routeSession(page, participant, { oidc: true });
      await routeConnectorScreen(page, participant);
      await page.goto(returnedPath(connection, connection.roleNotAllowed));
      await expect(page.getByRole("heading", { level: 1, name: connection.name, exact: true })).toBeVisible();
      await expect(page.getByRole("heading", { level: 1, name: "Assigned policies", exact: true })).toHaveCount(0);
      // Below 1024 px the rail is in the drawer.
      const toggle = page.getByRole("button", { name: "Open navigation", exact: true });
      if (await toggle.isVisible()) await toggle.click();
      await expect(page.getByRole("link", { name: "Assigned policies", exact: true })).not.toHaveAttribute("aria-current", "page");
      await expect(page.getByRole("link", { name: "My work", exact: true })).not.toHaveAttribute("aria-current", "page");
    });

    test("does not carry a refusal into the next session on the same address", { tag: "@narrow" }, async ({ page }) => {
      await routeSession(page, reviewer, { oidc: false, signsInAs: reviewer });
      await routeConnectorScreen(page, reviewer);
      await page.goto(returnedPath(connection, connection.roleNotAllowed));
      const main = page.getByRole("main");
      await expect(main).toContainText(`${connection.name} was not connected`);
      await expect(page).toHaveURL(connection.path);
      const navigation = page.getByRole("button", { name: "Open navigation", exact: true });
      const nav = (await navigation.isVisible())
        ? (await navigation.click(), page.getByRole("dialog", { name: "Navigation", exact: true }))
        : page.getByRole("navigation", { name: "Workspace navigation", exact: true });
      await nav.getByRole("button", { name: "Reviewer", exact: true }).click();
      await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
      await expect(page.getByRole("heading", { level: 1, name: /^Sign in to view/ })).toBeVisible();
      await page.getByLabel("Access code").fill("one-time-code");
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      // Whoever signs in next reads the view as any member of the role does, not a refusal they never met.
      await expect(main.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
      await expect(main).not.toContainText("was not connected");
    });

    for (const key of ["__proto__", "toString", "constructor"]) {
      test(`reads ${key} as an unknown reason and shows the generic one`, async ({ page }) => {
        await routeSession(page, operator, { oidc: true });
        await routeConnectorScreen(page, operator);
        const toastAt = async (path: string) => {
          await page.goto(path);
          await expect(page).toHaveURL(connection.path);
          await expectOneToastOnly(page);
          const text = (await notifications(page).innerText()).trim();
          await dismissToasts(page);
          return text;
        };
        const generic = await toastAt(returnedPath(connection, "unnamed_reason"));
        expect(generic).not.toBe("");
        expect(await toastAt(returnedPath(connection, key))).toBe(generic);
        await expect(page.getByRole("button", { name: connection.connectAction, exact: true }).first()).toBeVisible();
      });
    }
  });
}
