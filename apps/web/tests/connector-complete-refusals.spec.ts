import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { routeChecks } from "./support/checkRoutes";
import { connector, routeInventory } from "./support/connectorInventory";
import { googleLatestReply, googleStatusReply } from "./support/google-contract";
import { dismissToasts, expectOneToastOnly, notifications } from "./support/toast";

const workspaceId = "northwind";
const operator: WorkspaceAccess = { workspaceId, memberId: "priya-shah", role: "operator" };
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
    connectAction: "Start collection",
  },
] as const;
type Connection = (typeof connections)[number];

/** The session the page's `/api/session` answers with: no session is a 401, and a posted access code signs in an operator. */
async function routeSession(page: Page, initial: WorkspaceAccess | undefined, { oidc }: { oidc: boolean }) {
  let current = initial;
  await page.route("**/api/session", (route) => {
    if (route.request().method() === "POST") {
      current = operator;
      return route.fulfill({ status: 204 });
    }
    return current ? route.fulfill({ json: current }) : route.fulfill({ status: 401, json: { error: "sign_in_required" } });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc } }));
  await routeChecks(page, (route) => route.fulfill({ json: { access: current ?? operator, checks: [] } }));
  await page.route("**/api/policy-acknowledgements*", (route) =>
    route.fulfill({ json: { access: participant, assignments: [], nextBefore: null } }));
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
  await page.route("**/api/connectors/google-workspace/latest", count(googleLatestReply(null, "not_configured")));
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

    test("does not say it again once the person has signed in", async ({ page }) => {
      await routeSession(page, undefined, { oidc: false });
      const reads = await routeConnectorScreen(page, operator);
      await page.goto(returnedPath(connection, connection.sessionEnded));
      await expect(page.getByRole("main").getByRole("alert")).toHaveCount(1);
      await page.getByLabel("Access code").fill("one-time-code");
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await expect(page.getByRole("button", { name: connection.connectAction, exact: true }).first()).toBeVisible();
      await expect(page).toHaveURL(connection.path);
      await page.waitForTimeout(500);
      await expect(notifications(page).getByRole("button", { name: "Dismiss notification" })).toHaveCount(0);
      expect(reads()).toBeGreaterThan(0);
    });

    for (const [role, access] of [["reviewer", reviewer], ["tester", tester], ["participant", participant]] as const) {
      test(`tells a ${role} that only an operator can connect it, and who to ask`, async ({ page }) => {
        await routeSession(page, access, { oidc: true });
        const reads = await routeConnectorScreen(page, access);
        await page.goto(returnedPath(connection, connection.roleNotAllowed));
        await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
        const main = page.getByRole("main");
        await expect(main).toContainText(connection.name);
        const text = await main.innerText();
        expect(text).toMatch(/ask an operator/i);
        expectNoCodes(text, connection.roleNotAllowed, connection.param);
        // The reason is cleaned from the address, and the member stays on the connector's own address.
        await expect(page).toHaveURL(connection.path);
        // The explanation outlasts the cleaned address.
        await page.waitForTimeout(500);
        await expect(main).toContainText(connection.name);
        expect(reads()).toBe(0);
      });
    }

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
