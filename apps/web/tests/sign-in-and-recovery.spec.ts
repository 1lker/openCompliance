import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { SlackConnection } from "../src/slack-connection/transport";

const workspaceId = "approval-example";
const operator = { workspaceId, memberId: "example-operator", role: "operator" } as const satisfies WorkspaceAccess;
const participant = { workspaceId, memberId: "example-participant", role: "participant" } as const satisfies WorkspaceAccess;
/** An operator of a workspace that is not the example, whose connector screens show the server's own state. */
const ownOperator = {
  workspaceId: "acme",
  memberId: "priya",
  role: "operator",
  displayName: "Priya Shah",
} as const satisfies WorkspaceAccess;
const roster = {
  workspaceId,
  members: [
    { memberId: operator.memberId, displayName: "Priya Shah", role: "operator" },
    { memberId: participant.memberId, displayName: "Marco Alvarez", role: "participant" },
  ],
};
const slackNotConfigured: SlackConnection = {
  configured: false,
  installMethod: null,
  requiredScopes: ["users:read"],
  connection: null,
  latestRun: null,
  health: "not_configured",
  enterpriseInstallOffered: false,
};

/** Answers every read with 404 unless a test routes it, and the session with `access` (signed out without one). */
async function routeWorkspace(page: Page, access?: WorkspaceAccess) {
  const session = { access, reads: 0 };
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ json: roster }));
  await page.route("**/api/session", (route) => {
    session.reads += 1;
    return route.fulfill(session.access ? { json: session.access } : { status: 401, json: { error: "sign_in_required" } });
  });
  return session;
}
const retryButton = (page: Page) => page.getByRole("main").getByRole("button", { name: "Retry", exact: true });
const workspaceNavigation = (page: Page) => page.getByRole("navigation", { name: "Workspace navigation", exact: true });

test.describe("every protected route signs in the same way", () => {
  test("a signed-out visit to the GitHub connection gets the sign-in screen and reads nothing of GitHub", { tag: "@narrow" }, async ({ page }) => {
    await routeWorkspace(page);
    const githubReads: string[] = [];
    await page.route("**/api/connectors/github**", (route) => {
      githubReads.push(route.request().url());
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    });

    await page.goto("/github");
    await expect(page.getByLabel(/^Sign-in link or code/i)).toBeVisible();
    await expect(page.getByRole("region", { name: "Example workspace" })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toHaveCount(0);
    const signInHeading = await page.getByRole("heading", { level: 1 }).innerText();
    await expect(page).toHaveTitle(`${signInHeading} · Open Compliance`);
    expect(githubReads).toEqual([]);
  });

  test("entering a role from sign-in lands on a deep link or the role's start screen without detour", async ({ page }) => {
    const session = await routeWorkspace(page);
    let nextAccess: WorkspaceAccess = operator;
    await page.route("**/api/example/session", (route) => {
      session.access = nextAccess;
      return route.fulfill({ status: 204 });
    });

    // Deep link keeps the requested path and query parameters.
    await page.goto("/controls?control=access-review");
    await page.getByRole("region", { name: "Example workspace" }).getByRole("button", { name: /Priya Shah\s+Operator/ }).click();
    await expect(workspaceNavigation(page)).toBeVisible();
    await expect(page).toHaveURL(/\/controls\?control=access-review$/);

    // Home sign-in opens an external role's start screen.
    session.access = undefined;
    nextAccess = participant;
    await page.goto("/");
    const participantLanded = page.waitForURL(/\/my-work$/);
    await page.getByRole("region", { name: "Example workspace" }).getByRole("button", { name: /Marco Alvarez\s+Participant/ }).click();
    await participantLanded;

    // Operator chosen on home sign-in loads Home directly at /, never by way of /overview.
    session.access = undefined;
    nextAccess = operator;
    await page.goto("/");
    const loads: string[] = [];
    page.on("request", (request) => {
      if (request.isNavigationRequest() && request.frame() === page.mainFrame()) loads.push(new URL(request.url()).pathname);
    });
    await page.getByRole("region", { name: "Example workspace" }).getByRole("button", { name: /Priya Shah\s+Operator/ }).click();
    await expect(workspaceNavigation(page)).toBeVisible();
    await expect(page).toHaveURL(/\/$/);
    expect(loads).toEqual(["/"]);
  });

  test("a participant opening any staff view by URL gets the one denied banner with the way back", async ({ page }) => {
    await routeWorkspace(page, participant);
    for (const path of ["/aws", "/azure", "/google-workspace", "/github", "/controls", "/settings/members", "/connectors"]) {
      await page.goto(path);
      const denied = page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) });
      await expect(denied).toBeVisible();
      await expect(denied.getByRole("link")).toHaveAttribute("href", "/my-work");
      await expect(page).toHaveURL(path);
    }
  });
});

test.describe("screens recover from a dropped connection or a server error", () => {

  test("a failed read shows its banner at once, and Retry reads again in place", async ({ page }) => {
    await routeWorkspace(page, ownOperator);
    let reads = 0;
    let failing = true;
    await page.route("**/api/connectors/slack", (route) => {
      reads += 1;
      return failing
        ? route.fulfill({ status: 500, json: { error: "internal" } })
        : route.fulfill({ json: slackNotConfigured });
    });

    await page.goto("/slack");
    const failure = page.getByRole("main").getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
    await expect(failure).toBeVisible();
    await expect(retryButton(page)).toBeVisible();
    expect(reads).toBe(1);

    failing = false;
    await retryButton(page).click();
    await expect(page.getByRole("group", { name: "Slack" })).toBeVisible();
    await expect(failure).toHaveCount(0);
    expect(reads).toBe(2);
  });
});

test("an invitation link fills in its code, leaves the address bar at once and signs in on one press", async ({ page }) => {
  const code = "0f".repeat(32);
  const session = await routeWorkspace(page);
  const posted: unknown[] = [];
  await page.route("**/api/session", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    posted.push(route.request().postDataJSON());
    session.access = operator;
    return route.fulfill({ status: 204 });
  });

  await page.goto(`/#code=${code}`);
  const codeSection = page.getByRole("region", { name: "Sign in with a link" });
  await expect(codeSection.getByLabel(/^Sign-in link or code/i)).toHaveValue(code);
  await expect.poll(() => new URL(page.url()).hash).toBe("");
  expect(posted).toEqual([]);

  await codeSection.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect.poll(() => posted).toEqual([{ code }]);
});

test("a pasted sign-in link signs in with the code it carries", async ({ page }) => {
  const code = "a1".repeat(32);
  const session = await routeWorkspace(page);
  const posted: unknown[] = [];
  await page.route("**/api/session", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    posted.push(route.request().postDataJSON());
    session.access = operator;
    return route.fulfill({ status: 204 });
  });

  await page.goto("/");
  const codeSection = page.getByRole("region", { name: "Sign in with a link" });
  await codeSection.getByLabel(/^Sign-in link or code/i).fill(`https://compliance.example.test/#code=${code}`);
  await codeSection.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect.poll(() => posted).toEqual([{ code }]);
});

test.describe("first administrator setup", () => {
  const setupCode = "5e".repeat(32);
  const invitationCode = "7a".repeat(32);

  test("the setup link creates the first administrator and signs them in", async ({ page }) => {
    const session = await routeWorkspace(page);
    await page.route("**/api/setup", (route) => {
      if (route.request().method() === "GET") return route.fulfill({ json: { needed: true } });
      return route.fallback();
    });
    const created: unknown[] = [];
    await page.route("**/api/setup", (route) => {
      if (route.request().method() !== "POST") return route.fallback();
      created.push(route.request().postDataJSON());
      return route.fulfill({
        json: { signInMethod: "accessCode", invitationCode, expiresAt: "2026-12-21T10:00:00Z" },
      });
    });
    const posted: unknown[] = [];
    await page.route("**/api/session", (route) => {
      if (route.request().method() !== "POST") return route.fallback();
      posted.push(route.request().postDataJSON());
      session.access = operator;
      return route.fulfill({ status: 204 });
    });

    await page.goto(`/#setup=${setupCode}`);
    await expect(page.getByRole("heading", { level: 1, name: "Set up Open Compliance" })).toBeVisible();
    await expect.poll(() => new URL(page.url()).hash).toBe("");
    await page.getByRole("textbox", { name: "Workspace name" }).fill("Acme");
    await page.getByLabel(/^Your name/i).fill("Ada Admin");
    await page.getByLabel(/^Work email/i).fill("ada@example.com");
    await page.getByRole("button", { name: "Create administrator" }).click();

    await expect.poll(() => created).toEqual([
      { setupCode, workspaceName: "Acme", displayName: "Ada Admin", contactEmail: "ada@example.com" },
    ]);
    await expect.poll(() => posted).toEqual([{ code: invitationCode }]);
    await expect(page.getByRole("heading", { level: 1, name: "Set up Open Compliance" })).toHaveCount(0);
  });

  test("without the setup link the page says where to find it, and offers no sign-in", async ({ page }) => {
    await routeWorkspace(page);
    await page.route("**/api/setup", (route) => route.fulfill({ json: { needed: true } }));

    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Set up Open Compliance" })).toBeVisible();
    await expect(page.getByLabel(/^Your name/i)).toHaveCount(0);
    await expect(page.getByRole("region", { name: "Sign in with a link" })).toHaveCount(0);
  });
});
