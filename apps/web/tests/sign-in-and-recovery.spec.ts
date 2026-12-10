import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { SlackConnection } from "../src/slack-connection/transport";

const workspaceId = "approval-example";
const operator = { workspaceId, memberId: "example-operator", role: "operator" } as const satisfies WorkspaceAccess;
const participant = { workspaceId, memberId: "example-participant", role: "participant" } as const satisfies WorkspaceAccess;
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

const routeFailure = (page: Page) => page.getByRole("alert").filter({
  has: page.getByRole("heading", { level: 2, name: "Could not load this view" }),
});
const retryButton = (page: Page) => page.getByRole("main").getByRole("button", { name: "Retry", exact: true });
const refusal = (page: Page) => page.getByRole("alert").filter({
  has: page.getByRole("heading", { level: 2, name: "View unavailable" }),
});
const workspaceNavigation = (page: Page) => page.getByRole("navigation", { name: "Workspace navigation", exact: true });

test.describe("every protected route signs in the same way", () => {
  test("a signed-out visit to the GitHub connection gets the sign-in screen and reads nothing of GitHub", async ({ page }) => {
    await routeWorkspace(page);
    const githubReads: string[] = [];
    await page.route("**/api/connectors/github**", (route) => {
      githubReads.push(route.request().url());
      return route.fulfill({ status: 401, json: { error: "sign_in_required" } });
    });

    await page.goto("/github");
    await expect(page.getByLabel("Access code")).toBeVisible();
    await expect(page.getByRole("region", { name: "Example workspace" })).toBeVisible();
    await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toHaveCount(0);
    expect(githubReads).toEqual([]);
  });

  test("entering a role from a deep link's sign-in lands on the address asked for", async ({ page }) => {
    const session = await routeWorkspace(page);
    await page.route("**/api/example/session", (route) => {
      session.access = operator;
      return route.fulfill({ status: 204 });
    });

    await page.goto("/controls?control=access-review");
    await page.getByRole("region", { name: "Example workspace" }).getByRole("button", { name: /Priya Shah · Operator/ }).click();
    await expect(page.getByRole("navigation", { name: "Workspace navigation", exact: true })).toBeVisible();
    await expect(page).toHaveURL(/\/controls\?control=access-review$/);
  });

  test("entering a role from the home sign-in still opens the role's start screen", async ({ page }) => {
    const session = await routeWorkspace(page);
    await page.route("**/api/example/session", (route) => {
      session.access = participant;
      return route.fulfill({ status: 204 });
    });

    await page.goto("/");
    const landed = page.waitForURL(/\/my-work$/);
    await page.getByRole("region", { name: "Example workspace" }).getByRole("button", { name: /Marco Alvarez · Participant/ }).click();
    await landed;
  });

  test("an Operator chosen on the home sign-in loads Home at its own address, never by way of another", async ({ page }) => {
    const session = await routeWorkspace(page);
    await page.route("**/api/example/session", (route) => {
      session.access = operator;
      return route.fulfill({ status: 204 });
    });

    await page.goto("/");
    const loads: string[] = [];
    page.on("request", (request) => {
      if (request.isNavigationRequest() && request.frame() === page.mainFrame()) loads.push(new URL(request.url()).pathname);
    });
    await page.getByRole("region", { name: "Example workspace" }).getByRole("button", { name: /Priya Shah · Operator/ }).click();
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

  test("an unknown address and an unknown view both show Page not found at their own address", async ({ page }) => {
    await routeWorkspace(page, operator);
    for (const path of ["/does-not-exist", "/?view=unknown-view"]) {
      await page.goto(path);
      await expect(page.getByRole("heading", { level: 1, name: "Page not found", exact: true })).toBeVisible();
      expect(`${new URL(page.url()).pathname}${new URL(page.url()).search}`).toBe(path);
      await expect(page).toHaveTitle(/^Page not found · /);
    }
  });

  test("each screen and the sign-in name the browser tab after themselves", async ({ page }) => {
    const session = await routeWorkspace(page);
    await page.goto("/controls");
    const signInHeading = await page.getByRole("heading", { level: 1 }).innerText();
    await expect(page).toHaveTitle(new RegExp(`^${signInHeading} · `));

    session.access = operator;
    const titles = new Set<string>();
    for (const path of ["/controls", "/settings/members", "/settings/activity"]) {
      await page.goto(path);
      const heading = await page.getByRole("heading", { level: 1 }).innerText();
      await expect(page).toHaveTitle(new RegExp(`^${heading} · `));
      titles.add(await page.title());
    }
    expect(titles.size).toBe(3);
  });
});

test.describe("a read the server refuses mid-session keeps the session", () => {
  for (const [path, read] of [["/", "/api/overview"], ["/github", "/api/connectors/github"]] as const) {
    test(`a refusal on ${path} keeps the navigation and Sign out, keeps the address and asks the session again`, async ({ page }) => {
      const session = await routeWorkspace(page, operator);
      await page.route(`**${read}`, (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

      await page.goto(path);
      await expect(refusal(page)).toBeVisible();
      await expect(workspaceNavigation(page)).toBeVisible();
      await workspaceNavigation(page).getByRole("button", { name: /Priya Shah/ }).click();
      await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeVisible();
      await page.keyboard.press("Escape");
      expect(new URL(page.url()).pathname).toBe(path);
      await expect.poll(() => session.reads).toBe(2);
    });
  }

  test("a refused start screen offers no way back to itself, and any other refused view links to the start screen", async ({ page }) => {
    const session = await routeWorkspace(page, operator);
    const refuse = (route: Route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    await page.route("**/api/overview", refuse);
    await page.route("**/api/connectors/github", refuse);
    await page.route(/\/api\/my-work(?:\?|$)/, refuse);

    await page.goto("/");
    await expect(refusal(page)).toBeVisible();
    await expect(refusal(page).getByRole("link")).toHaveCount(0);

    await page.goto("/github");
    await expect(refusal(page).getByRole("link")).toHaveAttribute("href", "/");

    session.access = participant;
    await page.goto("/my-work");
    await expect(refusal(page)).toBeVisible();
    await expect(refusal(page).getByRole("link")).toHaveCount(0);
  });

  for (const ending of ["signs out", "finds the session ended"] as const) {
    test(`a member refused who ${ending} and signs in again with an access code gets the screen on the same address`, async ({ page }) => {
      const session = await routeWorkspace(page, operator);
      let refusing = true;
      await page.route("**/api/connectors/github", (route) => {
        if (!refusing) return route.fulfill({ json: { workspaceId, memberId: operator.memberId, configured: false } });
        if (ending === "finds the session ended") session.access = undefined;
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      });
      await page.route("**/api/session", (route) => {
        const method = route.request().method();
        if (method === "GET") return route.fallback();
        session.access = method === "POST" ? operator : undefined;
        return route.fulfill({ status: 204 });
      });

      await page.goto("/github");
      if (ending === "signs out") {
        await expect(refusal(page)).toBeVisible();
        await workspaceNavigation(page).getByRole("button", { name: /Priya Shah/ }).click();
        await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
      }
      await expect(page.getByLabel("Access code")).toBeVisible();

      refusing = false;
      await page.getByLabel("Access code").fill("one-time-code-for-priya");
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await expect(page.getByRole("group", { name: "GitHub connection" })).toBeVisible();
      await expect(refusal(page)).toHaveCount(0);
      await expect(page).toHaveURL(/\/github$/);
    });
  }

  for (const connector of ["slack", "aws", "okta", "google-cloud", "jumpcloud"]) {
    test(`a refused ${connector} read shows the one refusal and nothing to retry`, async ({ page }) => {
      await routeWorkspace(page, operator);
      let reads = 0;
      await page.route(new RegExp(`/api/connectors/${connector}(?:\\?|$)`), (route) => {
        reads += 1;
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      });

      await page.goto(`/${connector}`);
      await expect(refusal(page)).toBeVisible();
      await expect(workspaceNavigation(page)).toBeVisible();
      await expect(retryButton(page)).toHaveCount(0);
      expect(reads).toBe(1);
    });
  }
});

test.describe("screens recover from a dropped connection or a server error", () => {
  test("a screen whose code failed to load comes back with Retry once the connection returns", async ({ page }) => {
    await routeWorkspace(page, operator);
    let offline = true;
    let chunkReads = 0;
    await page.route(/\/assets\/MembersScreen-[^/]*\.js$/, (route) => {
      chunkReads += 1;
      return offline ? route.abort("internetdisconnected") : route.fallback();
    });

    await page.goto("/members");
    await expect(routeFailure(page)).toBeVisible();

    offline = false;
    await retryButton(page).click();
    await expect(routeFailure(page)).toHaveCount(0);
    await expect.poll(() => chunkReads).toBeGreaterThan(1);
    await expect(page.getByRole("heading", { level: 1, name: "Members" })).toBeVisible();
  });

  test("a failed read shows its banner at once, and Retry reads again in place", async ({ page }) => {
    await routeWorkspace(page, operator);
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

  test("a read a gateway could not answer is read once more before its banner shows", async ({ page }) => {
    await routeWorkspace(page, operator);
    let reads = 0;
    await page.route("**/api/connectors/slack", (route) => {
      reads += 1;
      return route.fulfill({ status: 503, json: { error: "unavailable" } });
    });

    await page.goto("/slack");
    await expect(retryButton(page)).toBeVisible();
    expect(reads).toBe(2);
  });

  test("a read whose connection dropped is read once more, and the screen shows with no banner", async ({ page }) => {
    await routeWorkspace(page, operator);
    let reads = 0;
    await page.route("**/api/connectors/slack", (route) => {
      reads += 1;
      return reads === 1 ? route.abort("connectionreset") : route.fulfill({ json: slackNotConfigured });
    });

    await page.goto("/slack");
    await expect(page.getByRole("group", { name: "Slack" })).toBeVisible();
    await expect(retryButton(page)).toHaveCount(0);
    expect(reads).toBe(2);
  });

  test("a cold visit to the GitHub connection reads the session once", async ({ page }) => {
    const session = await routeWorkspace(page, operator);
    await page.route("**/api/connectors/github", (route) => route.fulfill({
      json: { workspaceId, memberId: operator.memberId, configured: false },
    }));

    await page.goto("/github");
    await expect(page.getByRole("group", { name: "GitHub connection" })).toBeVisible();
    expect(session.reads).toBe(1);
  });
});

test.describe("the desktop rail", { tag: "@webkit" }, () => {
  test("stays collapsed across a reload once collapsed on this device", async ({ page }) => {
    test.skip((page.viewportSize()?.width ?? 1440) < 1024, "The rail collapses only on a desktop-width screen.");
    await routeWorkspace(page, operator);
    await page.goto("/controls");
    const nav = page.getByRole("navigation", { name: "Workspace navigation", exact: true });
    await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();

    await page.reload();
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
    await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toHaveCount(0);

    await nav.getByRole("button", { name: "Expand sidebar", exact: true }).click();
    await page.reload();
    await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();
  });

  test("stays collapsed after the window narrows past the rail and widens again", async ({ page }) => {
    const desktop = page.viewportSize();
    test.skip((desktop?.width ?? 1440) < 1024, "The rail collapses only on a desktop-width screen.");
    await routeWorkspace(page, operator);
    await page.goto("/controls");
    const nav = workspaceNavigation(page);
    await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();

    await page.setViewportSize({ width: 768, height: desktop!.height });
    await expect(page.getByRole("button", { name: "Expand sidebar", exact: true })).toHaveCount(0);
    await page.setViewportSize(desktop!);
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();

    await page.reload();
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
  });
});
