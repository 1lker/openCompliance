import { expect, test, type Page, type Route } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { SlackConnection } from "../src/slack-connection/transport";
import { formatRetryWait, parseRetryAfterSeconds } from "../src/workspace-session/signInError";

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
    await expect(page.getByLabel("Sign-in link or code")).toBeVisible();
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
      const session = await routeWorkspace(page, ownOperator);
      let refusing = true;
      await page.route("**/api/connectors/github", (route) => {
        if (!refusing) {
          return route.fulfill({ json: { workspaceId: ownOperator.workspaceId, memberId: ownOperator.memberId, configured: false } });
        }
        if (ending === "finds the session ended") session.access = undefined;
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      });
      await page.route("**/api/session", (route) => {
        const method = route.request().method();
        if (method === "GET") return route.fallback();
        session.access = method === "POST" ? ownOperator : undefined;
        return route.fulfill({ status: 204 });
      });

      await page.goto("/github");
      if (ending === "signs out") {
        await expect(refusal(page)).toBeVisible();
        await workspaceNavigation(page).getByRole("button", { name: /Priya Shah/ }).click();
        await page.getByRole("menuitem", { name: "Sign out", exact: true }).click();
      }
      await expect(page.getByLabel("Sign-in link or code")).toBeVisible();

      refusing = false;
      await page.getByLabel("Sign-in link or code").fill("one-time-code-for-priya");
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await expect(page.getByRole("group", { name: "GitHub" })).toBeVisible();
      await expect(refusal(page)).toHaveCount(0);
      await expect(page).toHaveURL(/\/github$/);
    });
  }

  test("refused connector reads show the one refusal and nothing to retry", async ({ page }) => {
    await routeWorkspace(page, operator);
    for (const connector of ["slack", "aws", "okta", "google-cloud", "jumpcloud"]) {
      let reads = 0;
      const pattern = new RegExp(`/api/connectors/${connector}(?:\\?|$)`);
      await page.route(pattern, (route) => {
        reads += 1;
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      });

      await page.goto(`/${connector}`);
      await expect(refusal(page)).toBeVisible();
      await expect(workspaceNavigation(page)).toBeVisible();
      await expect(retryButton(page)).toHaveCount(0);
      expect(reads, connector).toBe(1);
      await page.unroute(pattern);
    }
  });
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
    await routeWorkspace(page, ownOperator);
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
    const session = await routeWorkspace(page, ownOperator);
    await page.route("**/api/connectors/github", (route) => route.fulfill({
      json: { workspaceId: ownOperator.workspaceId, memberId: ownOperator.memberId, configured: false },
    }));

    await page.goto("/github");
    await expect(page.getByRole("group", { name: "GitHub" })).toBeVisible();
    await expect(page).toHaveTitle("GitHub · Open Compliance");
    expect(session.reads).toBe(1);
  });
});

test.describe("the desktop rail", { tag: "@webkit" }, () => {
  test("stays collapsed across narrow-widen resizes and reloads once collapsed on this device", async ({ page }) => {
    const desktop = page.viewportSize();
    test.skip((desktop?.width ?? 1440) < 1024, "The rail collapses only on a desktop-width screen.");
    await routeWorkspace(page, operator);
    await page.goto("/controls");
    await expect(page).toHaveTitle("Controls · Open Compliance");
    const nav = workspaceNavigation(page);
    await nav.getByRole("button", { name: "Collapse sidebar", exact: true }).click();
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();

    // Narrowing past the rail breakpoint and widening again keeps the collapsed preference intact.
    await page.setViewportSize({ width: 768, height: desktop!.height });
    await expect(page.getByRole("button", { name: "Expand sidebar", exact: true })).toHaveCount(0);
    await page.setViewportSize(desktop!);
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();

    await page.reload();
    await expect(nav.getByRole("button", { name: "Expand sidebar", exact: true })).toBeVisible();
    await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toHaveCount(0);

    await nav.getByRole("button", { name: "Expand sidebar", exact: true }).click();
    await page.reload();
    await expect(nav.getByRole("button", { name: "Collapse sidebar", exact: true })).toBeVisible();
  });
});

test.describe("throttled sign-in", () => {
  for (const screen of [
    { label: "workspace sign-in", path: "/", heading: "Sign in to Open Compliance", retryAfter: "900", expectedWait: /\b15 minutes\b/i },
    { label: "evidence sign-in", path: "/evidence", heading: "Sign in to view evidence", retryAfter: "45", expectedWait: /\b45 seconds\b/i },
  ] as const) {
    test(`${screen.label} shows a 429 wait using Retry-After without the empty-code prompt and allows signing in once cleared`, async ({ page }) => {
      const session = await routeWorkspace(page);
      let throttled = true;
      await page.route("**/api/overview", (route) => route.fulfill({
        json: {
          access: operator,
          total: 0,
          passed: 0,
          failed: 0,
          insufficientEvidence: 0,
          repositoryCount: 0,
          tenantCount: 0,
          latestCheckedAt: null,
          recentChecks: [],
        },
      }));
      await page.route(/\/api\/check-summaries(?:\?|$)/, (route) => route.fulfill({
        json: { access: operator, checks: [], nextCursor: null },
      }));
      await page.route("**/api/session", (route) => {
        if (route.request().method() !== "POST") return route.fallback();
        if (throttled) {
          return route.fulfill({
            status: 429,
            headers: { "Retry-After": screen.retryAfter },
            json: { error: "rate_limited" },
          });
        }
        session.access = operator;
        return route.fulfill({ status: 204 });
      });

      await page.goto(screen.path);
      await expect(page.getByRole("heading", { level: 1, name: screen.heading })).toBeVisible();

      const codeSection = page.getByRole("region", { name: "Sign in with a link" });
      const codeInput = codeSection.getByLabel("Sign-in link or code");
      const signInButton = codeSection.getByRole("button", { name: "Sign in", exact: true });
      await expect(signInButton).toHaveAttribute("aria-describedby", /.+/);
      const rawBlockedId = (await signInButton.getAttribute("aria-describedby"))?.split(/\s+/)[0];
      if (!rawBlockedId) throw new Error("Expected disabled Sign in button to reference its blocked reason");
      const blockedId: string = rawBlockedId;
      const blockedReason = codeSection.locator(`[id="${blockedId}"]`);
      const waitNotice = codeSection.getByRole("status").filter({ hasText: /\S/ }).and(codeSection.locator(`:not([id="${blockedId}"])`));
      await expect(blockedReason).toBeVisible();

      await codeInput.fill("repeated-wrong-code");
      await signInButton.click();

      await expect(waitNotice).toBeVisible();
      await expect(waitNotice).toContainText(screen.expectedWait);
      await expect(waitNotice).not.toContainText(/could not sign in|invalid or expired/i);
      await expect(waitNotice).not.toContainText(/NaN|\d{4}-\d{2}-\d{2}T/);
      await expect(codeSection.getByRole("alert")).toHaveCount(0);
      await expect(blockedReason).toHaveCount(0);
      await expect(signInButton).not.toHaveAttribute("aria-describedby", /.+/);
      await expect(codeInput).toHaveValue("");

      throttled = false;
      await codeInput.fill("valid-code-after-window");
      await signInButton.click();
      await expect(workspaceNavigation(page)).toBeVisible();
      await expect(codeInput).toHaveCount(0);
    });
  }

  test("handles HTTP-date, rounded durations, invalid or missing Retry-After fallbacks, and non-429 responses", async ({ page }) => {
    await routeWorkspace(page);
    type MockSignInResponse = { status: number; headers?: Record<string, string>; body: { error: string } };
    const responses: Array<() => MockSignInResponse> = [
      () => ({
        status: 429,
        headers: {
          Date: "Wed, 09 Dec 2026 20:00:00 GMT",
          "Retry-After": "Wed, 09 Dec 2026 20:12:00 GMT",
        },
        body: { error: "rate_limited" },
      }),
      () => ({
        status: 429,
        headers: { "Retry-After": new Date(Date.now() + 10 * 60_000 - 5_000).toUTCString() },
        body: { error: "rate_limited" },
      }),
      () => ({
        status: 429,
        headers: { "Retry-After": "1795" },
        body: { error: "rate_limited" },
      }),
      () => ({
        status: 429,
        headers: { "Retry-After": "5400" },
        body: { error: "rate_limited" },
      }),
      () => ({ status: 429, body: { error: "rate_limited" } }),
      () => ({ status: 429, headers: { "Retry-After": "0" }, body: { error: "rate_limited" } }),
      () => ({ status: 429, headers: { "Retry-After": "-30" }, body: { error: "rate_limited" } }),
      () => ({ status: 429, headers: { "Retry-After": "not-a-date" }, body: { error: "rate_limited" } }),
      () => ({
        status: 429,
        headers: {
          Date: "Wed, 09 Dec 2026 20:00:00 GMT",
          "Retry-After": "Wed, 09 Dec 2026 19:55:00 GMT",
        },
        body: { error: "rate_limited" },
      }),
      () => ({ status: 401, body: { error: "unauthorized" } }),
      () => ({ status: 500, body: { error: "access_unavailable" } }),
    ];
    let index = 0;
    await page.route("**/api/session", (route) => {
      if (route.request().method() !== "POST") return route.fallback();
      const build = responses[index++];
      if (!build) throw new Error(`Unexpected POST /api/session #${index}`);
      const next = build();
      return route.fulfill({ status: next.status, headers: next.headers, json: next.body });
    });

    await page.goto("/");
    const codeSection = page.getByRole("region", { name: "Sign in with a link" });
    const codeInput = codeSection.getByLabel("Sign-in link or code");
    const signInButton = codeSection.getByRole("button", { name: "Sign in", exact: true });
    await expect(signInButton).toHaveAttribute("aria-describedby", /.+/);
    const rawBlockedId = (await signInButton.getAttribute("aria-describedby"))?.split(/\s+/)[0];
    if (!rawBlockedId) throw new Error("Expected disabled Sign in button to reference its blocked reason");
    const blockedId: string = rawBlockedId;
    const blockedReason = codeSection.locator(`[id="${blockedId}"]`);
    const waitNotice = codeSection.getByRole("status").filter({ hasText: /\S/ }).and(codeSection.locator(`:not([id="${blockedId}"])`));
    const alert = codeSection.getByRole("alert");

    async function submitCode(attempt: string, expected: "throttled" | "error") {
      const response = page.waitForResponse(
        (res) => new URL(res.url()).pathname === "/api/session" && res.request().method() === "POST",
      );
      await codeInput.fill(attempt);
      await signInButton.click();
      await response;
      await expect(codeInput).toHaveValue("");
      if (expected === "throttled") {
        await expect(waitNotice).toBeVisible();
        await expect(alert).toHaveCount(0);
        await expect(blockedReason).toHaveCount(0);
        await expect(signInButton).not.toHaveAttribute("aria-describedby", /.+/);
      } else {
        await expect(alert).toBeVisible();
        await expect(waitNotice).toHaveCount(0);
        await expect(blockedReason).toBeVisible();
        await expect(signInButton).toHaveAttribute("aria-describedby", blockedId);
      }
    }

    // 1. HTTP-date paired with server Date header.
    await submitCode("attempt-http-date-with-date", "throttled");
    await expect(waitNotice).toContainText(/\b12 minutes\b/i);
    await expect(waitNotice).not.toContainText(/NaN|\d{4}-\d{2}-\d{2}T/);

    // 2. HTTP-date without a server Date header (computed against client clock).
    await submitCode("attempt-http-date-client-clock", "throttled");
    await expect(waitNotice).toContainText(/\b10 minutes\b/i);

    // 3. Non-minute-aligned delta-seconds rounds up cleanly.
    await submitCode("attempt-1795", "throttled");
    await expect(waitNotice).toContainText(/\b30 minutes\b/i);
    await expect(waitNotice).not.toContainText(/1795/);

    // 4. Multi-unit duration (1 hour and 30 minutes).
    await submitCode("attempt-5400", "throttled");
    await expect(waitNotice).toContainText(/\b1 hour\b/i);
    await expect(waitNotice).toContainText(/\b30 minutes\b/i);

    // 5-9. Missing, zero, negative, malformed, and past Retry-After fall back without invented durations or NaN.
    for (const label of ["missing", "zero", "negative", "invalid", "past-http-date"]) {
      await submitCode(`attempt-${label}`, "throttled");
      await expect(waitNotice).toContainText(/try again/i);
      await expect(waitNotice).not.toContainText(/could not sign in|invalid or expired/i);
      await expect(waitNotice).not.toContainText(/\b\d+\s+(second|minute|hour|day)/i);
      await expect(waitNotice).not.toContainText(/NaN|-\d|\d{4}-\d{2}-\d{2}T/);
    }

    // 10. 401 stays distinct from throttling.
    await submitCode("attempt-401", "error");
    await expect(alert).toContainText(/invalid or expired/i);
    await expect(alert).not.toContainText(/\b\d+\s+(second|minute|hour|day)|try again later/i);

    // 11. 500 stays generic and distinct from throttling.
    await submitCode("attempt-500", "error");
    await expect(alert).toContainText(/could not sign in/i);
    await expect(alert).not.toContainText(/\b\d+\s+(second|minute|hour|day)|try again later/i);

    expect(index).toBe(responses.length);
  });

  test("parses and formats Retry-After boundary values without invalid or negative output", () => {
    const now = Date.parse("2026-12-09T20:00:00Z");

    expect(parseRetryAfterSeconds("1", now)).toBe(1);
    expect(parseRetryAfterSeconds(" 60 ", now)).toBe(60);
    expect(parseRetryAfterSeconds("900", now)).toBe(900);
    expect(parseRetryAfterSeconds("Wed, 09 Dec 2026 20:05:00 GMT", now)).toBe(300);
    expect(parseRetryAfterSeconds("Wed Dec  9 20:02:00 2026", now)).toBe(120);
    expect(parseRetryAfterSeconds("Wed, 09 Dec 2026 20:15:00 GMT", now, "Wed, 09 Dec 2026 20:00:00 GMT")).toBe(900);

    for (const invalid of [null, undefined, "", "   ", "0", "-5", "1.5", "60s", "abc 2030", "999999999999999999999", "Wed, 09 Dec 2026 19:59:59 GMT"]) {
      expect(parseRetryAfterSeconds(invalid, now)).toBeNull();
    }

    expect(formatRetryWait(1)).toBe("1 second");
    expect(formatRetryWait(59)).toBe("59 seconds");
    expect(formatRetryWait(60)).toBe("1 minute");
    expect(formatRetryWait(61)).toBe("2 minutes");
    expect(formatRetryWait(3541)).toBe("1 hour");
    expect(formatRetryWait(3660)).toBe("1 hour and 1 minute");
    expect(formatRetryWait(86341)).toBe("1 day");
    expect(formatRetryWait(90000)).toBe("1 day and 1 hour");
    expect(formatRetryWait(0)).toBeNull();
    expect(formatRetryWait(-10)).toBeNull();
    expect(formatRetryWait(Number.NaN)).toBeNull();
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
  await expect(codeSection.getByLabel("Sign-in link or code")).toHaveValue(code);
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
  await codeSection.getByLabel("Sign-in link or code").fill(`https://compliance.example.test/#code=${code}`);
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
    await page.getByLabel("Workspace name").fill("Acme");
    await page.getByLabel("Your name").fill("Ada Admin");
    await page.getByLabel("Work email").fill("ada@example.com");
    await page.getByRole("button", { name: "Create administrator" }).click();

    await expect.poll(() => created).toEqual([
      { setupCode, workspaceName: "Acme", displayName: "Ada Admin", contactEmail: "ada@example.com" },
    ]);
    await expect.poll(() => posted).toEqual([{ code: invitationCode }]);
    await expect(page.getByRole("heading", { level: 1, name: "Set up Open Compliance" })).toHaveCount(0);
  });

  test("a setup link that no longer works says so and keeps the form", async ({ page }) => {
    await routeWorkspace(page);
    await page.route("**/api/setup", (route) => route.request().method() === "GET"
      ? route.fulfill({ json: { needed: true } })
      : route.fulfill({ status: 404, json: { error: "not_found" } }));

    await page.goto(`/#setup=${setupCode}`);
    await page.getByLabel("Your name").fill("Ada Admin");
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.getByLabel("Your name")).toHaveValue("Ada Admin");
  });

  test("without the setup link the page says where to find it, and offers no sign-in", async ({ page }) => {
    await routeWorkspace(page);
    await page.route("**/api/setup", (route) => route.fulfill({ json: { needed: true } }));

    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Set up Open Compliance" })).toBeVisible();
    await expect(page.getByLabel("Your name")).toHaveCount(0);
    await expect(page.getByRole("region", { name: "Sign in with a link" })).toHaveCount(0);
  });

  test("a member who opens their sign-in link signs in, even while setup is pending", async ({ page }) => {
    await routeWorkspace(page);
    await page.route("**/api/setup", (route) => route.fulfill({ json: { needed: true } }));

    await page.goto(`/#code=${invitationCode}`);
    await expect(page.getByRole("heading", { level: 1, name: "Set up Open Compliance" })).toHaveCount(0);
    await expect(page.getByLabel("Sign-in link or code")).toHaveValue(invitationCode);
  });

  test("the setup form asks for a name before it sends anything", async ({ page }) => {
    await routeWorkspace(page);
    const posts: unknown[] = [];
    await page.route("**/api/setup", (route) => {
      if (route.request().method() === "GET") return route.fulfill({ json: { needed: true } });
      posts.push(route.request().postDataJSON());
      return route.fulfill({ status: 500, json: { error: "internal" } });
    });

    await page.goto(`/#setup=${setupCode}`);
    await page.getByRole("button", { name: "Create administrator" }).click();
    await expect(page.getByLabel("Your name")).toHaveAttribute("aria-invalid", "true");
    expect(posts).toEqual([]);
  });

  test("with single sign-on the new administrator continues to their identity provider with their invitation", async ({ page }) => {
    await routeWorkspace(page);
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true, workspaceId: "default" } }));
    await page.route("**/api/setup", (route) => route.request().method() === "GET"
      ? route.fulfill({ json: { needed: true } })
      : route.fulfill({ json: { signInMethod: "oidc", invitationCode, expiresAt: "2026-12-21T10:00:00Z" } }));

    await page.goto(`/#setup=${setupCode}`);
    await page.getByLabel("Your name").fill("Ada Admin");
    await page.getByRole("button", { name: "Create administrator" }).click();

    const sso = page.getByRole("region", { name: "Single sign-on" });
    await expect(sso.getByRole("button", { name: "Continue with SSO" })).toBeVisible();
    await expect(sso.locator('input[name="invitation"]')).toHaveValue(invitationCode);
  });
});
