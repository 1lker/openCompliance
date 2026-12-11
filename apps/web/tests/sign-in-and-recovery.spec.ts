import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { formatRetryWait, parseRetryAfterSeconds } from "../src/workspace-session/signInError";

const workspaceId = "approval-example";
const operator = { workspaceId, memberId: "example-operator", role: "operator" } as const satisfies WorkspaceAccess;
const roster = {
  workspaceId,
  members: [
    { memberId: operator.memberId, displayName: "Priya Shah", role: "operator" },
  ],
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
});

test.describe("a read the server refuses mid-session keeps the session", () => {
  test("a refusal on /github keeps the navigation and Sign out, keeps the address and asks the session again", async ({ page }) => {
    const session = await routeWorkspace(page, operator);
    await page.route("**/api/connectors/github", (route) => route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));

    await page.goto("/github");
    await expect(refusal(page)).toBeVisible();
    await expect(workspaceNavigation(page)).toBeVisible();
    await workspaceNavigation(page).getByRole("button", { name: /Priya Shah/ }).click();
    await expect(page.getByRole("menuitem", { name: "Sign out", exact: true })).toBeVisible();
    await page.keyboard.press("Escape");
    expect(new URL(page.url()).pathname).toBe("/github");
    await expect.poll(() => session.reads).toBe(2);
  });

  test("a member refused who finds the session ended and signs in again with an access code gets the screen on the same address", async ({ page }) => {
    const session = await routeWorkspace(page, operator);
    let refusing = true;
    await page.route("**/api/connectors/github", (route) => {
      if (!refusing) return route.fulfill({ json: { workspaceId, memberId: operator.memberId, configured: false } });
      session.access = undefined;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.route("**/api/session", (route) => {
      const method = route.request().method();
      if (method === "GET") return route.fallback();
      session.access = method === "POST" ? operator : undefined;
      return route.fulfill({ status: 204 });
    });

    await page.goto("/github");
    await expect(page.getByLabel("Access code")).toBeVisible();

    refusing = false;
    await page.getByLabel("Access code").fill("one-time-code-for-priya");
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.getByRole("group", { name: "GitHub connection" })).toBeVisible();
    await expect(refusal(page)).toHaveCount(0);
    await expect(page).toHaveURL(/\/github$/);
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
});

test.describe("throttled sign-in", () => {
  test("workspace sign-in shows a 429 wait using Retry-After without the empty-code prompt and allows signing in once cleared", async ({ page }) => {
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
    await page.route("**/api/session", (route) => {
      if (route.request().method() !== "POST") return route.fallback();
      if (throttled) {
        return route.fulfill({
          status: 429,
          headers: { "Retry-After": "900" },
          json: { error: "rate_limited" },
        });
      }
      session.access = operator;
      return route.fulfill({ status: 204 });
    });

    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1, name: "Sign in to Open Compliance" })).toBeVisible();

    const codeSection = page.getByRole("region", { name: "Sign in with a code" });
    const codeInput = codeSection.getByLabel("Access code");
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
    await expect(waitNotice).toContainText(/\b15 minutes\b/i);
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
