import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";

const workspaceId = "northwind";
const operator: WorkspaceAccess = { workspaceId, memberId: "priya-shah", role: "operator" };

test.describe("OIDC return-to deep link (IAN-347)", () => {
  test("passes the opened same-origin workspace path through POST /api/oidc/start after enabling SSO and lands there on return", async ({ page }) => {
    let signedIn = false;
    const posted: { workspaceId: string | null; returnTo: string | null }[] = [];

    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/session", (route) =>
      route.fulfill(signedIn ? { json: operator } : { status: 401, json: { error: "sign_in_required" } }));
    await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));
    await page.route("**/api/oidc/start", (route) => {
      const params = new URLSearchParams(route.request().postData() ?? "");
      const returnTo = params.get("returnTo");
      posted.push({ workspaceId: params.get("workspaceId"), returnTo });
      signedIn = true;
      const destination = new URL(returnTo ?? "/", route.request().url()).toString();
      return route.fulfill({ status: 303, headers: { location: destination } });
    });

    await page.goto("/program-scope?show=active");
    const submit = page.getByRole("button", { name: "Continue with SSO", exact: true });
    await expect(submit).toBeDisabled();
    const reasonId = await submit.getAttribute("aria-describedby");
    expect(reasonId).toBeTruthy();
    const reason = page.locator(`[id="${reasonId!.split(/\s+/)[0]}"]`);
    await expect(reason).toBeVisible();
    await expect(reason).toHaveAttribute("role", "status");

    await page.getByLabel(/^Workspace ID/i).fill(workspaceId);
    await expect(submit).toBeEnabled();
    await expect(reason).toHaveCount(0);
    expect(await submit.getAttribute("aria-describedby")).toBeNull();
    await submit.click();

    await expect(page).toHaveURL(/\/settings\/program-scope\?show=active$/);
    await expect(page.getByRole("heading", { level: 1, name: "Program scope" })).toBeVisible();
    expect(posted).toEqual([{ workspaceId, returnTo: "/settings/program-scope?show=active" }]);
  });
});

test.describe("identity sign-in invitations", () => {
  async function signedOut(page: Page, options: { workspaceId: string | null }) {
    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true, ...options } }));
    const started: string[] = [];
    await page.route("**/api/oidc/start", (route) => {
      started.push(route.request().postData() ?? "");
      return route.fulfill({ status: 204 });
    });
    return started;
  }

  test("an invitation link continues with SSO without asking for the workspace, and sends the invitation", async ({ page }) => {
    const code = "4c".repeat(32);
    const started = await signedOut(page, { workspaceId: null });
    await page.goto(`/#code=${code}`);
    const sso = page.getByRole("region", { name: "Single sign-on" });
    await expect(sso.getByRole("button", { name: "Continue with SSO" })).toBeEnabled();
    await expect(sso.getByLabel(/^Workspace ID/i)).toHaveCount(0);
    await expect.poll(() => new URL(page.url()).hash).toBe("");
    await sso.getByRole("button", { name: "Continue with SSO" }).click();
    await expect.poll(() => started.length).toBe(1);
    const form = new URLSearchParams(started[0]);
    expect(form.get("invitation")).toBe(code);
    expect(form.get("workspaceId")).toBeNull();
  });

  test("an identity that belongs to no member is told to ask for an invitation", async ({ page }) => {
    await signedOut(page, { workspaceId: null });
    await page.goto("/?signIn=not_a_member");
    await expect(page.getByRole("alert")).toBeVisible();
    await expect(page.getByRole("region", { name: "Single sign-on" }).getByLabel(/^Workspace ID/i)).toBeVisible();
  });
});
