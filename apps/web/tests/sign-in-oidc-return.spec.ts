import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork, WorkGroup, WorkKind } from "../src/my-work/transport";

type ExampleRoster = components["schemas"]["ExampleRoster"];

const workspaceId = "northwind";
const operator: WorkspaceAccess = { workspaceId, memberId: "priya-shah", role: "operator" };
const reviewer: WorkspaceAccess = { workspaceId, memberId: "daniel-okafor", role: "reviewer" };
const tester: WorkspaceAccess = { workspaceId, memberId: "lena-fischer", role: "tester" };

const exampleWorkspaceId = "approval-example";
const roster: ExampleRoster = {
  workspaceId: exampleWorkspaceId,
  members: [
    { memberId: "example-operator", displayName: "Priya Shah", role: "operator" },
    { memberId: "example-reviewer", displayName: "Daniel Okafor", role: "reviewer" },
    { memberId: "example-tester", displayName: "Lena Fischer", role: "tester" },
    { memberId: "example-participant", displayName: "Marco Alvarez", role: "participant" },
  ],
};

const emptyGroup: WorkGroup = { total: 0, items: [], nextCursor: null };
const askedByRole: Record<WorkspaceAccess["role"], WorkKind[]> = {
  operator: ["control_review"],
  reviewer: ["engagement"],
  tester: ["finding"],
  participant: ["policy_acknowledgement"],
};
function emptyWork(access: WorkspaceAccess): MyWork {
  return {
    access,
    asOf: "2026-12-03T09:15:00Z",
    dueSoonDays: 7,
    asked: askedByRole[access.role],
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
  };
}

function refusal(page: Page) {
  return page.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2, name: "View unavailable" }) });
}

test.describe("sign-in UI (IAN-308)", () => {
  test("example role chooser reads each person's display name before their role inside the shared panel", async ({ page }) => {
    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/example/roster", (route) => route.fulfill({ json: roster }));

    const switched: unknown[] = [];
    await page.route("**/api/example/session", (route) => {
      switched.push(route.request().postDataJSON());
      return route.fulfill({ status: 204 });
    });

    await page.goto("/");
    const chooser = page.getByRole("region", { name: "Example workspace" });
    await expect(chooser).toBeVisible();
    await expect(chooser.locator(".example-role-list")).toHaveCount(0);
    const panel = chooser.locator(".oc-panel");
    await expect(panel).toBeVisible();
    await expect(panel.getByRole("list", { name: "Roles in the example workspace" })).toBeVisible();

    const expected: readonly [string, string, string][] = [
      ["Priya Shah", "Operator", "example-operator"],
      ["Daniel Okafor", "Reviewer", "example-reviewer"],
      ["Lena Fischer", "Tester", "example-tester"],
      ["Marco Alvarez", "Participant", "example-participant"],
    ];
    for (const [displayName, roleLabel, memberId] of expected) {
      const button = panel.getByRole("button", { name: new RegExp(displayName) });
      await expect(button).toBeVisible();
      const text = (await button.innerText()).replace(/\s+/g, " ").trim();
      expect(text.indexOf(displayName)).toBeGreaterThanOrEqual(0);
      expect(text.indexOf(roleLabel)).toBeGreaterThan(text.indexOf(displayName));
      expect(text).not.toContain(memberId);
    }

    const landed = page.waitForURL(/\/my-work$/);
    await panel.getByRole("button", { name: /Daniel Okafor/ }).click();
    await landed;
    expect(switched).toEqual([{ memberId: "example-reviewer" }]);
  });

  test("access code section has a heading, marks no field Required, explains why Sign in is disabled, and signs in", async ({ page }) => {
    let signedIn = false;
    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route("**/api/session", (route) => {
      if (route.request().method() === "POST") {
        signedIn = true;
        return route.fulfill({ status: 204 });
      }
      return route.fulfill(signedIn ? { json: operator } : { status: 401, json: { error: "sign_in_required" } });
    });
    await page.route(/\/api\/program\/scope(?:\?|$)/, (route) =>
      route.fulfill({ json: { access: operator, entries: [], nextBefore: null } }));

    await page.goto("/program-scope");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();

    const section = page.getByRole("region", { name: "Sign in with a code" });
    await expect(section.getByRole("heading", { level: 2 })).toBeVisible();

    const form = section.locator("form");
    const field = page.getByLabel("Access code");
    await expect(field).toBeVisible();
    await expect(form.getByText("Required")).toHaveCount(0);

    const submit = form.getByRole("button", { name: "Sign in", exact: true });
    await expect(submit).toHaveAttribute("data-variant", "primary");
    await expect(page.locator('button[data-variant="primary"]')).toHaveCount(1);
    await expect(submit).toBeDisabled();
    const reasonId = await submit.getAttribute("aria-describedby");
    expect(reasonId).toBeTruthy();
    const reason = page.locator(`[id="${reasonId!.split(/\s+/)[0]}"]`);
    await expect(reason).toBeVisible();
    await expect(reason).toHaveAttribute("role", "status");
    expect((await reason.innerText()).trim().length).toBeGreaterThan(0);

    await field.fill("a".repeat(64));
    await expect(submit).toBeEnabled();
    await expect(reason).toHaveCount(0);
    expect(await submit.getAttribute("aria-describedby")).toBeNull();

    await submit.click();
    await expect(page).toHaveURL(/\/program-scope$/);
    await expect(page.getByRole("heading", { level: 1, name: "Program scope" })).toBeVisible();
  });

  test("OIDC sign-in section has a heading, marks no field Required, and explains why Continue with SSO is disabled", async ({ page }) => {
    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));

    await page.goto("/");
    const section = page.getByRole("region", { name: "Single sign-on" });
    await expect(section.getByRole("heading", { level: 2 })).toBeVisible();

    const form = section.locator("form");
    const field = page.getByLabel("Workspace ID");
    await expect(field).toBeVisible();
    await expect(form.getByText("Required")).toHaveCount(0);

    const submit = form.getByRole("button", { name: "Continue with SSO", exact: true });
    await expect(submit).toHaveAttribute("data-variant", "primary");
    await expect(page.locator('button[data-variant="primary"]')).toHaveCount(1);
    await expect(submit).toBeDisabled();
    const reasonId = await submit.getAttribute("aria-describedby");
    expect(reasonId).toBeTruthy();
    const reason = page.locator(`[id="${reasonId!.split(/\s+/)[0]}"]`);
    await expect(reason).toBeVisible();
    await expect(reason).toHaveAttribute("role", "status");
    expect((await reason.innerText()).trim().length).toBeGreaterThan(0);

    await field.fill(workspaceId);
    await expect(submit).toBeEnabled();
    await expect(reason).toHaveCount(0);
    expect(await submit.getAttribute("aria-describedby")).toBeNull();
  });
});

test.describe("OIDC return-to deep link (IAN-347)", () => {
  test("passes the opened same-origin workspace path through POST /api/oidc/start and lands there on return", async ({ page }) => {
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
    await page.getByLabel("Workspace ID").fill(workspaceId);
    await page.getByRole("button", { name: "Continue with SSO", exact: true }).click();

    await expect(page).toHaveURL(/\/program-scope\?show=active$/);
    await expect(page.getByRole("heading", { level: 1, name: "Program scope" })).toBeVisible();
    expect(posted).toEqual([{ workspaceId, returnTo: "/program-scope?show=active" }]);
  });

  test("omits returnTo on home and access-ended sign-in, strips connector session-ended params, and omits oversized paths", async ({ page }) => {
    const posted: { workspaceId: string | null; hasReturnTo: boolean; returnTo: string | null }[] = [];

    await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
    await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
    await page.route("**/api/oidc/start", (route) => {
      const params = new URLSearchParams(route.request().postData() ?? "");
      posted.push({
        workspaceId: params.get("workspaceId"),
        hasReturnTo: params.has("returnTo"),
        returnTo: params.get("returnTo"),
      });
      return route.fulfill({ status: 204 });
    });

    // Home path omits returnTo so the server chooses the member's start screen.
    await page.goto("/");
    await expect(page.locator('form input[name="returnTo"]')).toHaveCount(0);
    await page.getByLabel("Workspace ID").fill(workspaceId);
    await page.getByRole("button", { name: "Continue with SSO", exact: true }).click();
    await expect.poll(() => posted.length).toBe(1);
    expect(posted[0]).toEqual({ workspaceId, hasReturnTo: false, returnTo: null });

    // Ended audit access banner address is never carried through OIDC.
    await page.goto("/?signIn=access_ended");
    await expect(page.getByLabel("Workspace ID")).toBeVisible();
    await expect(page.locator('form input[name="returnTo"]')).toHaveCount(0);

    // Connector session-ended reason is stripped before passing returnTo.
    await page.goto("/slack?slackError=slack_session_ended");
    await page.getByLabel("Workspace ID").fill(workspaceId);
    await page.getByRole("button", { name: "Continue with SSO", exact: true }).click();
    await expect.poll(() => posted.length).toBe(2);
    expect(posted[1]).toEqual({ workspaceId, hasReturnTo: true, returnTo: "/slack" });

    // A return path that would push POST /api/oidc/start over its 1024 B body limit is omitted.
    await page.goto(`/controls?control=${"a".repeat(1100)}`);
    await page.getByLabel("Workspace ID").fill(workspaceId);
    await expect(page.locator('form input[name="returnTo"]')).toHaveCount(0);
  });

  for (const scenario of [
    { role: "reviewer", access: reviewer, path: "/controls?control=ctrl-1", forbiddenApi: /\/api\/controls(?:\?|$)/ },
    { role: "tester", access: tester, path: "/evidence?check=chk-1", forbiddenApi: /\/api\/check-summaries(?:\?|$)/ },
  ] as const) {
    test(`a ${scenario.role} returning from OIDC to ${scenario.path} lands on the shared refusal, not an error`, async ({ page }) => {
      let signedIn = false;
      let forbiddenReads = 0;
      const postedReturnTo: (string | null)[] = [];

      await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
      await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
      await page.route("**/api/session", (route) =>
        route.fulfill(signedIn ? { json: scenario.access } : { status: 401, json: { error: "sign_in_required" } }));
      await page.route("**/api/my-work", (route) => route.fulfill({ json: emptyWork(scenario.access) }));
      await page.route(scenario.forbiddenApi, (route) => {
        forbiddenReads += 1;
        return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
      });
      await page.route("**/api/oidc/start", (route) => {
        const params = new URLSearchParams(route.request().postData() ?? "");
        const returnTo = params.get("returnTo");
        postedReturnTo.push(returnTo);
        signedIn = true;
        const destination = new URL(returnTo ?? "/", route.request().url()).toString();
        return route.fulfill({ status: 303, headers: { location: destination } });
      });

      await page.goto(scenario.path);
      await page.getByLabel("Workspace ID").fill(workspaceId);
      await page.getByRole("button", { name: "Continue with SSO", exact: true }).click();

      await expect(page).toHaveURL(new RegExp(`${scenario.path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`));
      expect(postedReturnTo).toEqual([scenario.path]);
      const denied = refusal(page);
      await expect(denied).toBeVisible();
      await expect(page.getByRole("main").getByRole("button", { name: "Retry", exact: true })).toHaveCount(0);
      await expect(denied.getByRole("link")).toHaveAttribute("href", "/my-work");
      expect(forbiddenReads).toBe(0);

      await denied.getByRole("link").click();
      await expect(page).toHaveURL(/\/my-work$/);
      await expect(page.getByRole("heading", { level: 1, name: "My work" })).toBeVisible();
    });
  }
});
