import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { AiAssistantTokenRow } from "../src/ai-assistants/transport";
import { mockNotificationChoices } from "./support/notificationChoices";

type Row = AiAssistantTokenRow;
const operator = { workspaceId: "assistant-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const expiry = { defaultExpiresOn: "2027-03-14", earliestExpiresOn: "2026-12-15", latestExpiresOn: "2027-12-14" };
const value = `oct_9f8e7d6c5b4a3921_${"d".repeat(64)}`;

async function mockAssistant(page: Page, access: WorkspaceAccess = operator, initiallyEnabled = false, mayAllowChanges = true) {
  const operator = access;
  let enabled = initiallyEnabled;
  let tokens: Row[] = [];
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  const answer = () => ({
    access: operator, enabled, changedBy: enabled ? olivia : null, changedAt: enabled ? "2026-12-14T10:00:00Z" : null,
    serverPath: "/api/v1/mcp", tokens, expiry, requestsPerMinute: 60, mayAllowChanges,
  });
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/ai-assistant$/, (route) => {
    if (route.request().method() === "PUT") {
      const body = route.request().postDataJSON() as { enabled: boolean };
      writes.push({ method: "PUT", path: "/api/ai-assistant", body });
      enabled = body.enabled;
    }
    return route.fulfill({ json: answer() });
  });
  await page.route(/\/api\/ai-assistant\/tokens$/, (route) => {
    const body = route.request().postDataJSON() as { name: string; expiresOn: string; allowChanges: boolean; requestId: string };
    writes.push({ method: "POST", path: "/api/ai-assistant/tokens", body });
    const token: Row = {
      id: String(21 + tokens.length), name: body.name, scopes: ["ai_assistant"], customRules: [], controls: [],
      evidenceRequests: [], hint: value.slice(0, 20), state: "active", createdBy: olivia, createdAt: "2026-12-14T10:05:00Z",
      expiresAt: `${body.expiresOn}T00:00:00Z`, lastUsedAt: null, revokedAt: null, revokedBy: null,
      allowsChanges: body.allowChanges,
    };
    tokens = [token, ...tokens];
    return route.fulfill({ json: { access: operator, token, value } });
  });
  await page.route(/\/api\/ai-assistant\/tokens\/\d+\/revoke$/, (route) => {
    const path = new URL(route.request().url()).pathname;
    writes.push({ method: "POST", path, body: null });
    const revoked: Row = { ...tokens.find((token) => path.includes(`/tokens/${token.id}/`))!, state: "revoked", revokedAt: "2026-12-14T10:10:00Z", revokedBy: olivia };
    tokens = tokens.map((token) => (token.id === revoked.id ? revoked : token));
    return route.fulfill({ json: { access: operator, token: revoked } });
  });
  return writes;
}

test("an administrator turns on the MCP server, creates a token once and revokes it", async ({ page }) => {
  const writes = await mockAssistant(page);
  await page.goto("/settings/ai-assistants");
  await expect(page.getByRole("heading", { name: "AI assistant access is off" })).toBeVisible();
  await expect(page.getByText("Server address", { exact: true })).toHaveCount(0);

  await page.getByRole("button", { name: "Turn on", exact: true }).click();
  await expect(page.getByText("Server address", { exact: true })).toBeVisible();
  await expect(page.getByText(/\/api\/v1\/mcp/).first()).toBeVisible();
  await expect(page.getByRole("heading", { name: "No tokens yet" })).toBeVisible();
  expect(writes[0]).toEqual({ method: "PUT", path: "/api/ai-assistant", body: { enabled: true } });

  await page.getByRole("button", { name: "Create token", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Create AI assistant token" });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Claude Desktop");
  await drawer.getByRole("button", { name: "Create token" }).click();
  expect(writes[1]).toMatchObject({ method: "POST", path: "/api/ai-assistant/tokens", body: { name: "Claude Desktop", allowChanges: false } });

  const shown = page.getByRole("alertdialog", { name: "New AI assistant token" });
  await expect(shown.getByRole("group", { name: "AI assistant token", exact: true })).toHaveText(value);
  await expect(shown.getByRole("button", { name: "Done" })).toBeDisabled();
  await shown.getByRole("checkbox", { name: "I stored this token" }).check();
  await shown.getByRole("button", { name: "Done" }).click();
  await expect(shown).toBeHidden();
  await expect(page.getByRole("group", { name: "AI assistant token", exact: true })).toHaveCount(0);

  const register = page.getByRole("table", { name: "Your AI assistant tokens" });
  await expect(register.getByText("Claude Desktop")).toBeVisible();
  await register.getByRole("button", { name: /More|Actions/ }).first().click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  await page.getByRole("button", { name: "Revoke token" }).click();
  await expect.poll(() => writes.at(-1)?.path).toBe("/api/ai-assistant/tokens/21/revoke");
});

test("a token may be allowed to make changes, and the register shows which tokens may @narrow", async ({ page }) => {
  const writes = await mockAssistant(page, operator, true);
  await page.goto("/settings/ai-assistants");

  async function createToken(name: string, allowChanges: boolean) {
    await page.getByRole("button", { name: "Create token", exact: true }).first().click();
    const drawer = page.getByRole("dialog", { name: "Create AI assistant token" });
    const option = drawer.getByRole("checkbox", { name: /Allow changes/ });
    await expect(option).not.toBeChecked();
    await drawer.getByRole("textbox", { name: /Name/ }).fill(name);
    if (allowChanges) await option.check();
    await drawer.getByRole("button", { name: "Create token" }).click();
    const shown = page.getByRole("alertdialog", { name: "New AI assistant token" });
    await shown.getByRole("checkbox", { name: "I stored this token" }).check();
    await shown.getByRole("button", { name: "Done" }).click();
    await expect(shown).toBeHidden();
  }

  await createToken("Reader", false);
  await createToken("Writer", true);
  expect(writes.map((write) => (write.body as { name: string; allowChanges: boolean }))).toMatchObject([
    { name: "Reader", allowChanges: false },
    { name: "Writer", allowChanges: true },
  ]);

  const register = page.getByRole("table", { name: "Your AI assistant tokens" });
  await expect(register.getByRole("row").filter({ hasText: "Writer" })).toContainText("Can make changes");
  await expect(register.getByRole("row").filter({ hasText: "Reader" })).toContainText("Read-only");
  await expect(register.getByRole("row").filter({ hasText: "Reader" })).not.toContainText("Can make changes");
});

test("a member whose role may not make changes creates a read-only token without being offered changes", async ({ page }) => {
  const writes = await mockAssistant(page, operator, true, false);
  await page.goto("/settings/ai-assistants");
  await page.getByRole("button", { name: "Create token", exact: true }).first().click();
  const drawer = page.getByRole("dialog", { name: "Create AI assistant token" });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Claude Desktop");
  await expect(drawer.getByRole("checkbox", { name: /Allow changes/ })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Create token" }).click();
  await expect(page.getByRole("alertdialog", { name: "New AI assistant token" })).toBeVisible();
  expect(writes.at(-1)).toMatchObject({ method: "POST", body: { allowChanges: false } });
});

test("setup steps show the server address for each assistant, and ChatGPT signs in with OAuth", async ({ page }) => {
  await mockAssistant(page);
  await page.goto("/settings/ai-assistants");
  await page.getByRole("button", { name: "Turn on", exact: true }).click();
  const steps = page.getByRole("region", { name: "Connect an assistant" });
  await expect(steps.getByText(/claude mcp add --transport http open-compliance/)).toBeVisible();
  await steps.getByRole("radio", { name: "Cursor" }).click();
  await expect(steps.getByText(/"url":/)).toBeVisible();
  await steps.getByRole("radio", { name: "ChatGPT" }).click();
  await expect(steps.getByText(/OAuth/)).toBeVisible();
});

for (const role of ["reviewer", "tester", "participant"] as const) {
  test(`a ${role} finds AI assistants beside their own notification choices in Settings and creates their own token`, async ({ page }) => {
    const external = { workspaceId: "assistant-fixture", memberId: `${role}-1`, role } satisfies WorkspaceAccess;
    const writes = await mockAssistant(page, external, true);
    await mockNotificationChoices(page, () => external);
    await page.route("**/api/my-work*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    // Every member chooses how events reach them, so Settings opens on Notifications, with AI assistants beside it.
    await page.goto("/settings");
    await expect(page).toHaveURL("/settings/notifications");
    const sections = page.getByRole("navigation", { name: "Settings sections" });
    await expect(sections.getByRole("link")).toHaveText(["Notifications", "AI assistants"]);
    await sections.getByRole("link", { name: "AI assistants" }).click();
    await expect(page).toHaveURL("/settings/ai-assistants");
    await expect(page.getByRole("button", { name: "Turn off", exact: true })).toHaveCount(0);

    await page.getByRole("button", { name: "Create token", exact: true }).first().click();
    const drawer = page.getByRole("dialog", { name: "Create AI assistant token" });
    await drawer.getByRole("textbox", { name: /Name/ }).fill("Cursor");
    await drawer.getByRole("button", { name: "Create token" }).click();
    expect(writes[0]).toMatchObject({ method: "POST", path: "/api/ai-assistant/tokens", body: { name: "Cursor" } });
    await expect(page.getByRole("alertdialog", { name: "New AI assistant token" })).toBeVisible();
  });
}

const signIn = new URLSearchParams({
  response_type: "code",
  client_id: "occ_0123456789abcdef0123456789abcdef",
  redirect_uri: "https://chatgpt.com/connector_platform_oauth_redirect",
  code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
  code_challenge_method: "S256",
  state: "xyz",
  resource: "http://127.0.0.1:4173/api/v1/mcp",
  scope: "read",
}).toString();

async function mockSignIn(page: Page, access: WorkspaceAccess,
  prompt: { enabled: boolean; requestsChanges?: boolean; problem?: string | null } | { error: string }) {
  const decisions: Array<{ allow: boolean; allowChanges: boolean; request: Record<string, string> }> = [];
  await page.route(/\/api\/oauth\/authorize/, (route) => {
    if (route.request().method() === "POST") {
      const body = route.request().postDataJSON() as { allow: boolean; allowChanges: boolean; request: Record<string, string> };
      decisions.push(body);
      const outcome = body.allow ? "code=abc" : "error=access_denied";
      return route.fulfill({ json: { access, redirectTo: `${new URL(page.url()).origin}/returned?${outcome}&state=xyz` } });
    }
    if ("error" in prompt) return route.fulfill({ status: 400, json: { error: prompt.error } });
    return route.fulfill({
      json: {
        access, clientName: "ChatGPT", returnsTo: "https://chatgpt.com", enabled: prompt.enabled,
        requestsChanges: prompt.requestsChanges ?? false, problem: prompt.problem ?? null,
      },
    });
  });
  await page.route("**/returned*", (route) => route.fulfill({ contentType: "text/html", body: "<h1>Back at the assistant</h1>" }));
  return decisions;
}

test("an assistant's sign-in asks the member to allow it and returns the browser with the answer", async ({ page }) => {
  const reviewer = { workspaceId: "assistant-fixture", memberId: "daniel", role: "reviewer" } satisfies WorkspaceAccess;
  await mockAssistant(page, reviewer, true);
  const decisions = await mockSignIn(page, reviewer, { enabled: true });
  await page.goto(`/settings/ai-assistants?${signIn}`);
  const dialog = page.getByRole("alertdialog", { name: "Connect ChatGPT?" });
  await expect(dialog).toBeVisible();
  await expect(dialog.getByText("https://chatgpt.com")).toBeVisible();
  await dialog.getByRole("button", { name: "Allow" }).click();
  await expect(page).toHaveURL(/\/returned\?code=abc&state=xyz$/);
  expect(decisions).toEqual([{ allow: true, allowChanges: false, request: Object.fromEntries(new URLSearchParams(signIn)) }]);
});

test("an assistant that asks to make changes is allowed to read only unless the member chooses otherwise @narrow", async ({ page }) => {
  await mockAssistant(page, operator, true);
  const decisions = await mockSignIn(page, operator, { enabled: true, requestsChanges: true });
  await page.goto(`/settings/ai-assistants?${signIn}`);
  const dialog = page.getByRole("alertdialog", { name: "Connect ChatGPT?" });
  await expect(dialog.getByRole("radio", { name: /^Read only/ })).toBeChecked();
  await expect(dialog.getByRole("radio", { name: /Read and make changes/ })).not.toBeChecked();
  await dialog.getByRole("button", { name: "Allow" }).click();
  await expect(page).toHaveURL(/code=abc/);
  expect(decisions.map(({ allow, allowChanges }) => ({ allow, allowChanges }))).toEqual([{ allow: true, allowChanges: false }]);
});

test("a member allows an assistant to read and make changes @narrow", async ({ page }) => {
  await mockAssistant(page, operator, true);
  const decisions = await mockSignIn(page, operator, { enabled: true, requestsChanges: true });
  await page.goto(`/settings/ai-assistants?${signIn}`);
  const dialog = page.getByRole("alertdialog", { name: "Connect ChatGPT?" });
  await dialog.getByRole("radio", { name: /Read and make changes/ }).click();
  await expect(dialog.getByRole("radio", { name: /Read and make changes/ })).toBeChecked();
  await dialog.getByRole("button", { name: "Allow" }).click();
  await expect(page).toHaveURL(/code=abc/);
  expect(decisions.map(({ allow, allowChanges }) => ({ allow, allowChanges }))).toEqual([{ allow: true, allowChanges: true }]);
});

test("an assistant that only reads is not asked what to allow", async ({ page }) => {
  await mockAssistant(page, operator, true);
  await mockSignIn(page, operator, { enabled: true });
  await page.goto(`/settings/ai-assistants?${signIn}`);
  const dialog = page.getByRole("alertdialog", { name: "Connect ChatGPT?" });
  await expect(dialog.getByRole("button", { name: "Allow" })).toBeVisible();
  await expect(dialog.getByRole("radio")).toHaveCount(0);
});

test("refusing an assistant's sign-in returns access_denied, and an administrator can turn access on to allow it", async ({ page }) => {
  const writes = await mockAssistant(page);
  const decisions = await mockSignIn(page, operator, { enabled: false });
  await page.goto(`/settings/ai-assistants?${signIn}`);
  const dialog = page.getByRole("alertdialog", { name: "Connect ChatGPT?" });
  await expect(dialog.getByText("AI assistant access is off")).toBeVisible();
  await dialog.getByRole("button", { name: "Turn on and allow" }).click();
  await expect(page).toHaveURL(/code=abc/);
  expect(writes[0]).toEqual({ method: "PUT", path: "/api/ai-assistant", body: { enabled: true } });
  expect(decisions.map((decision) => decision.allow)).toEqual([true]);

  await page.goto(`/settings/ai-assistants?${signIn}`);
  await page.getByRole("alertdialog", { name: "Connect ChatGPT?" }).getByRole("button", { name: "Cancel" }).click();
  await expect(page).toHaveURL(/error=access_denied/);
});

test("a sign-in link from an unregistered client keeps the browser here", async ({ page }) => {
  await mockAssistant(page, operator, true);
  const decisions = await mockSignIn(page, operator, { error: "oauth_client_unknown" });
  await page.goto(`/settings/ai-assistants?${signIn}`);
  const dialog = page.getByRole("dialog", { name: "This sign-in link is not valid" });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: "Close" }).first().click();
  await expect(page).toHaveURL(/\/settings\/ai-assistants$/);
  expect(decisions).toEqual([]);
});

test("on a phone the assistant picker is a dropdown, so no assistant's name is cut @narrow", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await mockAssistant(page, operator, true);
  await page.goto("/settings/ai-assistants");
  const steps = page.getByRole("region", { name: "Connect an assistant" });
  await expect(steps.getByText(/claude mcp add --transport http open-compliance/)).toBeVisible();
  await expect(steps.getByRole("radio")).toHaveCount(0);
  await steps.getByRole("combobox", { name: "Assistant" }).click();
  await page.getByRole("option", { name: "ChatGPT" }).click();
  await expect(steps.getByText(/OAuth/)).toBeVisible();
});
