import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

type Row = components["schemas"]["ApiTokenRow"];
const operator = { workspaceId: "assistant-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const expiry = { defaultExpiresOn: "2027-03-14", earliestExpiresOn: "2026-12-15", latestExpiresOn: "2027-12-14" };
const value = `oct_9f8e7d6c5b4a3921_${"d".repeat(64)}`;

async function mockAssistant(page: Page, access: WorkspaceAccess = operator, initiallyEnabled = false) {
  const operator = access;
  let enabled = initiallyEnabled;
  let tokens: Row[] = [];
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  const answer = () => ({
    access: operator, enabled, changedBy: enabled ? olivia : null, changedAt: enabled ? "2026-12-14T10:00:00Z" : null,
    serverPath: "/api/v1/mcp", tokens, expiry, requestsPerMinute: 60,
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
    const body = route.request().postDataJSON() as { name: string; expiresOn: string; requestId: string };
    writes.push({ method: "POST", path: "/api/ai-assistant/tokens", body });
    const token: Row = {
      id: "21", name: body.name, scopes: ["ai_assistant"], customRules: [], controls: [], evidenceRequests: [],
      hint: value.slice(0, 20), state: "active", createdBy: olivia, createdAt: "2026-12-14T10:05:00Z",
      expiresAt: `${body.expiresOn}T00:00:00Z`, lastUsedAt: null, revokedAt: null, revokedBy: null,
    };
    tokens = [token];
    return route.fulfill({ json: { access: operator, token, value } });
  });
  await page.route(/\/api\/ai-assistant\/tokens\/\d+\/revoke$/, (route) => {
    writes.push({ method: "POST", path: new URL(route.request().url()).pathname, body: null });
    const token: Row = { ...tokens[0]!, state: "revoked", revokedAt: "2026-12-14T10:10:00Z", revokedBy: olivia };
    tokens = [token];
    return route.fulfill({ json: { access: operator, token } });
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
  expect(writes[1]).toMatchObject({ method: "POST", path: "/api/ai-assistant/tokens", body: { name: "Claude Desktop" } });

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

test("setup steps show the server address for each assistant and say ChatGPT is not supported yet", async ({ page }) => {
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
  test(`a ${role} opens Settings to AI assistants alone and creates their own token`, async ({ page }) => {
    const external = { workspaceId: "assistant-fixture", memberId: `${role}-1`, role } satisfies WorkspaceAccess;
    const writes = await mockAssistant(page, external, true);
    await page.route("**/api/my-work*", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
    await page.goto("/settings");
    await expect(page).toHaveURL("/settings/ai-assistants");
    const sections = page.getByRole("navigation", { name: "Settings sections" });
    await expect(sections.getByRole("link")).toHaveText(["AI assistants"]);
    await expect(page.getByRole("button", { name: "Turn off", exact: true })).toHaveCount(0);

    await page.getByRole("button", { name: "Create token", exact: true }).first().click();
    const drawer = page.getByRole("dialog", { name: "Create AI assistant token" });
    await drawer.getByRole("textbox", { name: /Name/ }).fill("Cursor");
    await drawer.getByRole("button", { name: "Create token" }).click();
    expect(writes[0]).toMatchObject({ method: "POST", path: "/api/ai-assistant/tokens", body: { name: "Cursor" } });
    await expect(page.getByRole("alertdialog", { name: "New AI assistant token" })).toBeVisible();
  });
}
