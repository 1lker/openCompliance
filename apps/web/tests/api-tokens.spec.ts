import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { notifications } from "./support/toast";

type Row = components["schemas"]["ApiTokenRow"];
type Create = components["schemas"]["CreateApiToken"];
const tokensPath = /\/api\/api-tokens(?:\?|$)/;
const operator = { workspaceId: "tokens-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };
const nightly: Row = {
  id: "7", name: "Nightly export", scopes: ["read_status"], allowsChanges: false, customRules: [], controls: [], evidenceRequests: [], hint: "oct_1a2b3c4d5e6f7081", state: "active",
  createdBy: olivia, createdAt: "2026-12-01T09:00:00Z", expiresAt: "2027-01-01T00:00:00Z",
  lastUsedAt: "2026-12-05T08:30:00Z", revokedAt: null, revokedBy: null,
};
const value = `oct_9f8e7d6c5b4a3921_${"c".repeat(64)}`;
const requestId = expect.stringMatching(/^[a-z0-9_-]{1,64}$/);

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function mockRegister(page: Page, rows: Row[], writes: Array<{ path: string; body: unknown }>,
  refuse?: { status: number; error: string }) {
  let tokens = [...rows];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Create = route.request().postDataJSON();
      writes.push({ path: "/api/api-tokens", body });
      if (refuse) return route.fulfill({ status: refuse.status, json: { error: refuse.error } });
      const token: Row = {
        ...nightly, id: "8", name: body.name, scopes: body.scopes, hint: value.slice(0, 20),
        createdAt: "2026-12-06T10:00:00Z", expiresAt: `${body.expiresOn}T00:00:00Z`, lastUsedAt: null,
      };
      tokens = [token, ...tokens];
      return route.fulfill({ json: { access: operator, token, value } });
    }
    return route.fulfill({ json: { access: operator, tokens, nextAfter: null, expiry, requestsPerMinute: 60 } });
  });
  await page.route(/\/api\/api-tokens\/\d+\/revoke$/, (route) => {
    const id = new URL(route.request().url()).pathname.split("/")[3];
    writes.push({ path: `/api/api-tokens/${id}/revoke`, body: null });
    const token: Row = { ...tokens.find((row) => row.id === id)!, state: "revoked", revokedAt: "2026-12-06T11:00:00Z", revokedBy: olivia };
    tokens = tokens.map((row) => row.id === id ? token : row);
    return route.fulfill({ json: { access: operator, token } });
  });
}

test("administrators create an API token and see its value once", async ({ browser }) => {
  // West of UTC: the expiry is the start of a UTC day, and must read as that day, not the evening before.
  const context = await browser.newContext({ timezoneId: "America/Los_Angeles" });
  const page = await context.newPage();
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockRegister(page, [], writes);
  await page.goto("/?view=api-tokens");
  await expect(page.getByRole("heading", { name: "API tokens", exact: true, level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No API tokens yet" })).toBeVisible();

  const createButton = page.getByRole("button", { name: "Create API token", exact: true });
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  const name = drawer.getByRole("textbox", { name: /Name/ });
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });

  // Untouched create drawer closes immediately on Escape without prompting.
  await createButton.click();
  await expect(name).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(discard).toHaveCount(0);

  await createButton.click();
  await expect(name).toBeFocused();
  await expect(drawer.getByRole("checkbox", { checked: true })).toHaveCount(0);
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();
  await expect(drawer.getByRole("checkbox", { name: /Read status/ })).toBeChecked();
  await drawer.getByRole("button", { name: "Create API token" }).click();
  await expect(name).toHaveAttribute("aria-invalid", "true");
  await expect(name).toBeFocused();
  expect(writes).toHaveLength(0);

  // Unchecking all scopes blocks creation until a scope is selected again.
  await name.fill("Status dashboard");
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("button", { name: "Create API token" }).click();
  await expect(drawer).toBeVisible();
  expect(writes).toHaveLength(0);
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();

  // With Name and scope changed, Escape prompts before discarding; Keep editing keeps Name and Discard changes closes with 0 writes.
  await page.keyboard.press("Escape");
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(discard).toBeHidden();
  await expect(name).toHaveValue("Status dashboard");
  await page.keyboard.press("Escape");
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toHaveLength(0);

  // Reopen a clean drawer and create the token.
  await createButton.click();
  await expect(name).toBeFocused();
  await expect(name).toHaveValue("");
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();
  await name.fill("Status dashboard");

  await drawer.getByRole("button", { name: "Create API token" }).click();
  const valueDialog = page.getByRole("alertdialog", { name: "New API token" });
  await expect(valueDialog.getByText(value)).toBeVisible();
  await expect(valueDialog.getByRole("button", { name: "Copy API token" })).toBeFocused();
  await expect(valueDialog.getByRole("button", { name: "Done" })).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(valueDialog).toBeVisible();
  expect(writes[0]).toEqual({ path: "/api/api-tokens", body: {
    name: "Status dashboard", scopes: ["read_status"], expiresOn: expiry.defaultExpiresOn, requestId,
  } });
  await expect(notifications(page)).not.toContainText(value.slice(20));

  await valueDialog.getByRole("checkbox", { name: "I stored this API token" }).check();
  await valueDialog.getByRole("button", { name: "Done" }).click();
  await expect(valueDialog).toBeHidden();
  await expect(createButton).toBeFocused();
  const table = page.getByRole("table", { name: "API tokens" });
  await expect(table.getByText("Status dashboard")).toBeVisible();
  await expect(table.getByText("5 Jan 2027")).toBeVisible();
  await expect(table.getByText(`${value.slice(0, 20)}…`)).toBeVisible();
  // The value is gone with the dialog: no later view shows it.
  await expect(page.locator("body")).not.toContainText(value.slice(21));
  await context.close();
});

test("administrators revoke an API token from its menu and disambiguate duplicate names", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  const twin: Row = { ...nightly, id: "9", hint: "oct_9a8b7c6d5e4f3021" };
  await mockRegister(page, [twin, nightly], writes);
  await page.goto("/?view=api-tokens");
  const table = page.getByRole("table", { name: "API tokens" });
  await expect(table.getByText(`${nightly.hint}…`)).toBeVisible();

  const menus = page.getByRole("button", { name: /^Actions for Nightly export/ });
  await expect(menus).toHaveCount(2);
  const names = await menus.evaluateAll((buttons) => buttons.map((button) => button.getAttribute("aria-label")));
  expect(new Set(names).size).toBe(2);

  const targetMenu = page.getByRole("button", { name: `Actions for Nightly export (${nightly.hint})` });
  await targetMenu.click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Revoke Nightly export?" });
  await expect(confirm).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(confirm).toBeHidden();
  expect(writes).toHaveLength(0);

  await targetMenu.click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  await confirm.getByRole("button", { name: "Revoke API token" }).click();
  await expect(confirm).toBeHidden();
  expect(writes).toEqual([{ path: "/api/api-tokens/7/revoke", body: null }]);
  await expect(notifications(page)).toContainText("API token revoked");
  await expect(table.getByRole("row").filter({ hasText: nightly.hint }).getByText(/^Revoked\b/)).toBeVisible();
  await expect(targetMenu).toHaveCount(0);
});

test("administrators hand a service account whose creator left to another member", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  const dana = { id: "dana", displayName: "Dana Lee", active: false };
  const sam = { id: "sam", displayName: "Sam Rivera", active: true };
  const account: Row = {
    ...nightly, id: "11", serviceAccountId: "10", name: "Build reports", createdBy: dana, responsible: dana,
    lastRotatedAt: "2026-12-04T09:00:00Z",
  };
  await mockRegister(page, [account], writes);
  await page.route("**/api/workspace/members*", (route) => route.fulfill({
    json: {
      access: operator, memberIds: ["owner", "sam"], nextAfter: null,
      members: [
        { memberId: "owner", displayName: olivia.displayName, role: "operator" },
        { memberId: "sam", displayName: sam.displayName, role: "operator" },
      ],
    },
  }));
  await page.route(/\/api\/service-accounts\/10\/responsible$/, (route) => {
    writes.push({ path: "/api/service-accounts/10/responsible", body: route.request().postDataJSON() });
    return route.fulfill({ json: { access: operator, token: { ...account, responsible: sam } } });
  });
  await page.goto("/?view=api-tokens");
  const row = page.getByRole("table", { name: "API tokens" }).getByRole("row").filter({ hasText: "Build reports" });
  await expect(row).toContainText("Responsible: Dana Lee (left the workspace)");

  await row.getByText("Manage access").click();
  const panel = page.getByRole("dialog", { name: "Build reports" });
  await expect(panel).toContainText("nobody answers for this account");
  await panel.getByLabel("Responsible member: Dana Lee").click();
  await page.getByRole("option", { name: /Sam Rivera/ }).click();
  await expect(notifications(page)).toContainText("Responsible member changed");
  expect(writes).toEqual([{ path: "/api/service-accounts/10/responsible", body: { memberId: "sam" } }]);
  await expect(panel.getByLabel("Responsible member: Sam Rivera")).toBeVisible();
  await expect(panel).not.toContainText("nobody answers for this account");
  await expect(row).toContainText("Responsible: Sam Rivera");
});

const administratorOnly = { capability: "workspace_administration", reach: "workspace" } as const;
const withoutAdministration: WorkspaceAccess[] = [
  { ...operator, presets: ["compliance_manager"], capabilities: [
    { capability: "program_management", reach: "workspace" }, { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ] },
  { ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }] },
  { ...operator, presets: ["contributor"], capabilities: [{ capability: "contribution", reach: "assigned_work" }] },
  { workspaceId: "tokens-fixture", memberId: "marcus", role: "reviewer" },
  { workspaceId: "tokens-fixture", memberId: "amara", role: "tester" },
  { workspaceId: "tokens-fixture", memberId: "jonas", role: "participant" },
];

test("members without workspace administration open no API tokens", async ({ page }) => {
  let currentAccess: WorkspaceAccess = withoutAdministration[0]!;
  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  let reads = 0;
  await page.route(tokensPath, (route) => {
    reads += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });

  for (const access of withoutAdministration) {
    expect(access.capabilities ?? []).not.toContainEqual(administratorOnly);
    currentAccess = access;
    await page.goto("/tokens");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Create API token", exact: true })).toHaveCount(0);
    expect(reads).toBe(0);
  }
});
