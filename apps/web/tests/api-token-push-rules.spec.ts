import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { settleReads } from "./support/settledReads";

type Row = components["schemas"]["ApiTokenRow"];
type Create = components["schemas"]["CreateApiToken"];
type Definition = components["schemas"]["CustomRuleDefinition"];

const tokensPath = /\/api\/api-tokens(?:\?|$)/;
const rulesPath = /\/api\/custom-rules(?:\?|$)/;
const operator = { workspaceId: "token-rules-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };
const value = `oct_9f8e7d6c5b4a3921_${"c".repeat(64)}`;

function definition(id: string, title: string): Definition {
  return {
    id, title, description: "A script reports whether it holds.", passesWhen: "It holds on every subject.",
    failsWhen: "It fails on one subject.", cadenceHours: 24, createdBy: olivia, createdAt: "2026-12-01T09:00:00Z",
    version: 1, retirement: null,
  };
}

const backups = definition("backups.restore-tested", "Backup restore tested");
const rotation = definition("keys.rotation", "Signing key rotated");

type RulesAnswer = { status: number } | { rules: Definition[]; nextAfter: string | null };

async function signIn(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

/** Answers each read of the custom rules the drawer offers; `read` counts them from 1. */
async function mockRules(page: Page, answer: (after: string | null, read: number) => RulesAnswer) {
  const reads: Array<string | null> = [];
  await page.route(rulesPath, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    reads.push(after);
    const result = answer(after, reads.length);
    if ("status" in result) return route.fulfill({ status: result.status, json: { error: "failed" } });
    return route.fulfill({ json: { access: operator, ...result } });
  });
  return reads;
}

/** The register, and the creates it is sent; a create the server cannot take answers `createStatus` as plain text. */
async function mockTokens(page: Page, known: Definition[], createStatus?: number | (() => number | undefined)) {
  let tokens: Row[] = [];
  const writes: Create[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Create = route.request().postDataJSON();
      writes.push(body);
      const status = typeof createStatus === "function" ? createStatus() : createStatus;
      if (status) return route.fulfill({ status, contentType: "text/plain", body: "length limit exceeded" });
      const token: Row = {
        id: "8", name: body.name, scopes: body.scopes, allowsChanges: false, hint: value.slice(0, 20), state: "active",
        customRules: (body.customRules ?? []).map((id) => ({ id, title: known.find((rule) => rule.id === id)!.title })),
        controls: [], evidenceRequests: [], createdBy: olivia, createdAt: "2026-12-06T10:00:00Z", expiresAt: `${body.expiresOn}T00:00:00Z`,
        lastUsedAt: null, revokedAt: null, revokedBy: null,
      };
      tokens = [token, ...tokens];
      return route.fulfill({ json: { access: operator, token, value } });
    }
    return route.fulfill({ json: { access: operator, tokens, nextAfter: null, expiry, requestsPerMinute: 60 } });
  });
  return writes;
}

/** The create form with the push scope instead of the default one, which asks for the rules the token reports for. */
async function openPushForm(page: Page, name?: string) {
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  if (name) await drawer.getByRole("textbox", { name: /Name/ }).fill(name);
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("checkbox", { name: /Push results/ }).check();
  return drawer;
}

/** The banner that carries a message: the drawer also holds an empty live region with the same role. */
function banner(drawer: Locator) {
  return drawer.getByRole("alert").filter({ hasText: /\S/ });
}

function ruleBox(drawer: Locator, rule: Definition) {
  return drawer.getByRole("checkbox", { name: new RegExp(rule.title) });
}

test("a token that pushes results is not created while no custom rule can be chosen", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, []);
  const reads = await mockRules(page, () => ({ rules: [], nextAfter: null }));
  const drawer = await openPushForm(page, "Backup script");
  await expect(drawer.getByRole("heading", { name: "No custom rules yet" })).toBeVisible();
  const submit = drawer.getByRole("button", { name: "Create API token" });
  await expect(submit).toBeDisabled();
  // The footer says why the primary does not act.
  await expect(drawer.getByRole("status").filter({ hasText: /\S/ })).toHaveCount(1);
  await drawer.getByRole("textbox", { name: /Name/ }).press("Enter");
  await expect(drawer).toBeVisible();
  expect(writes).toEqual([]);
  expect(reads).toEqual([null]);

  // Reading status needs no rule: the primary acts again once that scope is back.
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();
  await drawer.getByRole("checkbox", { name: /Push results/ }).uncheck();
  await expect(submit).toBeEnabled();
});

test("failed page-1 and page-2 reads of custom rules keep shown rules and recover on Retry", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, [backups, rotation]);
  const reads = await mockRules(page, (after, read) => {
    if (!after) return read === 1 ? { status: 500 } : { rules: [backups], nextAfter: backups.id };
    return read === 3 ? { status: 500 } : { rules: [rotation], nextAfter: null };
  });
  const drawer = await openPushForm(page, "Backup script");
  const failure = banner(drawer);
  await expect(failure).toBeVisible();
  const submit = drawer.getByRole("button", { name: "Create API token" });
  await expect(submit).toBeDisabled();
  await expect(ruleBox(drawer, backups)).toHaveCount(0);
  expect(writes).toEqual([]);

  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(ruleBox(drawer, backups)).toBeVisible();
  await expect(failure).toHaveCount(0);
  await expect(submit).toBeEnabled();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Backup script");

  await ruleBox(drawer, backups).check();
  await drawer.getByRole("button", { name: "Load more custom rules" }).click();
  await expect(failure).toBeVisible();
  await expect(ruleBox(drawer, backups)).toBeChecked();
  await expect(ruleBox(drawer, rotation)).toHaveCount(0);

  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(ruleBox(drawer, rotation)).toBeVisible();
  await expect(failure).toHaveCount(0);
  await expect(ruleBox(drawer, backups)).toBeChecked();
  expect(reads).toEqual([null, null, backups.id, backups.id]);
});

test("custom rules the member can no longer read are withdrawn from the form, and no token is sent for them", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, [backups, rotation]);
  const reads = await mockRules(page, (after) => after ? { status: 404 } : { rules: [backups], nextAfter: backups.id });
  const drawer = await openPushForm(page, "Backup script");
  await ruleBox(drawer, backups).check();
  await drawer.getByRole("button", { name: "Load more custom rules" }).click();
  await expect(ruleBox(drawer, backups)).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await settleReads(page);
  expect(reads).toEqual([null, backups.id]);
  await drawer.getByRole("textbox", { name: /Name/ }).press("Enter");
  await expect(drawer).toBeVisible();
  expect(writes).toHaveLength(0);
});

test("custom rules read for another session are withdrawn from the form, and the session is read again", async ({ page }) => {
  await signIn(page);
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await mockTokens(page, [backups, rotation]);
  await mockRules(page, () => ({ rules: [backups], nextAfter: backups.id }));
  await page.route(/\/api\/custom-rules\?after=/, (route) =>
    route.fulfill({ json: { access: { ...operator, memberId: "someone-else" }, rules: [rotation], nextAfter: null } }));
  const drawer = await openPushForm(page, "Backup script");
  await ruleBox(drawer, backups).check();
  const before = sessionReads;
  await drawer.getByRole("button", { name: "Load more custom rules" }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(before);
  await expect(ruleBox(drawer, rotation)).toHaveCount(0);
});

test("refuses an oversized token with plain wording while keeping input, clears refusal on edit, and shows created rules before and after reload", async ({ page }) => {
  await signIn(page);
  let nextStatus: number | undefined = 413;
  const writes = await mockTokens(page, [backups, rotation], () => nextStatus);
  await mockRules(page, () => ({ rules: [backups, rotation], nextAfter: null }));
  const drawer = await openPushForm(page, "Backup script");
  await ruleBox(drawer, backups).check();
  await ruleBox(drawer, rotation).check();
  await drawer.getByRole("button", { name: "Create API token" }).click();

  const refusal = banner(drawer);
  await expect(refusal).toBeVisible();
  // It names what to do, and shows neither the status nor what the server said.
  await expect(refusal).toContainText(/fewer/i);
  await expect(refusal).toContainText(/another token/i);
  await expect(refusal).not.toContainText(/413|HTTP|length limit/i);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Backup script");
  await expect(ruleBox(drawer, backups)).toBeChecked();
  await expect(ruleBox(drawer, rotation)).toBeChecked();
  await expect(page.getByRole("alertdialog", { name: "New API token" })).toHaveCount(0);
  expect(writes).toHaveLength(1);

  // Choosing fewer rules clears the refusal, and the form can be sent again.
  await ruleBox(drawer, rotation).uncheck();
  await expect(refusal).toHaveCount(0);
  expect(writes).toHaveLength(1);

  // Submitting once accepted shows the token value once and names both chosen rules before and after reload.
  await ruleBox(drawer, rotation).check();
  nextStatus = undefined;
  await drawer.getByRole("button", { name: "Create API token" }).click();
  const valueDialog = page.getByRole("alertdialog", { name: "New API token" });
  await valueDialog.getByRole("checkbox", { name: "I stored this API token" }).check();
  await valueDialog.getByRole("button", { name: "Done" }).click();
  await expect(valueDialog).toBeHidden();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toMatchObject({ scopes: ["push_results"], customRules: [backups.id, rotation.id] });

  const row = page.getByRole("table", { name: "API tokens" }).getByRole("row").filter({ hasText: "Backup script" });
  await expect(row).toContainText(backups.title);
  await expect(row).toContainText(rotation.title);

  await page.reload();
  const reloaded = page.getByRole("table", { name: "API tokens" }).getByRole("row").filter({ hasText: "Backup script" });
  await expect(reloaded).toContainText(backups.title);
  await expect(reloaded).toContainText(rotation.title);
  expect(writes).toHaveLength(2);
});

test("changing only the scope to push results asks before the form is closed", async ({ page }) => {
  await signIn(page);
  await mockTokens(page, [backups]);
  await mockRules(page, () => ({ rules: [backups], nextAfter: null }));
  const drawer = await openPushForm(page);
  await expect(ruleBox(drawer, backups)).toBeVisible();

  await page.keyboard.press("Escape");
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await expect(discard).toBeVisible();
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(drawer).toBeVisible();

  // The form as it opened is no change.
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();
  await drawer.getByRole("checkbox", { name: /Push results/ }).uncheck();
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(discard).toHaveCount(0);
});

test("a custom rule's Create API token link opens the form with the push scope and that rule chosen", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, [backups, rotation]);
  await mockRules(page, () => ({ rules: [backups, rotation], nextAfter: null }));
  await page.goto(`/settings/api-tokens?create=push_results&rule=${encodeURIComponent(rotation.id)}`);
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await expect(drawer.getByRole("checkbox", { name: /Push results/ })).toBeChecked();
  await expect(drawer.getByRole("checkbox", { name: /Read status/ })).not.toBeChecked();
  await expect(ruleBox(drawer, rotation)).toBeChecked();
  await expect(ruleBox(drawer, backups)).not.toBeChecked();
  // The link opens the form once: its parameters leave the address.
  await expect(page).toHaveURL(/\/settings\/api-tokens$/);

  // Opened from the link and left as it opened, the form closes without asking to discard.
  await page.keyboard.press("Escape");
  await expect(drawer).toHaveCount(0);
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);

  // An unknown rule leaves the choice to the person; the token is sent for the rule they choose.
  await page.goto("/settings/api-tokens?create=push_results&rule=no.such-rule");
  await expect(drawer.getByRole("checkbox", { name: /Push results/ })).toBeChecked();
  await expect(ruleBox(drawer, backups)).not.toBeChecked();
  await expect(ruleBox(drawer, rotation)).not.toBeChecked();
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Backup script");
  await ruleBox(drawer, backups).check();
  await drawer.getByRole("button", { name: "Create API token" }).click();
  await expect(page.getByRole("alertdialog", { name: "New API token" })).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ name: "Backup script", scopes: ["push_results"], customRules: [backups.id] });
});

test("a custom rule's Create API token link chooses that rule when it is past the first page of rules", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, [backups, rotation]);
  const reads = await mockRules(page, (after) => (after === null
    ? { rules: [backups], nextAfter: backups.id }
    : { rules: [rotation], nextAfter: null }));
  await page.goto(`/settings/api-tokens?create=push_results&rule=${encodeURIComponent(rotation.id)}`);
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  // The rule is chosen without asking for more rules.
  await expect(ruleBox(drawer, rotation)).toBeChecked();
  await expect(ruleBox(drawer, backups)).not.toBeChecked();
  expect(reads).toEqual([null, backups.id]);
  await expect(drawer.getByRole("button", { name: "Load more custom rules" })).toHaveCount(0);

  await drawer.getByRole("textbox", { name: /Name/ }).fill("Key rotation script");
  await drawer.getByRole("button", { name: "Create API token" }).click();
  await expect(page.getByRole("alertdialog", { name: "New API token" })).toBeVisible();
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ name: "Key rotation script", scopes: ["push_results"], customRules: [rotation.id] });
});
