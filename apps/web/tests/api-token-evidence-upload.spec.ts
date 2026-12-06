import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { discardDialog } from "./support/discard";
import { fieldError } from "./support/fields";

type Row = components["schemas"]["ApiTokenRow"];
type Create = components["schemas"]["CreateApiToken"];
type Control = components["schemas"]["ApiTokenControl"];
type EvidenceRequest = components["schemas"]["ApiTokenEvidenceRequest"];

const tokensPath = /\/api\/api-tokens(?:\?|$)/;
const requestTargetsPath = /\/api\/api-tokens\/upload-targets\/evidence-requests(?:\?|$)/;
const controlTargetsPath = /\/api\/api-tokens\/upload-targets\/controls(?:\?|$)/;
const operator = { workspaceId: "token-upload-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };
const value = `oct_9f8e7d6c5b4a3921_${"c".repeat(64)}`;

const access: Control = { id: "12", title: "Quarterly access review" };
const keys: Control = { id: "15", title: "Signing key rotation" };
const backups: Control = { id: "18", title: "Backup restore testing" };
const accessRequest: EvidenceRequest = {
  id: "21", controlId: access.id, controlTitle: access.title, prompt: "Upload the signed March access review.",
};
const keysRequest: EvidenceRequest = {
  id: "22", controlId: keys.id, controlTitle: keys.title, prompt: "Upload the receipt of the December key rotation.",
};
const keysSecondRequest: EvidenceRequest = {
  id: "23", controlId: keys.id, controlTitle: keys.title, prompt: "Upload the approval of the January key rotation.",
};

type Answer<T> = { status: number } | { items: T[]; nextAfter: string | null };
type Refusal = { status: number; error: string };

async function signIn(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

/** Answers each read of one list of upload targets; `read` counts them from 1, and `reads` keeps each cursor. */
async function mockTargets<T>(page: Page, path: RegExp, key: "controls" | "evidenceRequests",
  answer: (after: string | null, read: number) => Answer<T>) {
  const reads: Array<string | null> = [];
  await page.route(path, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    reads.push(after);
    const result = answer(after, reads.length);
    if ("status" in result) return route.fulfill({ status: result.status, json: { error: "failed" } });
    return route.fulfill({ json: { access: operator, [key]: result.items, nextAfter: result.nextAfter } });
  });
  return reads;
}

const mockRequests = (page: Page, answer: (after: string | null, read: number) => Answer<EvidenceRequest>) =>
  mockTargets(page, requestTargetsPath, "evidenceRequests", answer);
const mockControls = (page: Page, answer: (after: string | null, read: number) => Answer<Control>) =>
  mockTargets(page, controlTargetsPath, "controls", answer);

function token(id: string, name: string, over: Partial<Row>): Row {
  return {
    id, name, scopes: ["upload_evidence"], hint: value.slice(0, 20), state: "active", customRules: [], controls: [],
    evidenceRequests: [], createdBy: olivia, createdAt: "2026-12-06T10:00:00Z", expiresAt: "2027-01-05T00:00:00Z",
    lastUsedAt: null, revokedAt: null, revokedBy: null, ...over,
  };
}

/**
 * The register and the creates it is sent. A created token names the controls and requests it was sent, as the server
 * reads them back; `refusals` answers the first creates, in order, before one is taken.
 */
async function mockTokens(page: Page, known: { controls: Control[]; requests: EvidenceRequest[] }, existing: Row[] = [],
  refusals: Refusal[] = []) {
  let tokens: Row[] = [...existing];
  const writes: Create[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Create = route.request().postDataJSON();
      writes.push(body);
      const refusal = refusals.shift();
      if (refusal) return route.fulfill({ status: refusal.status, json: { error: refusal.error } });
      const created = token("8", body.name, {
        scopes: body.scopes,
        controls: (body.controls ?? []).map((id) => known.controls.find((control) => control.id === id)!),
        evidenceRequests: (body.evidenceRequests ?? []).map((id) => known.requests.find((request) => request.id === id)!),
        expiresAt: `${body.expiresOn}T00:00:00Z`,
      });
      tokens = [created, ...tokens];
      return route.fulfill({ json: { access: operator, token: created, value } });
    }
    return route.fulfill({ json: { access: operator, tokens, nextAfter: null, expiry, requestsPerMinute: 60 } });
  });
  return writes;
}

/** The create form with the upload scope ticked in place of the default one. */
async function openUploadForm(page: Page, name?: string) {
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  if (name) await drawer.getByRole("textbox", { name: /Name/ }).fill(name);
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  return drawer;
}

/** The banner that carries a message: the drawer also holds an empty live region with the same role. */
function banner(drawer: Locator) {
  return drawer.getByRole("alert").filter({ hasText: /\S/ });
}

/** One of the two lists; a control's title also names its evidence requests, so a box is found inside its list. */
function requestBox(drawer: Locator, request: EvidenceRequest) {
  return drawer.getByRole("group", { name: /^Evidence requests/ }).getByRole("checkbox", { name: new RegExp(request.controlTitle) });
}

function controlBox(drawer: Locator, control: Control) {
  return drawer.getByRole("group", { name: /^Controls/ }).getByRole("checkbox", { name: new RegExp(control.title) });
}

function createButton(drawer: Locator) {
  return drawer.getByRole("button", { name: "Create API token" });
}

async function finish(page: Page) {
  const valueDialog = page.getByRole("alertdialog", { name: "New API token" });
  await valueDialog.getByRole("checkbox", { name: "I stored this API token" }).check();
  await valueDialog.getByRole("button", { name: "Done" }).click();
  await expect(valueDialog).toBeHidden();
}

test("a token that uploads evidence is created for the evidence requests and controls chosen", { tag: "@matrix" }, async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access, keys], requests: [accessRequest, keysRequest] });
  await mockRequests(page, () => ({ items: [accessRequest, keysRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access, keys], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  // A request names its control and what it asks for; neither list shows an identifier.
  await expect(requestBox(drawer, accessRequest)).toBeVisible();
  await expect(drawer.getByText(accessRequest.prompt, { exact: true })).toBeVisible();
  await expect(drawer).not.toContainText(accessRequest.id);
  await expect(controlBox(drawer, access)).toBeVisible();
  const scan = await scanAccessibility(page, (axe) => axe.include("dialog").withTags(["wcag2a", "wcag2aa", "wcag22aa"]));
  expect(scan.violations).toEqual([]);

  await requestBox(drawer, keysRequest).check();
  await controlBox(drawer, access).check();
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    name: "Evidence uploader", scopes: ["upload_evidence"], evidenceRequests: [keysRequest.id], controls: [access.id],
  });
  expect(writes[0]).not.toHaveProperty("customRules");
});

test("a token that uploads evidence is not created until a request or a control is chosen", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] });
  await mockRequests(page, () => ({ items: [accessRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await createButton(drawer).click();
  // The refusal names the field, and nothing is sent.
  await expect(fieldError(drawer, /\S/)).toHaveCount(1);
  await expect(drawer).toBeVisible();
  expect(writes).toEqual([]);

  // Either list is enough, and choosing clears the refusal.
  await controlBox(drawer, access).check();
  await expect(fieldError(drawer, /\S/)).toHaveCount(0);
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ scopes: ["upload_evidence"], controls: [access.id] });
});

test("a token with no scope to upload sends neither list, also after targets were chosen", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] });
  await mockRequests(page, () => ({ items: [accessRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Status dashboard");
  await requestBox(drawer, accessRequest).check();
  await controlBox(drawer, access).check();
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).uncheck();
  await expect(drawer.getByRole("group", { name: /^Controls/ })).toHaveCount(0);
  await expect(drawer.getByRole("group", { name: /^Evidence requests/ })).toHaveCount(0);
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ name: "Status dashboard", scopes: ["read_status"] });
  expect(writes[0]).not.toHaveProperty("controls");
  expect(writes[0]).not.toHaveProperty("evidenceRequests");
});

test("the next page of evidence requests and of controls is read on demand, keeping what was chosen", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access, keys], requests: [accessRequest, keysRequest] });
  const requestReads = await mockRequests(page, (after) => after
    ? { items: [keysRequest], nextAfter: null } : { items: [accessRequest], nextAfter: accessRequest.id });
  const controlReads = await mockControls(page, (after) => after
    ? { items: [keys], nextAfter: null } : { items: [access], nextAfter: access.id });
  const drawer = await openUploadForm(page, "Evidence uploader");
  await requestBox(drawer, accessRequest).check();
  await controlBox(drawer, access).check();
  await expect(requestBox(drawer, keysRequest)).toHaveCount(0);
  await expect(controlBox(drawer, keys)).toHaveCount(0);

  await drawer.getByRole("button", { name: "Load more evidence requests" }).click();
  await expect(requestBox(drawer, keysRequest)).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Load more evidence requests" })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Load more controls" }).click();
  await expect(controlBox(drawer, keys)).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Load more controls" })).toHaveCount(0);
  expect(requestReads).toEqual([null, accessRequest.id]);
  expect(controlReads).toEqual([null, access.id]);
  await expect(requestBox(drawer, accessRequest)).toBeChecked();
  await expect(controlBox(drawer, access)).toBeChecked();

  // A choice on a later page is sent with the ones made before it.
  await requestBox(drawer, keysRequest).check();
  await controlBox(drawer, keys).check();
  await createButton(drawer).click();
  await finish(page);
  expect(writes[0]).toMatchObject({
    evidenceRequests: [accessRequest.id, keysRequest.id], controls: [access.id, keys.id],
  });
});

test("a failed read of the evidence requests shows a Retry that reads them again, with the controls still chosen", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] });
  const requestReads = await mockRequests(page, (_after, read) => read === 1
    ? { status: 500 } : { items: [accessRequest], nextAfter: null });
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  const failure = banner(drawer);
  await expect(failure).toBeVisible();
  await expect(requestBox(drawer, accessRequest)).toHaveCount(0);
  await controlBox(drawer, access).check();
  expect(writes).toEqual([]);

  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(requestBox(drawer, accessRequest)).toBeVisible();
  await expect(failure).toHaveCount(0);
  expect(requestReads).toEqual([null, null]);
  await expect(controlBox(drawer, access)).toBeChecked();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Evidence uploader");
});

test("a failed read of the next controls keeps those shown and a Retry loads the rest", async ({ page }) => {
  await signIn(page);
  await mockTokens(page, { controls: [access, keys], requests: [] });
  await mockRequests(page, () => ({ items: [], nextAfter: null }));
  const controlReads = await mockControls(page, (after, read) => {
    if (!after) return { items: [access], nextAfter: access.id };
    return read === 2 ? { status: 500 } : { items: [keys], nextAfter: null };
  });
  const drawer = await openUploadForm(page, "Evidence uploader");
  await controlBox(drawer, access).check();
  await drawer.getByRole("button", { name: "Load more controls" }).click();
  const failure = banner(drawer);
  await expect(failure).toBeVisible();
  await expect(controlBox(drawer, access)).toBeChecked();
  await expect(controlBox(drawer, keys)).toHaveCount(0);

  await drawer.getByRole("button", { name: "Retry" }).click();
  await expect(controlBox(drawer, keys)).toBeVisible();
  await expect(failure).toHaveCount(0);
  await expect(controlBox(drawer, access)).toBeChecked();
  expect(controlReads).toEqual([null, access.id, access.id]);
});

test("a list of requests the server answers in the wrong shape is a failed read, not a broken list", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [] });
  await mockRequests(page, () => ({ items: [{ ...accessRequest, id: "not-an-identifier" }], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await expect(banner(drawer)).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(requestBox(drawer, accessRequest)).toHaveCount(0);
  // The controls read on their own, and the token can still be made for one of them.
  await controlBox(drawer, access).check();
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]!.controls).toEqual([access.id]);
});

test("a token that uploads evidence is not created while there is nothing to choose, and says so", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [], requests: [] });
  const requestReads = await mockRequests(page, () => ({ items: [], nextAfter: null }));
  const controlReads = await mockControls(page, () => ({ items: [], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await expect(drawer.getByRole("heading", { level: 3 })).toHaveCount(2);
  const submit = createButton(drawer);
  await expect(submit).toBeDisabled();
  // The footer says why the primary does not act.
  await expect(drawer.getByRole("status").filter({ hasText: /\S/ })).toHaveCount(1);
  await drawer.getByRole("textbox", { name: /Name/ }).press("Enter");
  await expect(drawer).toBeVisible();
  expect(writes).toEqual([]);
  expect(requestReads).toEqual([null]);
  expect(controlReads).toEqual([null]);

  // Reading status needs no target: the primary acts again once that scope is back.
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).uncheck();
  await expect(submit).toBeEnabled();
});

test("targets the member can no longer read are withdrawn from the form, and none of them is sent", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest, keysRequest] });
  await mockRequests(page, (after) => after
    ? { status: 404 } : { items: [accessRequest], nextAfter: accessRequest.id });
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await requestBox(drawer, accessRequest).check();
  await controlBox(drawer, access).check();
  await drawer.getByRole("button", { name: "Load more evidence requests" }).click();
  await expect(requestBox(drawer, accessRequest)).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await expect(controlBox(drawer, access)).toBeChecked();

  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]!.evidenceRequests ?? []).toEqual([]);
  expect(writes[0]!.controls).toEqual([access.id]);
});

test("a server refusal of the chosen targets is told plainly in the form, which keeps its input", async ({ page }) => {
  await signIn(page);
  const refusals: Refusal[] = [
    { status: 400, error: "invalid_evidence_targets" },
    { status: 422, error: "unknown_evidence_target" },
    { status: 500, error: "token_unavailable" },
  ];
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] }, [], refusals);
  await mockRequests(page, () => ({ items: [accessRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await requestBox(drawer, accessRequest).check();
  await controlBox(drawer, access).check();

  const messages: string[] = [];
  for (const attempt of [1, 2, 3]) {
    await createButton(drawer).click();
    const refusal = banner(drawer);
    await expect(refusal).toBeVisible();
    // It says what to do, and shows neither the status nor the code the server answered.
    await expect(refusal).not.toContainText(/400|422|500|invalid_evidence_targets|unknown_evidence_target|token_unavailable|HTTP/i);
    messages.push(await refusal.innerText());
    await expect(drawer).toBeVisible();
    await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Evidence uploader");
    await expect(requestBox(drawer, accessRequest)).toBeChecked();
    await expect(controlBox(drawer, access)).toBeChecked();
    expect(writes).toHaveLength(attempt);
    // Choosing again clears the refusal.
    await controlBox(drawer, access).uncheck();
    await expect(refusal).toHaveCount(0);
    await controlBox(drawer, access).check();
  }
  expect(new Set(messages).size).toBe(3);
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(4);
});

test("what was chosen counts as input: closing the form asks first, and the choices stay while the scope is off", async ({ page }) => {
  await signIn(page);
  await mockTokens(page, { controls: [access], requests: [accessRequest] });
  await mockRequests(page, () => ({ items: [accessRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page);
  await controlBox(drawer, access).check();

  // Back on the scope the form opened with, the choice is still input.
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).uncheck();
  await page.keyboard.press("Escape");
  await expect(discardDialog(page)).toBeVisible();
  await discardDialog(page).getByRole("button", { name: "Keep editing" }).click();
  await expect(drawer).toBeVisible();

  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await expect(controlBox(drawer, access)).toBeChecked();
});

test("the register names the controls and evidence requests a token uploads to, then and after a reload", async ({ page }) => {
  await signIn(page);
  const known = { controls: [access, keys], requests: [accessRequest, keysRequest] };
  const writes = await mockTokens(page, known, [
    token("9", "Key receipts", { evidenceRequests: [keysRequest, keysSecondRequest], controls: [backups] }),
    token("7", "Nightly export", { scopes: ["read_status"] }),
  ]);
  await mockRequests(page, () => ({ items: [accessRequest, keysRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access, keys], nextAfter: null }));
  await page.goto("/tokens");
  const table = page.getByRole("table", { name: "API tokens" });
  const existing = table.getByRole("row").filter({ hasText: "Key receipts" });
  await expect(existing).toContainText(backups.title);
  // Two requests of one control read as the control once, with how many; a request's prompt is not repeated.
  await expect(existing).toContainText(keys.title);
  await expect(existing).toContainText(/2 evidence requests/);
  await expect(existing).not.toContainText(keysRequest.prompt);
  await expect(existing).not.toContainText(keysRequest.id);
  const status = table.getByRole("row").filter({ hasText: "Nightly export" });
  await expect(status).not.toContainText(/Upload evidence/);

  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Evidence uploader");
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await requestBox(drawer, accessRequest).check();
  await controlBox(drawer, keys).check();
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);

  const created = table.getByRole("row").filter({ hasText: "Evidence uploader" });
  await expect(created).toContainText(/Upload evidence/);
  await expect(created).toContainText(access.title);
  await expect(created).toContainText(keys.title);

  // The register the server answers next carries the same targets.
  await page.reload();
  const reloaded = page.getByRole("table", { name: "API tokens" }).getByRole("row").filter({ hasText: "Evidence uploader" });
  await expect(reloaded).toContainText(access.title);
  await expect(reloaded).toContainText(keys.title);
  expect(writes).toHaveLength(1);
});

test("a chosen target that vanishes on refetch is dropped from submission and does not leave the form dirty", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access, keys], requests: [accessRequest, keysRequest] });
  const requestReads = await mockRequests(page, (_after, read) => read === 1
    ? { items: [accessRequest, keysRequest], nextAfter: null }
    : { items: [accessRequest], nextAfter: null });
  const controlReads = await mockControls(page, (_after, read) => read === 1
    ? { items: [access, keys], nextAfter: null }
    : { items: [access], nextAfter: null });
  const drawer = await openUploadForm(page, "Evidence uploader");
  await requestBox(drawer, accessRequest).check();
  await requestBox(drawer, keysRequest).check();
  await controlBox(drawer, keys).check();

  // Window refocus triggers a background refetch in which keysRequest and keys vanished.
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });
  await expect.poll(() => requestReads.length).toBeGreaterThanOrEqual(2);
  await expect.poll(() => controlReads.length).toBeGreaterThanOrEqual(2);
  await expect(requestBox(drawer, keysRequest)).toHaveCount(0);
  await expect(controlBox(drawer, keys)).toHaveCount(0);
  await expect(requestBox(drawer, accessRequest)).toBeChecked();

  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]!.evidenceRequests).toEqual([accessRequest.id]);
  expect(writes[0]!.controls).toEqual([]);

  // Selecting only a target that vanishes, then restoring default scopes, leaves no unsaved input.
  await page.route(requestTargetsPath, (route) => {
    const first = requestReads.length === 2;
    requestReads.push(null);
    return route.fulfill({
      json: { access: operator, evidenceRequests: first ? [keysRequest] : [], nextAfter: null },
    });
  });
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const second = page.getByRole("dialog", { name: "Create API token", exact: true });
  await second.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await second.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await requestBox(second, keysRequest).check();
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });
  await expect.poll(() => requestReads.length).toBeGreaterThanOrEqual(4);
  await expect(requestBox(second, keysRequest)).toHaveCount(0);
  await second.getByRole("checkbox", { name: /Read status/ }).check();
  await second.getByRole("checkbox", { name: /Upload evidence/ }).uncheck();
  await page.keyboard.press("Escape");
  await expect(second).toHaveCount(0);
  await expect(discardDialog(page)).toHaveCount(0);
});

test("a failed refetch over cached pages shows an error banner with Retry and recovers, for both non-empty and empty lists", async ({ page }) => {
  await signIn(page);
  await mockTokens(page, { controls: [access], requests: [accessRequest] });
  const requestReads = await mockRequests(page, (_after, read) => {
    if (read === 1) return { items: [], nextAfter: null };
    if (read === 2) return { status: 500 };
    return { items: [accessRequest], nextAfter: null };
  });
  const controlReads = await mockControls(page, (_after, read) => {
    if (read === 1) return { items: [access], nextAfter: null };
    if (read === 2) return { status: 500 };
    return { items: [access], nextAfter: null };
  });
  const drawer = await openUploadForm(page, "Evidence uploader");
  await expect(controlBox(drawer, access)).toBeVisible();
  await expect(banner(drawer)).toHaveCount(0);

  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });
  await expect.poll(() => requestReads.length).toBeGreaterThanOrEqual(2);
  await expect.poll(() => controlReads.length).toBeGreaterThanOrEqual(2);
  await expect(drawer.getByRole("button", { name: "Retry loading evidence requests" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Retry loading controls" })).toBeVisible();
  await expect(controlBox(drawer, access)).toBeVisible();

  await drawer.getByRole("button", { name: "Retry loading evidence requests" }).click();
  await expect(requestBox(drawer, accessRequest)).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Retry loading evidence requests" })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Retry loading controls" }).click();
  await expect(drawer.getByRole("button", { name: "Retry loading controls" })).toHaveCount(0);
});

test("two waiting evidence requests on the same control expose distinct accessible checkbox names", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [keys], requests: [keysRequest, keysSecondRequest] });
  await mockRequests(page, () => ({ items: [keysRequest, keysSecondRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [keys], nextAfter: null }));
  const drawer = await openUploadForm(page, "Key uploader");
  const requestGroup = drawer.getByRole("group", { name: /^Evidence requests/ });
  const firstBox = requestGroup.getByRole("checkbox", { name: new RegExp(keysRequest.prompt) });
  const secondBox = requestGroup.getByRole("checkbox", { name: new RegExp(keysSecondRequest.prompt) });
  await expect(firstBox).toBeVisible();
  await expect(secondBox).toBeVisible();
  await secondBox.check();
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]!.evidenceRequests).toEqual([keysSecondRequest.id]);
});

test("upload targets read for another session are withdrawn, never sent, and revalidate the session", async ({ page }) => {
  await signIn(page);
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  const writes = await mockTokens(page, { controls: [access, keys], requests: [accessRequest, keysRequest] });
  await mockRequests(page, () => ({ items: [accessRequest], nextAfter: accessRequest.id }));
  await page.route(/\/api\/api-tokens\/upload-targets\/evidence-requests\?after=/, (route) =>
    route.fulfill({ json: { access: { ...operator, memberId: "someone-else" }, evidenceRequests: [keysRequest], nextAfter: null } }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await requestBox(drawer, accessRequest).check();
  const before = sessionReads;
  await drawer.getByRole("button", { name: "Load more evidence requests" }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(before);
  await expect(requestBox(drawer, accessRequest)).toHaveCount(0);
  await expect(requestBox(drawer, keysRequest)).toHaveCount(0);
  expect(writes).toHaveLength(0);
});

test("upload targets refused with 403 are withdrawn, never sent, and trigger the session refusal path", async ({ page }) => {
  await signIn(page);
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] });
  await mockRequests(page, () => ({ items: [accessRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: access.id }));
  await page.route(/\/api\/api-tokens\/upload-targets\/controls\?after=/, (route) =>
    route.fulfill({ status: 403, json: { error: "role_not_allowed" } }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await controlBox(drawer, access).check();
  const before = sessionReads;
  await drawer.getByRole("button", { name: "Load more controls" }).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(before);
  await expect(controlBox(drawer, access)).toHaveCount(0);
  expect(writes).toHaveLength(0);
});

test("when both target lists fail to load, each exposes its own distinguishable Retry button with loading feedback", async ({ page }) => {
  await signIn(page);
  await mockTokens(page, { controls: [access], requests: [accessRequest] });
  let releaseControls!: () => void;
  const controlPending = new Promise<void>((resolve) => { releaseControls = resolve; });
  let controlCalls = 0;
  await mockRequests(page, (_after, read) => read === 1
    ? { status: 500 } : { items: [accessRequest], nextAfter: null });
  await page.route(controlTargetsPath, async (route) => {
    controlCalls += 1;
    if (controlCalls === 1) return route.fulfill({ status: 500, json: { error: "failed" } });
    await controlPending;
    return route.fulfill({ json: { access: operator, controls: [access], nextAfter: null } });
  });
  const drawer = await openUploadForm(page, "Evidence uploader");
  const retryRequests = drawer.getByRole("button", { name: "Retry loading evidence requests" });
  const retryControls = drawer.getByRole("button", { name: "Retry loading controls" });
  await expect(retryRequests).toBeVisible();
  await expect(retryControls).toBeVisible();

  await retryControls.click();
  await expect(drawer.getByRole("status", { name: "Loading controls" })).toBeVisible();
  await expect(retryRequests).toBeVisible();
  releaseControls();
  await expect(controlBox(drawer, access)).toBeVisible();
  await expect(retryControls).toHaveCount(0);
  await expect(retryRequests).toBeVisible();
  await retryRequests.click();
  await expect(requestBox(drawer, accessRequest)).toBeVisible();
});

test("upload scope and target lists follow the member's served capabilities", async ({ page }) => {
  const pureAdmin: WorkspaceAccess = {
    workspaceId: operator.workspaceId, memberId: "admin-only", role: "operator", presets: ["administrator"],
    capabilities: [{ capability: "workspace_administration", reach: "workspace" }],
  };
  const adminContributor: WorkspaceAccess = {
    workspaceId: operator.workspaceId, memberId: "admin-contrib", role: "operator",
    presets: ["administrator", "contributor"],
    capabilities: [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "contribution", reach: "assigned_work" },
    ],
  };
  let currentAccess: WorkspaceAccess = pureAdmin;
  await page.route("**/api/session", (route) => route.fulfill({ json: currentAccess }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const writes: Create[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Create = route.request().postDataJSON();
      writes.push(body);
      const created = token("19", body.name, {
        scopes: body.scopes,
        evidenceRequests: (body.evidenceRequests ?? []).map(() => accessRequest),
        expiresAt: `${body.expiresOn}T00:00:00Z`,
      });
      return route.fulfill({ json: { access: currentAccess, token: created, value } });
    }
    return route.fulfill({ json: { access: currentAccess, tokens: [], nextAfter: null, expiry, requestsPerMinute: 60 } });
  });
  let controlCalls = 0;
  let requestCalls = 0;
  await page.route(controlTargetsPath, (route) => {
    controlCalls += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  await page.route(requestTargetsPath, (route) => {
    requestCalls += 1;
    return route.fulfill({ json: { access: currentAccess, evidenceRequests: [accessRequest], nextAfter: null } });
  });

  // Pure Administrator sees no Upload evidence scope and calls neither target list.
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const adminDrawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await expect(adminDrawer.getByRole("checkbox", { name: /Read status/ })).toBeVisible();
  await expect(adminDrawer.getByRole("checkbox", { name: /Upload evidence/ })).toHaveCount(0);
  expect(controlCalls).toBe(0);
  expect(requestCalls).toBe(0);

  // Administrator + Contributor sees Upload evidence and Evidence requests only, never fetches Controls.
  currentAccess = adminContributor;
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const contribDrawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await contribDrawer.getByRole("textbox", { name: /Name/ }).fill("Contributor uploader");
  await contribDrawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await contribDrawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await expect(requestBox(contribDrawer, accessRequest)).toBeVisible();
  await expect(contribDrawer.getByRole("group", { name: /^Controls/ })).toHaveCount(0);
  expect(controlCalls).toBe(0);
  expect(requestCalls).toBe(1);
  await requestBox(contribDrawer, accessRequest).check();
  await createButton(contribDrawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ scopes: ["upload_evidence"], evidenceRequests: [accessRequest.id], controls: [] });
});

test("a 422 unknown_evidence_target refusal keeps the register and drawer input, reloads target lists, and lets creation recover", async ({ page }) => {
  const adminControlOwner: WorkspaceAccess = {
    workspaceId: operator.workspaceId, memberId: "owner", role: "operator",
    presets: ["administrator", "control_owner"],
    capabilities: [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "contribution", reach: "own_controls" },
    ],
  };
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: adminControlOwner });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  const existing = token("7", "Nightly export", { scopes: ["read_status"] });
  let tokens: Row[] = [existing];
  let registerReads = 0;
  const writes: Create[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Create = route.request().postDataJSON();
      writes.push(body);
      if (writes.length === 1) {
        return route.fulfill({ status: 422, json: { error: "unknown_evidence_target" } });
      }
      const created = token("8", body.name, {
        scopes: body.scopes,
        controls: (body.controls ?? []).map((id) => [access, keys].find((control) => control.id === id)!),
        evidenceRequests: (body.evidenceRequests ?? []).map((id) => [accessRequest, keysRequest].find((request) => request.id === id)!),
        expiresAt: `${body.expiresOn}T00:00:00Z`,
      });
      tokens = [created, ...tokens];
      return route.fulfill({ json: { access: adminControlOwner, token: created, value } });
    }
    registerReads += 1;
    return route.fulfill({ json: { access: adminControlOwner, tokens, nextAfter: null, expiry, requestsPerMinute: 60 } });
  });
  const requestReads = await mockRequests(page, (_after, read) => read === 1
    ? { items: [accessRequest, keysRequest], nextAfter: null }
    : { items: [accessRequest], nextAfter: null });
  const controlReads = await mockControls(page, (_after, read) => read === 1
    ? { items: [access, keys], nextAfter: null }
    : { items: [access], nextAfter: null });

  await page.goto("/tokens");
  await expect(page.getByRole("table", { name: "API tokens" }).getByText("Nightly export")).toBeVisible();
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Evidence uploader");
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await requestBox(drawer, accessRequest).check();
  await requestBox(drawer, keysRequest).check();
  await controlBox(drawer, access).check();
  await controlBox(drawer, keys).check();
  await drawer.getByLabel("Expires on (UTC)").fill("1 Feb 2027");
  await drawer.getByRole("textbox", { name: /Name/ }).click();

  const sessionReadsBeforeSubmit = sessionReads;
  await createButton(drawer).click();

  // Both target lists reload and drop the reassigned request and moved control while keeping the refusal and form input.
  await expect.poll(() => requestReads.length).toBe(2);
  await expect.poll(() => controlReads.length).toBe(2);
  const refusal = banner(drawer);
  await expect(refusal).toBeVisible();
  await expect(refusal).not.toContainText(/422|403|unknown_evidence_target|role_not_allowed|HTTP/i);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Evidence uploader");
  await expect(drawer.getByRole("checkbox", { name: /Read status/ })).not.toBeChecked();
  await expect(drawer.getByRole("checkbox", { name: /Upload evidence/ })).toBeChecked();
  await expect(requestBox(drawer, accessRequest)).toBeChecked();
  await expect(requestBox(drawer, keysRequest)).toHaveCount(0);
  await expect(controlBox(drawer, access)).toBeChecked();
  await expect(controlBox(drawer, keys)).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "API tokens unavailable", exact: true })).toHaveCount(0);
  expect(sessionReads).toBe(sessionReadsBeforeSubmit);
  expect(registerReads).toBe(1);
  expect(writes).toHaveLength(1);

  // Submitting again sends only the remaining eligible targets with the preserved name and expiry, and the existing register stays intact.
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(2);
  expect(writes[1]).toMatchObject({
    name: "Evidence uploader",
    scopes: ["upload_evidence"],
    evidenceRequests: [accessRequest.id],
    controls: [access.id],
    expiresOn: "2027-02-01",
  });
  const table = page.getByRole("table", { name: "API tokens" });
  await expect(table.getByText("Nightly export")).toBeVisible();
  await expect(table.getByText("Evidence uploader")).toBeVisible();
  expect(registerReads).toBe(1);
});

test("a 422 unknown_evidence_target refusal reloads only the target lists the member's capabilities expose", async ({ page }) => {
  const adminContributor: WorkspaceAccess = {
    workspaceId: operator.workspaceId, memberId: "admin-contrib", role: "operator",
    presets: ["administrator", "contributor"],
    capabilities: [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "contribution", reach: "assigned_work" },
    ],
  };
  await page.route("**/api/session", (route) => route.fulfill({ json: adminContributor }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const existing = token("7", "Nightly export", { scopes: ["read_status"] });
  const writes: Create[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      writes.push(route.request().postDataJSON());
      return route.fulfill({ status: 422, json: { error: "unknown_evidence_target" } });
    }
    return route.fulfill({ json: { access: adminContributor, tokens: [existing], nextAfter: null, expiry, requestsPerMinute: 60 } });
  });
  let controlCalls = 0;
  await page.route(controlTargetsPath, (route) => {
    controlCalls += 1;
    return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
  });
  let requestCalls = 0;
  await page.route(requestTargetsPath, (route) => {
    requestCalls += 1;
    const items = requestCalls === 1 ? [accessRequest, keysRequest] : [accessRequest];
    return route.fulfill({ json: { access: adminContributor, evidenceRequests: items, nextAfter: null } });
  });

  await page.goto("/tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Contributor uploader");
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await requestBox(drawer, keysRequest).check();
  await createButton(drawer).click();

  await expect.poll(() => requestCalls).toBe(2);
  await expect(banner(drawer)).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Contributor uploader");
  await expect(requestBox(drawer, keysRequest)).toHaveCount(0);
  await expect(requestBox(drawer, accessRequest)).toBeVisible();
  expect(controlCalls).toBe(0);
  expect(writes).toHaveLength(1);
});

test("a 403 refusal on token creation still triggers the access-refusal path and withdraws the register and drawer", async ({ page }) => {
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const existing = token("7", "Nightly export", { scopes: ["read_status"] });
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] }, [existing], [
    { status: 403, error: "role_not_allowed" },
  ]);
  const requestReads = await mockRequests(page, () => ({ items: [accessRequest], nextAfter: null }));
  const controlReads = await mockControls(page, () => ({ items: [access], nextAfter: null }));

  await page.goto("/tokens");
  await expect(page.getByRole("table", { name: "API tokens" }).getByText("Nightly export")).toBeVisible();
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Evidence uploader");
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await requestBox(drawer, accessRequest).check();

  const before = sessionReads;
  await createButton(drawer).click();

  await expect.poll(() => sessionReads).toBeGreaterThan(before);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Create API token", exact: true })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "API tokens" })).toHaveCount(0);
  expect(requestReads).toHaveLength(1);
  expect(controlReads).toHaveLength(1);
  expect(writes).toHaveLength(1);
});
