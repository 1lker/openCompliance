import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { discardDialog } from "./support/discard";
import { fieldError } from "./support/fields";
import { settleReads } from "./support/settledReads";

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

/** The picker's reads carry the text typed, blank included: they search, they do not page the list. */
function searchText(url: string) {
  return new URL(url).searchParams.get("q");
}

/**
 * A mocked server's search: with blank text the first page, as the list's own read; with text the targets on every
 * page whose words hold it, ignoring case.
 */
function searchAnswer<T>(answer: (after: string | null, read: number) => Answer<T>, text: string): Answer<T> {
  if (!text.trim()) return answer(null, 1000);
  const items: T[] = [];
  let after: string | null = null;
  for (let pageNumber = 0; pageNumber < 10; pageNumber += 1) {
    const next = answer(after, 1000);
    if ("status" in next) return next;
    items.push(...next.items);
    if (!next.nextAfter) break;
    after = next.nextAfter;
  }
  const words = text.trim().toLowerCase();
  return { items: items.filter((item) => JSON.stringify(item).toLowerCase().includes(words)), nextAfter: null };
}

/** The text of each picker search a list's mock answered, by the reads `mockTargets` returned for it. */
const searchesOf = new WeakMap<Array<string | null>, string[]>();

/**
 * Answers each read of one list of upload targets; `read` counts them from 1, and `reads` keeps each cursor. The
 * picker's searches are answered apart, and `searchesOf(reads)` keeps their text.
 */
async function mockTargets<T>(page: Page, path: RegExp, key: "controls" | "evidenceRequests",
  answer: (after: string | null, read: number) => Answer<T>) {
  const reads: Array<string | null> = [];
  const searches: string[] = [];
  searchesOf.set(reads, searches);
  await page.route(path, (route) => {
    const text = searchText(route.request().url());
    if (text !== null) {
      searches.push(text);
      const found = searchAnswer(answer, text);
      if ("status" in found) return route.fulfill({ status: found.status, json: { error: "failed" } });
      return route.fulfill({ json: { access: operator, [key]: found.items, nextAfter: found.nextAfter } });
    }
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
    id, name, scopes: ["upload_evidence"], allowsChanges: false, hint: value.slice(0, 20), state: "active", customRules: [],
    controls: [],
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

type List = "Evidence requests" | "Controls";

/** One of the two pickers. */
function picker(drawer: Locator, list: List) {
  return drawer.getByRole("combobox", { name: new RegExp(`^${list}`) });
}

const escaped = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** Chooses a target as a person does: types its name into its picker and picks the option the server answered. */
async function choose(drawer: Locator, list: List, label: string) {
  const field = picker(drawer, list);
  await field.click();
  // Pick from the server's answer to this text: an option clicked while the list still shows the blank search's
  // answer is replaced when the answer lands, and the click is lost.
  const answered = drawer.page().waitForResponse((response) => searchText(response.url()) === label, { timeout: 5_000 })
    .catch(() => null);
  await field.fill(label);
  await answered;
  await drawer.page().getByRole("option", { name: new RegExp(`^${escaped(label)}`) }).click();
  await expect(chosen(drawer, label)).toBeVisible();
  await closeList(field);
}

/** The list stays open for another choice; Escape closes it, as a person does before the next field. */
async function closeList(field: Locator) {
  const list = field.page().getByRole("listbox");
  if (await list.isVisible()) {
    await field.press("Escape");
    await expect(list).toBeHidden();
  }
}

/** A chosen target, by the button that removes it: a request is named by its prompt, a control by its title. */
function chosen(drawer: Locator, label: string) {
  return drawer.getByRole("button", { name: `Remove ${label}`, exact: true });
}

const chooseRequest = (drawer: Locator, request: EvidenceRequest) => choose(drawer, "Evidence requests", request.prompt);
const chooseControl = (drawer: Locator, control: Control) => choose(drawer, "Controls", control.title);

function createButton(drawer: Locator) {
  return drawer.getByRole("button", { name: "Create API token" });
}

async function finish(page: Page) {
  const valueDialog = page.getByRole("alertdialog", { name: "New API token" });
  await valueDialog.getByRole("checkbox", { name: "I stored this API token" }).check();
  await valueDialog.getByRole("button", { name: "Done" }).click();
  await expect(valueDialog).toBeHidden();
}

test("a token that uploads evidence is created for the evidence requests and controls chosen", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, {
    controls: [access, keys],
    requests: [accessRequest, keysRequest, keysSecondRequest],
  });
  await mockRequests(page, () => ({ items: [accessRequest, keysRequest, keysSecondRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access, keys], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  // A request names what it asks for and its control; neither picker shows an identifier.
  await picker(drawer, "Evidence requests").click();
  const firstKeys = page.getByRole("option", { name: new RegExp(`^${escaped(keysRequest.prompt)}`) });
  const secondKeys = page.getByRole("option", { name: new RegExp(`^${escaped(keysSecondRequest.prompt)}`) });
  // Two waiting evidence requests on the same control are two distinct options, each with its control under it.
  await expect(firstKeys).toBeVisible();
  await expect(secondKeys).toBeVisible();
  await expect(secondKeys).toContainText(keys.title);
  await expect(page.getByRole("listbox")).not.toContainText(accessRequest.id);
  await secondKeys.click();
  await expect(chosen(drawer, keysSecondRequest.prompt)).toBeVisible();
  await closeList(picker(drawer, "Evidence requests"));
  await expect(chosen(drawer, keysRequest.prompt)).toHaveCount(0);
  await chooseControl(drawer, access);
  await expect(drawer).not.toContainText(access.id);
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    name: "Evidence uploader", scopes: ["upload_evidence"], evidenceRequests: [keysSecondRequest.id], controls: [access.id],
  });
  expect(writes[0]).not.toHaveProperty("customRules");
});

test("a token that uploads evidence is not created while there is nothing to choose or until a target is chosen", async ({ page }) => {
  await signIn(page);
  let hasTargets = false;
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] });
  const requestReads = await mockRequests(page, () => ({ items: hasTargets ? [accessRequest] : [], nextAfter: null }));
  const controlReads = await mockControls(page, () => ({ items: hasTargets ? [access] : [], nextAfter: null }));

  // Empty target lists disable creation, explain why, block Enter, and re-enable when Upload evidence is unchecked.
  const emptyDrawer = await openUploadForm(page, "Evidence uploader");
  await expect(emptyDrawer.getByRole("heading", { level: 3 })).toHaveCount(2);
  const emptySubmit = createButton(emptyDrawer);
  await expect(emptySubmit).toBeDisabled();
  await expect(emptyDrawer.locator('[role="status"]:not([data-oc-empty-state] [role="status"])').filter({ hasText: /\S/ })).toHaveCount(1);
  await emptyDrawer.getByRole("textbox", { name: /Name/ }).press("Enter");
  await expect(emptyDrawer).toBeVisible();
  expect(writes).toEqual([]);
  expect(requestReads).toEqual([null]);
  expect(controlReads).toEqual([null]);

  await emptyDrawer.getByRole("checkbox", { name: /Read status/ }).check();
  await emptyDrawer.getByRole("checkbox", { name: /Upload evidence/ }).uncheck();
  await expect(emptySubmit).toBeEnabled();

  // With targets available, creating without choosing one shows a field error and sends nothing until one is ticked.
  hasTargets = true;
  const drawer = await openUploadForm(page, "Evidence uploader");
  await createButton(drawer).click();
  await expect(fieldError(drawer, /\S/)).toHaveCount(1);
  await expect(drawer).toBeVisible();
  expect(writes).toEqual([]);

  await chooseControl(drawer, access);
  await expect(fieldError(drawer, /\S/)).toHaveCount(0);
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ scopes: ["upload_evidence"], controls: [access.id] });
});

test("one submit flags every missing field at once, and fixing them lets the token be created", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] });
  await mockRequests(page, () => ({ items: [accessRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page);
  await createButton(drawer).click();
  // The name and the targets are both missing: both say so, and the summary lists both.
  await expect(fieldError(drawer, /\S/)).toHaveCount(2);
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveAttribute("aria-invalid", "true");
  await expect(picker(drawer, "Evidence requests")).toHaveAttribute("aria-invalid", "true");
  expect(writes).toEqual([]);

  await drawer.getByRole("textbox", { name: /Name/ }).fill("Evidence uploader");
  await expect(fieldError(drawer, /\S/)).toHaveCount(1);
  await chooseControl(drawer, access);
  await expect(fieldError(drawer, /\S/)).toHaveCount(0);
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ name: "Evidence uploader", controls: [access.id] });
});

test("a token with no scope to upload retains chosen targets as unsaved input and sends neither list", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] });
  await mockRequests(page, () => ({ items: [accessRequest], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page);
  await chooseRequest(drawer, accessRequest);
  await chooseControl(drawer, access);

  // Back on the scope the form opened with, chosen targets still count as unsaved input and stay selected if re-enabled.
  await drawer.getByRole("checkbox", { name: /Read status/ }).check();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).uncheck();
  await expect(picker(drawer, "Controls")).toHaveCount(0);
  await expect(picker(drawer, "Evidence requests")).toHaveCount(0);
  await page.keyboard.press("Escape");
  await expect(discardDialog(page)).toBeVisible();
  await discardDialog(page).getByRole("button", { name: "Keep editing" }).click();
  await expect(drawer).toBeVisible();

  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await expect(chosen(drawer, access.title)).toBeVisible();
  await expect(chosen(drawer, accessRequest.prompt)).toBeVisible();

  // Submitting without upload_evidence omits both target lists even though targets were previously selected.
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).uncheck();
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Status dashboard");
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ name: "Status dashboard", scopes: ["read_status"] });
  expect(writes[0]).not.toHaveProperty("controls");
  expect(writes[0]).not.toHaveProperty("evidenceRequests");
});

test("a search finds evidence requests and controls past the first page, keeping what was chosen", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access, keys], requests: [accessRequest, keysRequest] });
  const requestReads = await mockRequests(page, (after) => after
    ? { items: [keysRequest], nextAfter: null } : { items: [accessRequest], nextAfter: accessRequest.id });
  const controlReads = await mockControls(page, (after) => after
    ? { items: [keys], nextAfter: null } : { items: [access], nextAfter: access.id });
  const drawer = await openUploadForm(page, "Evidence uploader");
  await chooseRequest(drawer, accessRequest);
  await chooseControl(drawer, access);
  // No Load more: the person types, and the server answers from every target.
  await expect(drawer.getByRole("button", { name: /^Load more/ })).toHaveCount(0);
  await chooseRequest(drawer, keysRequest);
  await chooseControl(drawer, keys);
  expect(requestReads).toEqual([null]);
  expect(controlReads).toEqual([null]);
  expect(searchesOf.get(requestReads)).toContain(keysRequest.prompt);
  expect(searchesOf.get(controlReads)).toContain(keys.title);
  await expect(chosen(drawer, accessRequest.prompt)).toBeVisible();
  await expect(chosen(drawer, access.title)).toBeVisible();

  // A choice found by search is sent with the ones made before it.
  await createButton(drawer).click();
  await finish(page);
  expect(writes[0]).toMatchObject({
    evidenceRequests: [accessRequest.id, keysRequest.id], controls: [access.id, keys.id],
  });
});

test("failed initial target-list reads expose independent Retry buttons with loading feedback and keep chosen controls and name", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest] });
  let releaseControls!: () => void;
  const controlPending = new Promise<void>((resolve) => { releaseControls = resolve; });
  let controlCalls = 0;
  const requestReads = await mockRequests(page, (_after, read) => read === 1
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
  await expect(picker(drawer, "Evidence requests")).toHaveCount(0);
  await expect(picker(drawer, "Controls")).toHaveCount(0);

  await retryControls.click();
  await expect(drawer.getByRole("status", { name: "Loading controls" })).toBeVisible();
  await expect(retryRequests).toBeVisible();
  releaseControls();
  await expect(picker(drawer, "Controls")).toBeVisible();
  await expect(retryControls).toHaveCount(0);
  await expect(retryRequests).toBeVisible();

  await chooseControl(drawer, access);
  expect(writes).toEqual([]);
  await retryRequests.click();
  await expect(picker(drawer, "Evidence requests")).toBeVisible();
  await expect(banner(drawer)).toHaveCount(0);
  expect(requestReads).toEqual([null, null]);
  await expect(chosen(drawer, access.title)).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Evidence uploader");
});

test("a failed search keeps chosen targets and recovers on Retry, and background refetch failures recover on Retry", async ({ page }) => {
  await signIn(page);
  await mockTokens(page, { controls: [access, keys], requests: [accessRequest] });
  let phase: "search" | "refetch" = "search";
  // Searches answer while the control is chosen, and fail from the next search on.
  let failSearch = false;
  const refetchRequestReads: Array<string | null> = [];
  const refetchControlReads: Array<string | null> = [];
  await page.route(requestTargetsPath, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    if (phase === "search" || searchText(route.request().url()) !== null) {
      return route.fulfill({ json: { access: operator, evidenceRequests: [accessRequest], nextAfter: null } });
    }
    refetchRequestReads.push(after);
    if (refetchRequestReads.length === 1) return route.fulfill({ json: { access: operator, evidenceRequests: [], nextAfter: null } });
    if (refetchRequestReads.length === 2) return route.fulfill({ status: 500, json: { error: "failed" } });
    return route.fulfill({ json: { access: operator, evidenceRequests: [accessRequest], nextAfter: null } });
  });
  await page.route(controlTargetsPath, (route) => {
    const after = new URL(route.request().url()).searchParams.get("after");
    const text = searchText(route.request().url());
    if (text !== null) {
      if (text.trim() && failSearch) return route.fulfill({ status: 500, json: { error: "failed" } });
      const found = [access, keys].filter((control) => control.title.toLowerCase().includes(text.trim().toLowerCase()));
      return route.fulfill({ json: { access: operator, controls: found, nextAfter: null } });
    }
    if (phase === "search") return route.fulfill({ json: { access: operator, controls: [access], nextAfter: access.id } });
    refetchControlReads.push(after);
    if (refetchControlReads.length === 2) return route.fulfill({ status: 500, json: { error: "failed" } });
    return route.fulfill({ json: { access: operator, controls: [access], nextAfter: null } });
  });

  // A failed search keeps the chosen control, says so under the picker, and Retry asks the server again.
  const drawer = await openUploadForm(page, "Evidence uploader");
  await chooseControl(drawer, access);
  failSearch = true;
  await picker(drawer, "Controls").fill(keys.title);
  const failure = drawer.getByRole("button", { name: "Retry" });
  await expect(failure).toBeVisible();
  await expect(chosen(drawer, access.title)).toBeVisible();
  failSearch = false;
  await failure.click();
  await page.getByRole("option", { name: new RegExp(`^${escaped(keys.title)}`) }).click();
  await expect(chosen(drawer, keys.title)).toBeVisible();
  await expect(chosen(drawer, access.title)).toBeVisible();

  // Background refetch failure over cached non-empty and empty lists shows independent Retry buttons and recovers.
  phase = "refetch";
  const refetchDrawer = await openUploadForm(page, "Evidence uploader");
  await expect(picker(refetchDrawer, "Controls")).toBeVisible();
  await expect(banner(refetchDrawer)).toHaveCount(0);
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });
  await expect.poll(() => refetchRequestReads.length).toBeGreaterThanOrEqual(2);
  await expect.poll(() => refetchControlReads.length).toBeGreaterThanOrEqual(2);
  await expect(refetchDrawer.getByRole("button", { name: "Retry loading evidence requests" })).toBeVisible();
  await expect(refetchDrawer.getByRole("button", { name: "Retry loading controls" })).toBeVisible();
  await expect(picker(refetchDrawer, "Controls")).toBeVisible();

  await refetchDrawer.getByRole("button", { name: "Retry loading evidence requests" }).click();
  await expect(picker(refetchDrawer, "Evidence requests")).toBeVisible();
  await expect(refetchDrawer.getByRole("button", { name: "Retry loading evidence requests" })).toHaveCount(0);
  await refetchDrawer.getByRole("button", { name: "Retry loading controls" }).click();
  await expect(refetchDrawer.getByRole("button", { name: "Retry loading controls" })).toHaveCount(0);
});

test("a list of requests the server answers in the wrong shape is a failed read, not a broken list", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [] });
  await mockRequests(page, () => ({ items: [{ ...accessRequest, id: "not-an-identifier" }], nextAfter: null }));
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await expect(banner(drawer)).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(picker(drawer, "Evidence requests")).toHaveCount(0);
  // The controls read on their own, and the token can still be made for one of them.
  await chooseControl(drawer, access);
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]!.controls).toEqual([access.id]);
});

test("targets the member can no longer read are withdrawn from the form, and none of them is sent", async ({ page }) => {
  await signIn(page);
  const writes = await mockTokens(page, { controls: [access], requests: [accessRequest, keysRequest] });
  let refuse = false;
  // Until the refusal, a cursor read answers an empty last page, so a search for the chosen request finds it.
  const requestReads = await mockRequests(page, (after) => refuse
    ? { status: 404 } : after ? { items: [], nextAfter: null } : { items: [accessRequest], nextAfter: accessRequest.id });
  await mockControls(page, () => ({ items: [access], nextAfter: null }));
  const drawer = await openUploadForm(page, "Evidence uploader");
  await chooseRequest(drawer, accessRequest);
  await chooseControl(drawer, access);
  // The next search is refused as out of scope: the requests and the chosen one are withdrawn.
  refuse = true;
  await picker(drawer, "Evidence requests").fill(keysRequest.prompt);
  await expect(chosen(drawer, accessRequest.prompt)).toHaveCount(0);
  await expect(picker(drawer, "Evidence requests")).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Retry" })).toHaveCount(0);
  await settleReads(page);
  expect(requestReads).toEqual([null]);
  await expect(chosen(drawer, access.title)).toBeVisible();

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
  await chooseRequest(drawer, accessRequest);
  await chooseControl(drawer, access);

  const messages: string[] = [];
  for (const attempt of [1, 2, 3]) {
    await createButton(drawer).click();
    await expect.poll(() => writes.length).toBe(attempt);
    const refusal = banner(drawer);
    await expect(refusal).toBeVisible();
    // Each refusal reads differently; wait until this attempt's text has replaced any earlier one before reading it.
    await expect.poll(async () => messages.includes(await refusal.innerText())).toBe(false);
    // It says what to do, and shows neither the status nor the code the server answered.
    await expect(refusal).not.toContainText(/400|422|500|invalid_evidence_targets|unknown_evidence_target|token_unavailable|HTTP/i);
    messages.push(await refusal.innerText());
    await expect(drawer).toBeVisible();
    await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Evidence uploader");
    await expect(chosen(drawer, accessRequest.prompt)).toBeVisible();
    await expect(chosen(drawer, access.title)).toBeVisible();
    expect(writes).toHaveLength(attempt);
    // Choosing again clears the refusal.
    await chosen(drawer, access.title).click();
    await expect(refusal).toHaveCount(0);
    await chooseControl(drawer, access);
  }
  expect(new Set(messages).size).toBe(3);
  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(4);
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
  await chooseRequest(drawer, accessRequest);
  await chooseControl(drawer, keys);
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
  let vanished = false;
  const requestReads = await mockRequests(page, () => !vanished
    ? { items: [accessRequest, keysRequest], nextAfter: null }
    : { items: [accessRequest], nextAfter: null });
  const controlReads = await mockControls(page, () => !vanished
    ? { items: [access, keys], nextAfter: null }
    : { items: [access], nextAfter: null });
  const drawer = await openUploadForm(page, "Evidence uploader");
  await chooseRequest(drawer, accessRequest);
  await chooseRequest(drawer, keysRequest);
  await chooseControl(drawer, keys);
  vanished = true;

  // Window refocus triggers a background refetch in which keysRequest and keys vanished.
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });
  await expect.poll(() => requestReads.length).toBeGreaterThanOrEqual(2);
  await expect.poll(() => controlReads.length).toBeGreaterThanOrEqual(2);
  await expect(chosen(drawer, keysRequest.prompt)).toHaveCount(0);
  await expect(chosen(drawer, keys.title)).toHaveCount(0);
  await expect(chosen(drawer, accessRequest.prompt)).toBeVisible();

  await createButton(drawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]!.evidenceRequests).toEqual([accessRequest.id]);
  expect(writes[0]!.controls).toEqual([]);

  // Selecting only a target that vanishes, then restoring default scopes, leaves no unsaved input.
  let gone = false;
  const secondReads: Array<string | null> = [];
  await page.route(requestTargetsPath, (route) => {
    if (searchText(route.request().url()) === null) secondReads.push(null);
    return route.fulfill({
      json: { access: operator, evidenceRequests: gone ? [accessRequest] : [accessRequest, keysRequest], nextAfter: null },
    });
  });
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const second = page.getByRole("dialog", { name: "Create API token", exact: true });
  await second.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await second.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await chooseRequest(second, keysRequest);
  gone = true;
  const readsBefore = secondReads.length;
  await page.evaluate(() => {
    window.dispatchEvent(new Event("visibilitychange"));
    window.dispatchEvent(new Event("focus"));
  });
  await expect.poll(() => secondReads.length).toBeGreaterThan(readsBefore);
  await expect(chosen(second, keysRequest.prompt)).toHaveCount(0);
  await second.getByRole("checkbox", { name: /Read status/ }).check();
  await second.getByRole("checkbox", { name: /Upload evidence/ }).uncheck();
  await page.keyboard.press("Escape");
  await expect(second).toHaveCount(0);
  await expect(discardDialog(page)).toHaveCount(0);
});

test("other-session targets and 403 target reads withdraw data, a 403 token creation keeps the drawer until it is closed, and each revalidates the session", async ({ page }) => {
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  const existing = token("7", "Nightly export", { scopes: ["read_status"] });
  let phase: "scope" | "403-target" | "403-create" = "scope";
  let createRequestReads = 0;
  let createControlReads = 0;
  const writes: Create[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      writes.push(route.request().postDataJSON());
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    return route.fulfill({
      json: { access: operator, tokens: phase === "403-create" ? [existing] : [], nextAfter: null, expiry, requestsPerMinute: 60 },
    });
  });
  let otherSession = false;
  let refuseControls = false;
  await page.route(requestTargetsPath, (route) => {
    const searching = searchText(route.request().url()) !== null;
    if (phase === "scope" && otherSession && searching) {
      return route.fulfill({
        json: { access: { ...operator, memberId: "someone-else" }, evidenceRequests: [keysRequest], nextAfter: null },
      });
    }
    if (phase === "403-create" && !searching) createRequestReads += 1;
    return route.fulfill({ json: { access: operator, evidenceRequests: [accessRequest], nextAfter: null } });
  });
  await page.route(controlTargetsPath, (route) => {
    const searching = searchText(route.request().url()) !== null;
    if (phase === "403-target" && refuseControls && searching) {
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    if (phase === "403-create" && !searching) createControlReads += 1;
    return route.fulfill({ json: { access: operator, controls: [access], nextAfter: null } });
  });

  // 1. A search answered for another session withdraws the targets, which are never sent, and revalidates the session.
  const scopeDrawer = await openUploadForm(page, "Evidence uploader");
  await chooseRequest(scopeDrawer, accessRequest);
  const beforeScope = sessionReads;
  otherSession = true;
  await picker(scopeDrawer, "Evidence requests").fill(keysRequest.prompt);
  await expect.poll(() => sessionReads).toBeGreaterThan(beforeScope);
  await expect(chosen(scopeDrawer, accessRequest.prompt)).toHaveCount(0);
  await expect(chosen(scopeDrawer, keysRequest.prompt)).toHaveCount(0);
  expect(writes).toHaveLength(0);

  // 2. A search refused with 403 withdraws the targets, which are never sent, and takes the session refusal path.
  phase = "403-target";
  const target403Drawer = await openUploadForm(page, "Evidence uploader");
  await chooseControl(target403Drawer, access);
  const beforeTarget403 = sessionReads;
  refuseControls = true;
  await picker(target403Drawer, "Controls").fill(keys.title);
  await expect.poll(() => sessionReads).toBeGreaterThan(beforeTarget403);
  await expect(chosen(target403Drawer, access.title)).toHaveCount(0);
  expect(writes).toHaveLength(0);

  // 3. A 403 on token creation keeps the drawer with what was chosen; closing it refuses the view and withdraws the
  // register, without reading the targets again.
  phase = "403-create";
  await page.goto("/tokens");
  await expect(page.getByRole("table", { name: "API tokens" }).getByText("Nightly export")).toBeVisible();
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const create403Drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await create403Drawer.getByRole("textbox", { name: /Name/ }).fill("Evidence uploader");
  await create403Drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await create403Drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await chooseRequest(create403Drawer, accessRequest);
  const beforeCreate403 = sessionReads;
  await createButton(create403Drawer).click();
  await expect.poll(() => sessionReads).toBeGreaterThan(beforeCreate403);
  await expect(create403Drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(create403Drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Evidence uploader");
  await expect(chosen(create403Drawer, accessRequest.prompt)).toHaveCount(1);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
  await create403Drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
  await expect(page.getByRole("dialog", { name: "Create API token", exact: true })).toHaveCount(0);
  await expect(page.getByRole("table", { name: "API tokens" })).toHaveCount(0);
  expect(createRequestReads).toBe(1);
  expect(createControlReads).toBe(1);
  expect(writes).toHaveLength(1);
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
    if (searchText(route.request().url()) === null) requestCalls += 1;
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
  await expect(picker(contribDrawer, "Evidence requests")).toBeVisible();
  await expect(picker(contribDrawer, "Controls")).toHaveCount(0);
  expect(controlCalls).toBe(0);
  expect(requestCalls).toBe(1);
  await chooseRequest(contribDrawer, accessRequest);
  expect(controlCalls).toBe(0);
  await createButton(contribDrawer).click();
  await finish(page);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({ scopes: ["upload_evidence"], evidenceRequests: [accessRequest.id], controls: [] });
});

test("a 422 unknown_evidence_target refusal reloads only capability-exposed target lists without session revalidation and lets creation recover", async ({ page }) => {
  const adminControlOwner: WorkspaceAccess = {
    workspaceId: operator.workspaceId, memberId: "owner", role: "operator",
    presets: ["administrator", "control_owner"],
    capabilities: [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "contribution", reach: "own_controls" },
    ],
  };
  const adminContributor: WorkspaceAccess = {
    workspaceId: operator.workspaceId, memberId: "admin-contrib", role: "operator",
    presets: ["administrator", "contributor"],
    capabilities: [
      { capability: "workspace_administration", reach: "workspace" },
      { capability: "contribution", reach: "assigned_work" },
    ],
  };
  let currentAccess: WorkspaceAccess = adminControlOwner;
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: currentAccess });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));

  const existing = token("7", "Nightly export", { scopes: ["read_status"] });
  let tokens: Row[] = [existing];
  let registerReads = 0;
  const writes: Create[] = [];
  const contribWrites: Create[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() === "POST") {
      const body: Create = route.request().postDataJSON();
      if (currentAccess === adminContributor) {
        contribWrites.push(body);
        return route.fulfill({ status: 422, json: { error: "unknown_evidence_target" } });
      }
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
    if (currentAccess === adminControlOwner) registerReads += 1;
    return route.fulfill({ json: { access: currentAccess, tokens: currentAccess === adminContributor ? [existing] : tokens, nextAfter: null, expiry, requestsPerMinute: 60 } });
  });
  let ownerRequestCalls = 0;
  let ownerControlCalls = 0;
  let contribRequestCalls = 0;
  let contribControlCalls = 0;
  // The picker's searches answer from the targets before the refusal and are not counted as list reads.
  await page.route(requestTargetsPath, (route) => {
    const searching = searchText(route.request().url()) !== null;
    if (currentAccess === adminContributor) {
      if (!searching) contribRequestCalls += 1;
      const items = searching || contribRequestCalls === 1 ? [accessRequest, keysRequest] : [accessRequest];
      return route.fulfill({ json: { access: adminContributor, evidenceRequests: items, nextAfter: null } });
    }
    if (!searching) ownerRequestCalls += 1;
    const items = searching || ownerRequestCalls === 1 ? [accessRequest, keysRequest] : [accessRequest];
    return route.fulfill({ json: { access: adminControlOwner, evidenceRequests: items, nextAfter: null } });
  });
  await page.route(controlTargetsPath, (route) => {
    const searching = searchText(route.request().url()) !== null;
    if (currentAccess === adminContributor) {
      contribControlCalls += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    }
    if (!searching) ownerControlCalls += 1;
    const items = searching || ownerControlCalls === 1 ? [access, keys] : [access];
    return route.fulfill({ json: { access: adminControlOwner, controls: items, nextAfter: null } });
  });

  // Administrator + Control Owner reloads both target lists, preserves input/register, and recovers on retry.
  await page.goto("/tokens");
  await expect(page.getByRole("table", { name: "API tokens" }).getByText("Nightly export")).toBeVisible();
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Evidence uploader");
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await chooseRequest(drawer, accessRequest);
  await chooseRequest(drawer, keysRequest);
  await chooseControl(drawer, access);
  await chooseControl(drawer, keys);
  await drawer.getByLabel("Expires on (UTC)").fill("1 Feb 2027");
  await drawer.getByRole("textbox", { name: /Name/ }).click();

  const sessionReadsBeforeSubmit = sessionReads;
  await createButton(drawer).click();

  await expect.poll(() => ownerRequestCalls).toBe(2);
  await expect.poll(() => ownerControlCalls).toBe(2);
  const refusal = banner(drawer);
  await expect(refusal).toBeVisible();
  await expect(refusal).not.toContainText(/422|403|unknown_evidence_target|role_not_allowed|HTTP/i);
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Evidence uploader");
  await expect(drawer.getByRole("checkbox", { name: /Read status/ })).not.toBeChecked();
  await expect(drawer.getByRole("checkbox", { name: /Upload evidence/ })).toBeChecked();
  await expect(chosen(drawer, accessRequest.prompt)).toBeVisible();
  await expect(chosen(drawer, keysRequest.prompt)).toHaveCount(0);
  await expect(chosen(drawer, access.title)).toBeVisible();
  await expect(chosen(drawer, keys.title)).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
  expect(sessionReads).toBe(sessionReadsBeforeSubmit);
  expect(registerReads).toBe(1);
  expect(writes).toHaveLength(1);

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

  // Administrator + Contributor reloads only evidence-requests and never calls controls.
  currentAccess = adminContributor;
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const contribDrawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await contribDrawer.getByRole("textbox", { name: /Name/ }).fill("Contributor uploader");
  await contribDrawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await contribDrawer.getByRole("checkbox", { name: /Upload evidence/ }).check();
  await chooseRequest(contribDrawer, keysRequest);
  await createButton(contribDrawer).click();

  await expect.poll(() => contribRequestCalls).toBe(2);
  await expect(banner(contribDrawer)).toBeVisible();
  await expect(contribDrawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Contributor uploader");
  await expect(chosen(contribDrawer, keysRequest.prompt)).toHaveCount(0);
  await expect(picker(contribDrawer, "Evidence requests")).toBeVisible();
  expect(contribControlCalls).toBe(0);
  expect(contribWrites).toHaveLength(1);
});
