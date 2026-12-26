import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";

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
    id, name, scopes: ["upload_evidence"], allowsChanges: false, hint: value.slice(0, 20), state: "active", customRules: [], customLists: [],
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
