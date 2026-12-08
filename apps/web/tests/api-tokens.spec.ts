import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { fieldError } from "./support/fields";
import { notifications } from "./support/toast";

type Row = components["schemas"]["ApiTokenRow"];
type Create = components["schemas"]["CreateApiToken"];
const tokensPath = /\/api\/api-tokens(?:\?|$)/;
const operator = { workspaceId: "tokens-fixture", memberId: "owner", role: "operator" } satisfies WorkspaceAccess;
const olivia = { id: "owner", displayName: "Olivia Operator", active: true };
const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };
const nightly: Row = {
  id: "7", name: "Nightly export", scopes: ["read_status"], customRules: [], controls: [], evidenceRequests: [], hint: "oct_1a2b3c4d5e6f7081", state: "active",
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

test("administrators create an API token and see its value once", { tag: "@webkit" }, async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockRegister(page, [], writes);
  await page.goto("/?view=api-tokens");
  await expect(page.getByRole("heading", { name: "API tokens", exact: true, level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No API tokens yet" })).toBeVisible();
  const scan = await scanAccessibility(page, (axe) =>
    axe.include("#astryx-app-shell-main").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]));
  expect(scan.violations).toEqual([]);

  const createButton = page.getByRole("button", { name: "Create API token", exact: true });
  await createButton.click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toBeFocused();
  await expect(drawer.getByRole("checkbox", { name: /Read status/ })).toBeChecked();
  await drawer.getByRole("button", { name: "Create API token" }).click();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toBeFocused();
  expect(writes).toHaveLength(0);

  await drawer.getByRole("textbox", { name: /Name/ }).fill("Status dashboard");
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
  await expect(table.getByText(`${value.slice(0, 20)}…`)).toBeVisible();
  // The value is gone with the dialog: no later view shows it.
  await expect(page.locator("body")).not.toContainText(value.slice(21));
});

test("administrators revoke an API token from its menu", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockRegister(page, [nightly], writes);
  await page.goto("/?view=api-tokens");
  const table = page.getByRole("table", { name: "API tokens" });
  await expect(table.getByText("Nightly export")).toBeVisible();

  await page.getByRole("button", { name: "Actions for Nightly export" }).click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Revoke Nightly export?" });
  await expect(confirm).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(confirm).toBeHidden();
  expect(writes).toHaveLength(0);

  await page.getByRole("button", { name: "Actions for Nightly export" }).click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  await confirm.getByRole("button", { name: "Revoke API token" }).click();
  await expect(confirm).toBeHidden();
  expect(writes).toEqual([{ path: "/api/api-tokens/7/revoke", body: null }]);
  await expect(notifications(page)).toContainText("API token revoked");
  await expect(table.getByRole("row").filter({ hasText: "Nightly export" }).getByText(/^Revoked\b/)).toBeVisible();
  await expect(page.getByRole("button", { name: "Actions for Nightly export" })).toHaveCount(0);
});

test("an expiry later than the server allows is refused under the field and keeps the input", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockRegister(page, [nightly], writes, { status: 422, error: "expiry_too_late" });
  await page.goto("/?view=api-tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Quarterly report");
  await drawer.getByRole("button", { name: "Create API token" }).click();
  await expect(drawer.getByLabel("Expires on (UTC)")).toHaveAttribute("aria-invalid", "true");
  await expect(fieldError(drawer, /\S/)).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /Name/ })).toHaveValue("Quarterly report");
  expect(writes).toHaveLength(1);
});

const page2: Row = {
  ...nightly, id: "3", name: "Weekly export", hint: "oct_3a2b3c4d5e6f7081", lastUsedAt: null,
};

/** Answers the register's reads in turn: each entry is the answer to one read, the last one repeats. */
async function mockReads(page: Page, answers: Array<{ status?: number; tokens?: Row[]; nextAfter?: string | null }>) {
  const reads: string[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const url = new URL(route.request().url());
    reads.push(url.search);
    const answer = answers[Math.min(reads.length - 1, answers.length - 1)]!;
    if (answer.status) return route.fulfill({ status: answer.status, json: { error: "failed" } });
    return route.fulfill({ json: {
      access: operator, tokens: answer.tokens ?? [nightly], nextAfter: answer.nextAfter ?? null, expiry, requestsPerMinute: 60,
    } });
  });
  return reads;
}

for (const [rejected, typed] of [
  ["before the earliest expiry", "6 Dec 2026"],
  ["after the latest expiry", "1 Jun 2028"],
  ["a date the calendar does not have", "30 Feb 2027"],
] as const) {
  test(`an expiry typed ${rejected} creates no token until it is corrected`, async ({ page }) => {
    await mockSession(page);
    const writes: Array<{ path: string; body: unknown }> = [];
    await mockRegister(page, [nightly], writes);
    await page.goto("/tokens");
    await page.getByRole("button", { name: "Create API token", exact: true }).click();
    const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
    const expires = drawer.getByLabel("Expires on (UTC)");
    const submit = drawer.getByRole("button", { name: "Create API token" });

    // Rejected text alone is a change: closing asks before it is thrown away.
    await expires.fill(typed);
    await drawer.getByRole("textbox", { name: /Name/ }).click();
    await page.keyboard.press("Escape");
    const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
    await expect(discard).toBeVisible();
    await discard.getByRole("button", { name: "Keep editing" }).click();

    await drawer.getByRole("textbox", { name: /Name/ }).fill("CI pipeline");
    await submit.click();
    await expect(expires).toHaveAttribute("aria-invalid", "true");
    await expect(expires).toBeFocused();
    await expect(drawer).toBeVisible();
    expect(writes).toEqual([]);

    await expires.fill("1 Feb 2027");
    await submit.click();
    await expect.poll(() => writes.length).toBe(1);
    expect(writes[0]!.body).toMatchObject({ name: "CI pipeline", expiresOn: "2027-02-01" });
  });
}

test("the create action waits for the register, and a failed load opens nothing once it is retried", async ({ page }) => {
  await mockSession(page);
  const reads = await mockReads(page, [{ status: 500 }, { tokens: [nightly] }]);
  await page.goto("/tokens");
  const retry = page.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  const create = page.getByRole("button", { name: "Create API token", exact: true });
  await expect(create).toBeDisabled();

  await retry.click();
  await expect(page.getByRole("table", { name: "API tokens" }).getByText("Nightly export")).toBeVisible();
  expect(reads).toEqual(["", ""]);
  await expect(page.getByRole("dialog", { name: "Create API token", exact: true })).toHaveCount(0);
  await expect(create).toBeEnabled();
  await create.click();
  await expect(page.getByRole("dialog", { name: "Create API token", exact: true })).toBeVisible();
});

test("API tokens page forward and back with Pagination instead of Load more", async ({ page }) => {
  await mockSession(page);
  const reads: string[] = [];
  await page.route(tokensPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const url = new URL(route.request().url());
    reads.push(url.search);
    const after = url.searchParams.get("after");
    return route.fulfill({ json: {
      access: operator,
      tokens: after === "7" ? [page2] : [nightly],
      nextAfter: after === "7" ? null : "7",
      expiry,
      requestsPerMinute: 60,
    } });
  });
  await page.goto("/tokens");
  const table = page.getByRole("table", { name: "API tokens" });
  const pages = page.getByRole("navigation", { name: "API token pages" });
  await expect(table.getByText("Nightly export")).toBeVisible();
  await expect(table.getByText("Weekly export")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /Load more/i })).toHaveCount(0);
  await expect(pages.getByRole("button", { name: "Go to previous page" })).toBeDisabled();
  await expect(pages.getByRole("button", { name: "Go to next page" })).toBeEnabled();

  await pages.getByRole("button", { name: "Go to next page" }).click();
  await expect(table.getByText("Weekly export")).toBeVisible();
  await expect(table.getByText("Nightly export")).toHaveCount(0);
  expect(reads).toEqual(["", "?after=7"]);
  await expect(pages.getByRole("button", { name: "Go to next page" })).toBeDisabled();
  await expect(pages.getByRole("button", { name: "Go to previous page" })).toBeEnabled();

  await pages.getByRole("button", { name: "Go to previous page" }).click();
  await expect(table.getByText("Nightly export")).toBeVisible();
  await expect(table.getByText("Weekly export")).toHaveCount(0);
  await expect(pages.getByRole("button", { name: "Go to previous page" })).toBeDisabled();
  await expect(pages.getByRole("button", { name: "Go to next page" })).toBeEnabled();
});

test("a failed API token page keeps the rows already shown, offers Retry, and recovers on Retry", async ({ page }) => {
  await mockSession(page);
  const reads: string[] = [];
  let page2Failures = 1;
  await page.route(tokensPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const url = new URL(route.request().url());
    reads.push(url.search);
    const after = url.searchParams.get("after");
    if (after === "7") {
      if (page2Failures > 0) {
        page2Failures -= 1;
        return route.fulfill({ status: 500, json: { error: "failed" } });
      }
      return route.fulfill({ json: { access: operator, tokens: [page2], nextAfter: null, expiry, requestsPerMinute: 60 } });
    }
    return route.fulfill({ json: { access: operator, tokens: [nightly], nextAfter: "7", expiry, requestsPerMinute: 60 } });
  });
  await page.goto("/tokens");
  const table = page.getByRole("table", { name: "API tokens" });
  const pages = page.getByRole("navigation", { name: "API token pages" });
  await expect(table.getByText("Nightly export")).toBeVisible();

  await pages.getByRole("button", { name: "Go to next page" }).click();
  const main = page.getByRole("main");
  const failure = main.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
  const retry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(failure).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(table.getByText("Nightly export")).toBeVisible();
  await expect(table.getByText("Weekly export")).toHaveCount(0);
  await expect(pages.getByRole("button", { name: "Go to previous page" })).toBeEnabled();
  await expect(pages.getByRole("button", { name: "Go to next page" })).toBeDisabled();

  await retry.click();
  await expect(table.getByText("Weekly export")).toBeVisible();
  await expect(table.getByText("Nightly export")).toHaveCount(0);
  await expect(failure).toHaveCount(0);
  await expect(retry).toHaveCount(0);
  expect(reads).toEqual(["", "?after=7", "?after=7"]);
});

test("an empty later API token page keeps Pagination so the previous page stays in reach", async ({ page }) => {
  await mockSession(page);
  await page.route(tokensPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const after = new URL(route.request().url()).searchParams.get("after");
    return route.fulfill({ json: {
      access: operator,
      tokens: after === "7" ? [] : [nightly],
      nextAfter: after === "7" ? null : "7",
      expiry,
      requestsPerMinute: 60,
    } });
  });
  await page.goto("/tokens");
  const table = page.getByRole("table", { name: "API tokens" });
  const pages = page.getByRole("navigation", { name: "API token pages" });
  await expect(table.getByText("Nightly export")).toBeVisible();

  await pages.getByRole("button", { name: "Go to next page" }).click();
  await expect(table).toHaveCount(0);
  await expect(pages.getByRole("button", { name: "Go to previous page" })).toBeEnabled();
  await pages.getByRole("button", { name: "Go to previous page" }).click();
  await expect(table.getByText("Nightly export")).toBeVisible();
});

test("a refresh that answers late never replaces a page loaded after it", async ({ page }) => {
  await mockSession(page);
  const events: string[] = [];
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => { release = resolve; });
  let reads = 0;
  await page.route(tokensPath, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const after = new URL(route.request().url()).searchParams.get("after");
    reads += 1;
    const json = { access: operator, tokens: after ? [page2] : [nightly], nextAfter: after ? null : "7", expiry, requestsPerMinute: 60 };
    if (after) {
      events.push("page");
      return route.fulfill({ json });
    }
    if (reads === 1) return route.fulfill({ json });
    if (reads === 2) return route.fulfill({ status: 500, json: { error: "failed" } });
    events.push("refresh asked");
    await held;
    await route.fulfill({ json });
    events.push("refresh answered");
  });
  // A revoke that finds the token gone reloads the list; that reload fails, which offers Retry beside Pagination.
  await page.route(/\/api\/api-tokens\/\d+\/revoke$/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Actions for Nightly export" }).click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  await page.getByRole("alertdialog", { name: "Revoke Nightly export?" }).getByRole("button", { name: "Revoke API token" }).click();
  const main = page.getByRole("main");
  const stale = main.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
  const retry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(stale).toBeVisible();
  await expect(retry).toBeVisible();

  await retry.click();
  await expect.poll(() => events).toEqual(["refresh asked"]);
  const nextPage = page.getByRole("navigation", { name: "API token pages" }).getByRole("button", { name: "Go to next page" });
  await expect(nextPage).toBeDisabled();
  const loading = nextPage.click();
  expect(events).toEqual(["refresh asked"]);
  release();
  await loading;
  const table = page.getByRole("table", { name: "API tokens" });
  await expect(table.getByText("Weekly export")).toBeVisible();
  await expect(table.getByText("Nightly export")).toHaveCount(0);
  expect(events).toEqual(["refresh asked", "refresh answered", "page"]);
});

test("a failed reload after a changed token keeps the shown rows until Retry succeeds", async ({ page }) => {
  await mockSession(page);
  const reads = await mockReads(page, [
    { tokens: [nightly], nextAfter: "7" }, { status: 500 }, { tokens: [nightly], nextAfter: "7" },
  ]);
  await page.route(/\/api\/api-tokens\/\d+\/revoke$/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Actions for Nightly export" }).click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  await page.getByRole("alertdialog", { name: "Revoke Nightly export?" }).getByRole("button", { name: "Revoke API token" }).click();
  const main = page.getByRole("main");
  const stale = main.getByRole("alert").filter({ has: page.getByRole("heading", { level: 2 }) });
  const retry = main.getByRole("button", { name: "Retry", exact: true });
  await expect(stale).toBeVisible();
  await expect(retry).toBeVisible();
  await expect(page.getByRole("table", { name: "API tokens" }).getByText("Nightly export")).toBeVisible();

  await retry.click();
  await expect(stale).toHaveCount(0);
  await expect(retry).toHaveCount(0);
  await expect(page.getByRole("table", { name: "API tokens" }).getByText("Nightly export")).toBeVisible();
  expect(reads).toEqual(["", "", ""]);
});

test("a revoke the server could not save is offered again and then applies", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockRegister(page, [nightly], writes);
  let failures = 1;
  await page.route(/\/api\/api-tokens\/\d+\/revoke$/, (route) => {
    if (failures === 0) return route.fallback();
    failures -= 1;
    writes.push({ path: new URL(route.request().url()).pathname, body: null });
    return route.fulfill({ status: 500, json: { error: "failed" } });
  });
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Actions for Nightly export" }).click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Revoke Nightly export?" });
  await confirm.getByRole("button", { name: "Revoke API token" }).click();
  await expect(confirm.getByRole("button", { name: "Retry" })).toBeVisible();
  await confirm.getByRole("button", { name: "Retry" }).click();
  await expect(confirm).toBeHidden();
  expect(writes.map((write) => write.path)).toEqual(["/api/api-tokens/7/revoke", "/api/api-tokens/7/revoke"]);
  const row = page.getByRole("table", { name: "API tokens" }).getByRole("row").filter({ hasText: "Nightly export" });
  await expect(row.getByText(/^Revoked\b/)).toBeVisible();
});

test("a revoke of a token another administrator already changed reloads the list", async ({ page }) => {
  await mockSession(page);
  const reads = await mockReads(page, [{ tokens: [nightly] }, { tokens: [{ ...nightly, state: "revoked", revokedAt: "2026-12-06T11:00:00Z", revokedBy: olivia }] }]);
  await page.route(/\/api\/api-tokens\/\d+\/revoke$/, (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.goto("/tokens");
  await page.getByRole("button", { name: "Actions for Nightly export" }).click();
  await page.getByRole("menuitem", { name: "Revoke" }).click();
  const confirm = page.getByRole("alertdialog", { name: "Revoke Nightly export?" });
  await confirm.getByRole("button", { name: "Revoke API token" }).click();
  await expect(confirm).toBeHidden();
  await expect.poll(() => reads.length).toBe(2);
  await expect(page.getByRole("button", { name: "Actions for Nightly export" })).toHaveCount(0);
});

test("a session that ended while the list loads goes back to sign-in", async ({ page }) => {
  await mockSession(page);
  await mockReads(page, [{ status: 401 }]);
  await page.goto("/tokens");
  await expect(page.getByRole("heading", { level: 1, name: /^Sign in/ })).toBeVisible();
  await expect(page.getByRole("table", { name: "API tokens" })).toHaveCount(0);
});

for (const [refusal, status, heading] of [
  ["refuses this member", 403, "View unavailable"],
  ["does not offer", 404, "API tokens unavailable"],
] as const) {
  test(`a list the server ${refusal} shows no tokens and offers no create action`, async ({ page }) => {
    await mockSession(page);
    await mockReads(page, [{ status }]);
    await page.goto("/tokens");
    await expect(page.getByRole("heading", { name: heading, exact: true })).toBeVisible();
    await expect(page.getByRole("table", { name: "API tokens" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Create API token", exact: true, disabled: false })).toHaveCount(0);
  });
}

const outOfScopeReplies: ReadonlyArray<{
  kind: string;
  reply: { status?: number; contentType?: string; body?: string; json?: unknown };
}> = [
  {
    kind: "mismatched workspace access",
    reply: {
      json: {
        access: { ...operator, workspaceId: "other-workspace" },
        tokens: [nightly],
        nextAfter: null,
        expiry,
        requestsPerMinute: 60,
      },
    },
  },
  {
    kind: "an unreadable non-JSON body",
    reply: { status: 200, contentType: "text/html", body: "<html><body>proxy error</body></html>" },
  },
];

for (const { kind, reply } of outOfScopeReplies) {
  test(`an API token reply with ${kind} settles in the unavailable state without looping session checks`, async ({ page }) => {
    await page.clock.install();
    let sessionReads = 0;
    let tokenReads = 0;
    let replyValid = false;
    await page.route("**/api/session", (route) => {
      sessionReads += 1;
      return route.fulfill({ json: operator });
    });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await page.route(tokensPath, (route) => {
      if (route.request().method() !== "GET") return route.fallback();
      tokenReads += 1;
      if (replyValid) {
        return route.fulfill({ json: { access: operator, tokens: [nightly], nextAfter: null, expiry, requestsPerMinute: 60 } });
      }
      return route.fulfill(reply);
    });

    await page.goto("/tokens");
    const unavailable = page.getByRole("heading", { name: "API tokens unavailable", exact: true });
    const recheck = page.getByRole("button", { name: "Recheck access", exact: true });
    await expect(unavailable).toBeVisible();
    await expect(recheck).toBeVisible();
    await expect(page.getByRole("table", { name: "API tokens" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Create API token", exact: true, disabled: false })).toHaveCount(0);

    await page.clock.fastForward(300);
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    expect(sessionReads).toBe(1);
    expect(tokenReads).toBe(1);
    await expect(unavailable).toBeVisible();

    replyValid = true;
    await recheck.click();
    await expect(page.getByRole("table", { name: "API tokens" }).getByText("Nightly export")).toBeVisible();
    expect(sessionReads).toBe(2);
    expect(tokenReads).toBe(2);
  });
}

test("closing a changed create form asks first, and a token needs a scope", async ({ page }) => {
  await mockSession(page);
  const writes: Array<{ path: string; body: unknown }> = [];
  await mockRegister(page, [], writes);
  await page.goto("/tokens");
  const create = page.getByRole("button", { name: "Create API token", exact: true });
  await create.click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  const name = drawer.getByRole("textbox", { name: /Name/ });
  await name.fill("Status dashboard");
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("button", { name: "Create API token" }).click();
  await expect(drawer).toBeVisible();
  expect(writes).toEqual([]);

  await page.keyboard.press("Escape");
  const discard = page.getByRole("alertdialog", { name: "Discard changes?" });
  await discard.getByRole("button", { name: "Keep editing" }).click();
  await expect(name).toHaveValue("Status dashboard");
  await page.keyboard.press("Escape");
  await discard.getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toEqual([]);
});

test("tokens that share a name have menus of their own", async ({ page }) => {
  await mockSession(page);
  const twin: Row = { ...nightly, id: "9", hint: "oct_9a8b7c6d5e4f3021" };
  await mockReads(page, [{ tokens: [twin, nightly] }]);
  await page.goto("/tokens");
  const menus = page.getByRole("button", { name: /^Actions for Nightly export/ });
  await expect(menus).toHaveCount(2);
  const names = await menus.evaluateAll((buttons) => buttons.map((button) => button.getAttribute("aria-label")));
  expect(new Set(names).size).toBe(2);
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

for (const access of withoutAdministration) {
  test(`a member without workspace administration (${access.presets?.join(", ") ?? access.role}) opens no API tokens`, async ({ page }) => {
    expect(access.capabilities ?? []).not.toContainEqual(administratorOnly);
    await page.route("**/api/session", (route) => route.fulfill({ json: access }));
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    let reads = 0;
    await page.route(tokensPath, (route) => {
      reads += 1;
      return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    });
    await page.goto("/tokens");
    await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toBeVisible();
    await expect(page.getByRole("button", { name: "Create API token", exact: true })).toHaveCount(0);
    expect(reads).toBe(0);
  });
}
