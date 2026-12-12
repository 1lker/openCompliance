import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

type State = components["schemas"]["EmailDomains"];
type Domain = components["schemas"]["EmailDomain"];
type Result = components["schemas"]["EmailDomainResult"];

const path = /\/api\/email-domains(?:\/[^?]*)?(?:\?|$)/;
const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const checkedAt = "2026-12-04T10:00:00Z";

function result(ruleId: string, title: string, outcome: Result["outcome"], description: string, label: string, detail: string): Result {
  return {
    ruleId, title, outcome, description, checkedAt,
    statement: "Every sending domain must publish exactly one SPF record.",
    howToFix: "Publish one SPF TXT record at each sending domain that lists every approved sender.",
    coverage: outcome === "insufficient_evidence" ? "unknown" : "complete",
    observations: [{
      label, detail, source: "DNS TXT northwind.example through the system resolver", observedAt: checkedAt,
    }],
  };
}

const domain: Domain = {
  name: "northwind.example", sendsMail: true, selectors: ["google", "selector1"], dnssec: "not_signed",
  lastCheckedAt: checkedAt, addedAt: "2026-12-03T10:00:00Z",
  results: [
    result("email-domain-spf-record-published", "SPF record published", "passed", "SPF record published at northwind.example.", "SPF record", "v=spf1 include:_spf.google.com ~all"),
    result("email-domain-dmarc-policy-reject", "DMARC policy set to reject", "failed", "DMARC policy applying to northwind.example.", "DMARC record", "v=DMARC1; p=none; rua=mailto:dmarc@northwind.example"),
    result("email-domain-dkim-key-published", "DKIM key published", "insufficient_evidence", "DKIM keys published for northwind.example.", "DKIM record", "Could not be read: the lookup timed out."),
  ],
};

const empty: State = { access: operator, resolver: "the system resolver", domains: [], schedule: null, running: false, lastRun: null };
const listed: State = {
  ...empty, domains: [domain],
  schedule: { intervalHours: 24, nextRunAt: "2026-12-05T10:00:00Z" },
  lastRun: { finishedAt: checkedAt, complete: false },
};

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function serve(page: Page, initial: State, writes: Array<{ method: string; path: string; body: unknown }> = []) {
  let state = initial;
  await page.route(path, async (route) => {
    const request = route.request();
    if (request.method() === "GET") return route.fulfill({ json: state });
    const url = new URL(request.url()).pathname;
    writes.push({ method: request.method(), path: url, body: request.postDataJSON() });
    if (request.method() === "POST" && url.endsWith("/run")) {
      state = { ...state, running: true };
      return route.fulfill({ status: 202, json: state });
    }
    if (request.method() === "POST") {
      const body = request.postDataJSON() as { name: string; sendsMail: boolean; selectors: string[] };
      state = {
        ...empty, domains: [{ ...domain, name: body.name, sendsMail: body.sendsMail, selectors: body.selectors, dnssec: null, lastCheckedAt: null, results: [] }],
      };
    } else if (request.method() === "PUT") {
      state = {
        ...state,
        schedule: { intervalHours: (request.postDataJSON() as { intervalHours: number }).intervalHours, nextRunAt: "2026-12-05T10:00:00Z" },
      };
    } else if (url.endsWith("/schedule")) {
      state = { ...state, schedule: null };
    } else {
      state = empty;
    }
    return route.fulfill({ json: state });
  });
}

async function open(page: Page, initial: State, writes?: Array<{ method: string; path: string; body: unknown }>) {
  await mockSession(page);
  await serve(page, initial, writes);
  await page.goto("/email-domains");
  await expect(page.getByRole("heading", { name: "Email domains", level: 1 })).toBeVisible();
}

function pageHeader(page: Page) {
  return page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });
}

function fact(page: Page, label: string) {
  return page.locator("dt", { hasText: new RegExp(`^${label}$`) }).locator("xpath=following-sibling::dd[1]");
}

async function expectAccessible(page: Page) {
  const results = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(results.violations.map(({ id }) => id)).toEqual([]);
}

test("shows the facts strip, tests table, domains table with Add domain, and Run again in the header", { tag: "@narrow" }, async ({ page }) => {
  await open(page, listed);
  const header = pageHeader(page);
  await expect(header.getByText("Needs attention", { exact: true })).toBeVisible();
  await expect(header.getByRole("button", { name: "Run again", exact: true })).toBeVisible();
  await expect(header.getByRole("button", { name: "Add domain" })).toHaveCount(0);

  await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");
  await expect(fact(page, "Latest run").locator(`time[datetime="${checkedAt}"]`)).toBeVisible();
  await expect(fact(page, "Next run").locator('time[datetime="2026-12-05T10:00:00Z"]')).toBeVisible();

  const testsTable = page.getByRole("table", { name: "Email domain tests" });
  const testRows = testsTable.getByRole("row");
  await expect(testRows).toHaveCount(4);
  await expect(testRows.nth(1).getByRole("link", { name: "SPF record published" }))
    .toHaveAttribute("href", /\/tests\?rule=email-domain-spf-record-published/);
  await expect(testRows.nth(1)).toContainText("Passed");
  await expect(testRows.nth(1)).toContainText("SPF record published at northwind.example.");
  await expect(testRows.nth(2)).toContainText("Failed");
  await expect(testRows.nth(3)).toContainText("Insufficient evidence");

  const domainsRegion = page.getByRole("region", { name: "Domains", exact: true });
  await expect(domainsRegion.getByRole("button", { name: "Add domain", exact: true })).toBeVisible();
  const domainsTable = domainsRegion.getByRole("table", { name: "Email domains" });
  await expect(domainsTable.getByRole("row")).toHaveCount(2);
  await expect(domainsTable).toContainText("northwind.example");
  await expect(domainsTable).toContainText("Sends mail");
  await expect(domainsTable).toContainText("google, selector1");
  await expect(domainsTable).toContainText("Not signed");

  await expect(page.getByText("Some lookups of the last run failed or timed out.")).toBeVisible();
  await expectAccessible(page);
});

test("opens a result to show where its records were read and how to fix it", async ({ page }) => {
  await open(page, listed);
  const testsTable = page.getByRole("table", { name: "Email domain tests" });
  await expect(testsTable.getByRole("button", { name: /^Records/ })).toHaveCount(0);
  await testsTable.getByRole("button", { name: "Actions for DKIM key published on northwind.example" }).click();
  await expect(page.getByRole("menuitem", { name: "View records" })).toBeVisible();
  await expect(page.getByRole("menuitem", { name: "Open test in catalog" }))
    .toHaveAttribute("href", /\/tests\?rule=email-domain-dkim-key-published/);
  await page.getByRole("menuitem", { name: "View records" }).click();
  const drawer = page.getByRole("dialog", { name: "DKIM key published" });
  await expect(drawer.getByText("This is not a pass")).toBeVisible();
  await expect(drawer.getByText("DNS TXT northwind.example through the system resolver", { exact: false })).toBeVisible();
  await expect(drawer.getByRole("heading", { name: "How to fix" })).toBeVisible();
  await expectAccessible(page);
});

test("an empty list places Add domain in the empty state and lists the domain as entered", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  await open(page, empty, writes);
  const domainsRegion = page.getByRole("region", { name: "Domains", exact: true });
  await expect(domainsRegion.getByRole("heading", { name: "No email domains yet" })).toBeVisible();
  await expect(domainsRegion.getByRole("button", { name: "Add domain" })).toHaveCount(1);
  await expect(page.getByRole("button", { name: "Add domain" })).toHaveCount(1);
  await expectAccessible(page);
  await domainsRegion.getByRole("button", { name: "Add domain" }).click();
  const drawer = page.getByRole("dialog", { name: "Add domain" });
  const domainField = drawer.getByRole("textbox", { name: "Domain" });
  await domainField.fill("not a domain");
  await drawer.getByRole("button", { name: "Add domain" }).click();
  await expect(domainField).toHaveAttribute("aria-invalid", "true");
  expect(writes).toEqual([]);
  await domainField.fill("Northwind.example.");
  await drawer.getByLabel("Signing key names").fill("google, selector1\nselector2");
  await drawer.getByRole("button", { name: "Add domain" }).click();
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("northwind.example");
  expect(writes).toEqual([{
    method: "POST", path: "/api/email-domains",
    body: { name: "northwind.example", sendsMail: true, selectors: ["google", "selector1", "selector2"] },
  }]);
});

test("runs again, edits the schedule from the header menu and removes a domain", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  await open(page, listed, writes);
  await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
  await expect(page.getByRole("region", { name: "Tests", exact: true }).getByText("Run in progress")).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Open Workspace settings" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  const dialog = page.getByRole("dialog", { name: "Edit schedule" });
  await dialog.getByLabel("Interval (hours)").fill("0");
  await expect(dialog.getByRole("button", { name: "Save schedule" })).toBeDisabled();
  await dialog.getByLabel("Interval (hours)").fill("12");
  await dialog.getByRole("button", { name: "Save schedule" }).click();
  await expect(dialog).toBeHidden();
  await expect(fact(page, "Schedule")).toHaveText("Every 12 hours");
  await page.getByRole("button", { name: "Actions for northwind.example" }).click();
  await page.getByRole("menuitem", { name: "Remove domain" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Remove" }).click();
  await expect(page.getByRole("heading", { name: "No email domains yet" })).toBeVisible();
  await expect(pageHeader(page).getByRole("button", { name: "Email domains actions" })).toHaveCount(0);
  expect(writes.map(({ method, path: url }) => `${method} ${url}`)).toEqual([
    "POST /api/email-domains/run", "PUT /api/email-domains/schedule", "DELETE /api/email-domains/northwind.example",
  ]);
  expect(writes.find(({ method }) => method === "PUT")?.body).toEqual({ intervalHours: 12 });
});

test("opens Edit schedule with the saved interval, asks before discarding edits on Cancel, and saves nothing", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  await open(page, listed, writes);
  const edit = async () => {
    await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
    await page.getByRole("menuitem", { name: "Edit schedule" }).click();
    return page.getByRole("dialog", { name: "Edit schedule" });
  };
  const untouched = await edit();
  await expect(untouched.getByLabel("Interval (hours)")).toHaveValue("24");
  await untouched.getByRole("button", { name: "Cancel" }).click();
  await expect(untouched).toBeHidden();
  await expect(page.getByRole("alertdialog")).toHaveCount(0);

  const dialog = await edit();
  await expect(dialog.getByLabel("Interval (hours)")).toHaveValue("24");
  await dialog.getByLabel("Interval (hours)").fill("48");
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect(writes).toEqual([]);
  await expect((await edit()).getByLabel("Interval (hours)")).toHaveValue("24");
});

test("starts no schedule until the operator enables it from the header, and shows Run now before the first run", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  await open(page, { ...listed, schedule: null, lastRun: null }, writes);
  const header = pageHeader(page);
  await expect(header.getByRole("button", { name: "Run now", exact: true })).toBeVisible();
  await expect(header.getByRole("button", { name: "Enable schedule", exact: true })).toBeVisible();
  await expect(header.getByRole("button", { name: "Email domains actions" })).toHaveCount(0);

  await header.getByRole("button", { name: "Enable schedule", exact: true }).click();
  const dialog = page.getByRole("dialog", { name: "Enable schedule" });
  await expect(dialog.getByLabel("Interval (hours)")).toHaveValue("24");
  expect(writes).toEqual([]);
  await dialog.getByRole("button", { name: "Enable schedule" }).click();
  await expect(header.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  await expect(fact(page, "Schedule")).toHaveText("Every 24 hours");
  expect(writes).toEqual([{ method: "PUT", path: "/api/email-domains/schedule", body: { intervalHours: 24 } }]);
});

test("turns the schedule off, keeps the domains for Run again, and turns it on again", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  await open(page, listed, writes);
  const header = pageHeader(page);
  await header.getByRole("button", { name: "Email domains actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(header.getByRole("button", { name: "Enable schedule", exact: true })).toBeVisible();
  await expect(fact(page, "Schedule")).toHaveText("Off");
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("northwind.example");
  await expect(header.getByRole("button", { name: "Run again", exact: true })).toBeEnabled();
  expect(writes).toEqual([{ method: "DELETE", path: "/api/email-domains/schedule", body: null }]);
  await header.getByRole("button", { name: "Enable schedule", exact: true }).click();
  await page.getByRole("dialog", { name: "Enable schedule" }).getByRole("button", { name: "Enable schedule" }).click();
  await expect(header.getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  expect(writes.map(({ method, path: url }) => `${method} ${url}`)).toEqual([
    "DELETE /api/email-domains/schedule", "PUT /api/email-domains/schedule",
  ]);
});

test("cannot edit the schedule while it is being turned off", async ({ page }) => {
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await open(page, listed);
  await page.route("**/api/email-domains/schedule", async (route) => {
    if (route.request().method() !== "DELETE") return route.fallback();
    await held;
    return route.fallback();
  });
  try {
    await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
    await page.getByRole("menuitem", { name: "Disable schedule" }).click();
    await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
    await expect(page.getByRole("menuitem", { name: "Edit schedule" })).toBeDisabled();
    await expect(page.getByRole("menuitem", { name: "Disable schedule" })).toBeDisabled();
  } finally {
    release();
  }
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule" })).toBeVisible();
});

test("disables Enable schedule while a run request is in flight and enables it once settled", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  let started = () => {};
  const inFlight = new Promise<void>((resolve) => { started = resolve; });
  let release = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  await open(page, { ...listed, schedule: null, lastRun: null }, writes);
  await page.route("**/api/email-domains/run", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    started();
    await held;
    return route.fallback();
  });
  const header = pageHeader(page);
  const enableSchedule = header.getByRole("button", { name: "Enable schedule", exact: true });
  const runNow = header.getByRole("button", { name: "Run now", exact: true });
  await expect(enableSchedule).toBeEnabled();
  try {
    await runNow.click();
    await inFlight;
    await expect(enableSchedule).toBeDisabled();
    await expect(runNow).toBeDisabled();
  } finally {
    release();
  }
  await expect(enableSchedule).toBeEnabled();
  expect(writes).toEqual([{ method: "POST", path: "/api/email-domains/run", body: null }]);
});

test("keeps the schedule on when turning it off fails, and turns it off on Retry", async ({ page }) => {
  let failing = true;
  const deletes: number[] = [];
  page.on("response", (response) => {
    if (response.request().method() === "DELETE" && response.url().endsWith("/api/email-domains/schedule")) deletes.push(response.status());
  });
  await open(page, listed);
  await page.route("**/api/email-domains/schedule", (route) => {
    if (failing && route.request().method() === "DELETE") return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fallback();
  });
  await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  const retry = page.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule" })).toHaveCount(0);
  failing = false;
  await retry.click();
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule" })).toBeVisible();
  expect(deletes).toEqual([500, 200]);
});

test("a turn-off that fails and is then done from the menu leaves no failure toast behind", async ({ page }) => {
  let failing = true;
  await open(page, listed);
  await page.route("**/api/email-domains/schedule", (route) => {
    if (failing && route.request().method() === "DELETE") return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fallback();
  });
  await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  const retry = page.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  failing = false;
  await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(pageHeader(page).getByRole("button", { name: "Enable schedule" })).toBeVisible();
  await expect(pageHeader(page).getByRole("button", { name: "Email domains actions" })).toHaveCount(0);
  await expect(retry).toHaveCount(0);
});

test("opening Edit schedule after a failed turn-off clears the failure toast", async ({ page }) => {
  await open(page, listed);
  await page.route("**/api/email-domains/schedule", (route) => {
    if (route.request().method() === "DELETE") return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fallback();
  });
  await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
  await page.getByRole("menuitem", { name: "Disable schedule" }).click();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Email domains actions" }).click();
  await expect(page.getByRole("menuitem", { name: "Open Workspace settings" })).toHaveCount(0);
  await page.getByRole("menuitem", { name: "Edit schedule" }).click();
  await expect(page.getByRole("dialog", { name: "Edit schedule" })).toBeVisible();
  // The toast viewport moves into the modal; a toast that is still there would be in the page's markup.
  await expect(page.locator("button", { hasText: "Retry" })).toHaveCount(0);
});

test("lists a parked domain whatever the hidden DKIM selectors field holds", async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  await open(page, empty, writes);
  await page.getByRole("button", { name: "Add domain" }).click();
  const drawer = page.getByRole("dialog", { name: "Add domain" });
  const add = drawer.getByRole("button", { name: "Add domain" });
  const selectorsField = drawer.getByLabel("Signing key names");
  await drawer.getByRole("textbox", { name: "Domain" }).fill("parked.example");
  await selectorsField.fill("bad selector!");
  await add.click();
  await expect(selectorsField).toHaveAttribute("aria-invalid", "true");
  expect(writes).toEqual([]);
  await drawer.getByRole("checkbox", { name: "This domain never sends mail" }).check();
  await expect(selectorsField).toHaveCount(0);
  await add.click();
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("parked.example");
  expect(writes).toEqual([{
    method: "POST", path: "/api/email-domains",
    body: { name: "parked.example", sendsMail: false, selectors: [] },
  }]);
});

test("asks for an international name in its xn-- form and refuses a name too long for its DMARC record", { tag: "@webkit" }, async ({ page }) => {
  const writes: Array<{ method: string; path: string; body: unknown }> = [];
  await open(page, empty, writes);
  await page.getByRole("button", { name: "Add domain" }).click();
  const drawer = page.getByRole("dialog", { name: "Add domain" });
  const field = drawer.getByRole("textbox", { name: "Domain" });
  const add = drawer.getByRole("button", { name: "Add domain" });
  await field.fill("bücher.de");
  await field.blur();
  await expect(field).toHaveAttribute("aria-invalid", "true");
  // Astryx FieldStatus may also announce the field error in a live alert node on WebKit.
  await expect(drawer.getByText("xn--bcher-kva.de", { exact: false }).first()).toBeVisible();
  await add.click();
  expect(writes).toEqual([]);
  await field.fill("xn--bcher-kva.de");
  await field.blur();
  await expect(field).not.toHaveAttribute("aria-invalid", "true");
  // DNS names are at most 253 characters, and the domain's DMARC name adds "_dmarc.".
  const longest = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(50), "com"].join(".");
  await field.fill(longest);
  await field.blur();
  await expect(field).not.toHaveAttribute("aria-invalid", "true");
  await field.fill(`e.${longest}`);
  await add.click();
  await expect(field).toHaveAttribute("aria-invalid", "true");
  expect(writes).toEqual([]);
});

test("lists every record a result read, also two that read alike", async ({ page }) => {
  const missing = { label: "DKIM key", detail: "The name has no TXT record.", observedAt: checkedAt };
  const twice: Result = {
    ...result("email-domain-dkim-key-published", "DKIM key published", "failed", "DKIM keys published for northwind.example.", "DKIM key", ""),
    observations: [
      { ...missing, source: "DNS TXT google._domainkey.northwind.example through the system resolver" },
      { ...missing, source: "DNS TXT selector1._domainkey.northwind.example through the system resolver" },
    ],
  };
  await open(page, { ...listed, domains: [{ ...domain, results: [twice] }] });
  await page.getByRole("table", { name: "Email domain tests" }).getByRole("link", { name: "DKIM key published" }).click();
  const records = page.getByRole("dialog", { name: "DKIM key published" }).getByRole("region", { name: "Records as read" });
  await expect(records.getByText("The name has no TXT record.")).toHaveCount(2);
  await expect(records.getByText("google._domainkey.northwind.example", { exact: false })).toBeVisible();
  await expect(records.getByText("selector1._domainkey.northwind.example", { exact: false })).toBeVisible();
});

test("reads a run in progress again at the connector screens' interval", async ({ page }) => {
  // The interval every connector screen revalidates at (REVALIDATE_INTERVAL_MS).
  const interval = 15_000;
  await page.clock.install();
  const reads: string[] = [];
  page.on("request", (request) => {
    if (request.method() === "GET" && path.test(new URL(request.url()).pathname)) reads.push(request.url());
  });
  await open(page, listed);
  await pageHeader(page).getByRole("button", { name: "Run again", exact: true }).click();
  await expect(page.getByRole("region", { name: "Tests", exact: true }).getByText("Run in progress")).toBeVisible();
  const before = reads.length;
  await page.clock.runFor(interval - 1_000);
  expect(reads.length).toBe(before);
  await page.clock.runFor(1_000);
  await expect.poll(() => reads.length).toBe(before + 1);
});

test("reads in the dark appearance", { tag: "@narrow" }, async ({ page }) => {
  await page.addInitScript(() => {
    window.localStorage.setItem("open-compliance.appearance", JSON.stringify({ mode: "dark", accent: "monochrome" }));
  });
  await open(page, listed);
  await expect(page.getByRole("table", { name: "Email domain tests" })).toBeVisible();
  await expectAccessible(page);
});

test("Add domain validates on blur and submit and clears the error on edit", async ({ page }) => {
  await open(page, empty);
  await page.getByRole("button", { name: "Add domain" }).click();
  const drawer = page.getByRole("dialog", { name: "Add domain" });
  const domainField = drawer.getByRole("textbox", { name: "Domain" });
  const selectorsField = drawer.getByLabel("Signing key names");
  const submit = drawer.getByRole("button", { name: "Add domain" });

  await expect(submit).toBeEnabled();
  await expect(drawer.getByRole("status").filter({ hasText: /\S/ })).toHaveCount(0);
  await expect(domainField).not.toHaveAttribute("aria-invalid", "true");

  await submit.click();
  await expect(domainField).toHaveAttribute("aria-invalid", "true");
  await expect(domainField).toBeFocused();

  await domainField.fill("not a domain");
  await domainField.blur();
  await expect(domainField).toHaveAttribute("aria-invalid", "true");
  await domainField.fill("northwind.example");
  await expect(domainField).not.toHaveAttribute("aria-invalid", "true");

  await selectorsField.fill("bad selector!");
  await selectorsField.blur();
  await expect(selectorsField).toHaveAttribute("aria-invalid", "true");
});

test("initial load and refresh failure banners carry level-2 headings and recover on Retry", async ({ page }) => {
  // The interval every connector screen revalidates at (REVALIDATE_INTERVAL_MS).
  const interval = 15_000;
  await page.clock.install();
  await mockSession(page);
  let reads = 0;
  await page.route(path, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    reads += 1;
    if (reads === 1 || reads === 3) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.fulfill({ json: reads === 2 ? { ...listed, running: true } : listed });
  });

  await page.goto("/email-domains");
  await expect(page.getByRole("heading", { name: "Email domains", level: 1 })).toBeVisible();
  const initialAlert = page.getByRole("alert");
  await expect(initialAlert.getByRole("heading", { level: 2, name: /email domains could not be loaded/i })).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("northwind.example");

  await page.clock.runFor(interval);
  const refreshAlert = page.getByRole("alert");
  await expect(refreshAlert.getByRole("heading", { level: 2, name: /latest results could not be loaded/i })).toBeVisible();
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("northwind.example");
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("alert")).toHaveCount(0);
  await expect(page.getByRole("table", { name: "Email domains" })).toContainText("northwind.example");
});

test("omits redundant Checked timestamps, hides None set, shows differing per-row timestamps, and opens Edit domain on row click", async ({ page }) => {
  const earlierAt = "2026-12-03T08:15:00Z";
  const earlierDomain: Domain = {
    name: "mail.northwind.example",
    sendsMail: true,
    selectors: [],
    dnssec: null,
    lastCheckedAt: earlierAt,
    addedAt: "2026-12-01T10:00:00Z",
    results: [
      {
        ...result("email-domain-spf-record-published", "SPF record published", "passed", "SPF record published at mail.northwind.example.", "SPF record", "v=spf1 -all"),
        checkedAt: earlierAt,
      },
    ],
  };
  const uncheckedDomain: Domain = {
    name: "new.northwind.example",
    sendsMail: false,
    selectors: [],
    dnssec: null,
    lastCheckedAt: null,
    addedAt: "2026-12-04T11:00:00Z",
    results: [],
  };
  await open(page, {
    ...listed,
    domains: [domain, earlierDomain, uncheckedDomain],
  });

  const testsTable = page.getByRole("table", { name: "Email domain tests" });
  const domainsTable = page.getByRole("table", { name: "Email domains" });

  // Neither table carries a Checked column.
  await expect(testsTable.getByRole("columnheader", { name: "Checked" })).toHaveCount(0);
  await expect(domainsTable.getByRole("columnheader", { name: "Checked" })).toHaveCount(0);

  // Rows matching Latest run omit repeating the timestamp; differing rows show their own time; unchecked domains say Not checked yet.
  await expect(testsTable.locator(`time[datetime="${checkedAt}"]`)).toHaveCount(0);
  await expect(testsTable.locator(`time[datetime="${earlierAt}"]`)).toHaveCount(1);
  await expect(domainsTable.locator(`time[datetime="${checkedAt}"]`)).toHaveCount(0);
  await expect(domainsTable.locator(`time[datetime="${earlierAt}"]`)).toHaveCount(1);
  await expect(domainsTable.getByRole("row", { name: /new\.northwind\.example/ })).toContainText("Not checked yet");

  // No "None set" placeholder when a sending domain has no DKIM selectors configured.
  await expect(domainsTable).not.toContainText("None set");

  // Whole-row click on DomainsTable opens Edit domain directly.
  await domainsTable.getByRole("row", { name: /mail\.northwind\.example/ }).click();
  const editDrawer = page.getByRole("dialog", { name: "Edit domain", exact: true });
  await expect(editDrawer).toBeVisible();
  await expect(editDrawer).toContainText("mail.northwind.example");
});
