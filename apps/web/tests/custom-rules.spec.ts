import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { routeChecks } from "./support/checkRoutes";
import { discardDialog, expectChangedAsksFirst } from "./support/discard";
import { expectOneToastOnly } from "./support/toast";

type Catalog = components["schemas"]["TestCatalog"];
type Entry = components["schemas"]["CustomCatalogEntry"];
type Definition = components["schemas"]["CustomRuleDefinition"];
type Detail = components["schemas"]["CustomRuleDetail"];
type Result = components["schemas"]["CustomRuleResult"];
type Create = components["schemas"]["CreateCustomRule"];
type Revise = components["schemas"]["ReviseCustomRule"];
type TokenRow = components["schemas"]["ApiTokenRow"];
type CreateToken = components["schemas"]["CreateApiToken"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const controlOwner = {
  ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }],
} satisfies WorkspaceAccess;
const priya = { id: "priya-shah", displayName: "Priya Shah", active: true };
const requestId = expect.stringMatching(/^[a-z0-9_-]{1,64}$/);

const restore: Definition = {
  id: "backups.restore-tested", title: "Backup restore tested",
  description: "A backup of each production database was restored into a scratch instance and read back.",
  passesWhen: "The restore finished and every table was read.", failsWhen: "The restore failed or a table could not be read.",
  cadenceHours: 24, createdBy: priya, createdAt: "2026-12-01T09:00:00Z", version: 1, retirement: null,
};
const rotation: Definition = {
  ...restore, id: "keys.rotation", title: "Signing key rotated", cadenceHours: 720,
};
const firewall: Definition = {
  ...restore, id: "network.firewall-reviewed", title: "Firewall rules reviewed", cadenceHours: 168,
};

const restoreResults: Result[] = [
  { subject: "orders-db", result: "passed", reportedOutcome: "passed", coverage: "complete", coverageReason: null, checkedAt: "2026-12-06T04:00:00Z", checkId: "custom-1", tokenName: "Backup script" },
  { subject: "billing-db", result: "insufficient_evidence", reportedOutcome: "passed", coverage: "incomplete", coverageReason: "Two tables were skipped", checkedAt: "2026-12-06T03:00:00Z", checkId: "custom-2", tokenName: "Backup script" },
];
const noResults = { subjects: 0, passed: 0, failed: 0, insufficientEvidence: 0, notApplicable: 0 };
const reported: Entry = {
  rule: restore, state: "reported", latestReportedAt: "2026-12-06T04:00:00Z",
  results: { subjects: 2, passed: 1, failed: 0, insufficientEvidence: 1, notApplicable: 0 },
};
const stale: Entry = { rule: rotation, state: "not_reported", latestReportedAt: null, results: noResults };
const reviewed: Entry = { rule: firewall, state: "not_reported", latestReportedAt: null, results: noResults };

const builtInEntry: Catalog["entries"][number] = {
  ruleId: "github.change-approval",
  title: "Change approval",
  provider: "github",
  version: "github.change-approval@1",
  permissions: ["pull_requests:read"],
  resourceScope: "Merged pull requests in the connected repository.",
  cadence: { kind: "on_request" },
  requirements: [],
  howToFix: "Require an approving review before merging.",
  versions: [{
    version: "github.change-approval@1",
    checks: "Every merged pull request was approved by someone other than its author.",
    passesWhen: "An independent reviewer approves before merge.",
    failsWhen: "Merged without independent approval.",
    insufficientWhen: "Reviews could not be read.",
  }],
  connectorHealth: "not_configured",
  state: "disabled",
  scopes: [],
};

function catalog(access: WorkspaceAccess, entries: Catalog["entries"] = []): Catalog {
  return { access, entries, unknown: [] };
}

type Answer = { status?: number; json?: unknown; contentType?: string; body?: string };

/**
 * The catalog's custom rules (`pageSize` a page, by identifier, filtered by `search`), the definitions the token
 * form reads, defining a rule, and each rule's record (`resultPageSize` results a page, newest first).
 * `define` answers a definition first, when it returns an answer; `record` answers a record read first.
 */
async function mockCatalog(page: Page, access: WorkspaceAccess, custom: Entry[], options: {
  builtIn?: Catalog["entries"];
  pageSize?: number;
  results?: Result[];
  resultPageSize?: number;
  define?: (body: Create) => Answer | undefined;
  record?: () => Answer | undefined;
} = {}) {
  let entries = [...custom];
  const writes: Create[] = [];
  const revisions: Array<Revise & { ruleId: string }> = [];
  const retirements: Array<{ ruleId: string; requestId: string }> = [];
  const catalogReads: URLSearchParams[] = [];
  const recordReads: URLSearchParams[] = [];
  const pageSize = options.pageSize ?? 30;
  const resultPageSize = options.resultPageSize ?? 30;
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog(access, options.builtIn) }));
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    catalogReads.push(params);
    const search = (params.get("search") ?? "").toLowerCase();
    const after = params.get("after");
    const archived = params.get("archived") === "true";
    const matching = entries
      .filter((entry) => (entry.rule.retirement !== null) === archived)
      .filter((entry) => `${entry.rule.title} ${entry.rule.id}`.toLowerCase().includes(search))
      .sort((left, right) => (left.rule.id < right.rule.id ? -1 : 1));
    const rest = matching.filter((entry) => after === null || entry.rule.id > after);
    const rules = rest.slice(0, pageSize);
    return route.fulfill({ json: {
      access, rules, nextAfter: rest.length > pageSize ? rules.at(-1)!.rule.id : null, total: matching.length,
    } });
  });
  await page.route(/\/api\/custom-rules(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") {
      // One rule a page, by identifier: the drawer reads the next page on demand.
      const after = new URL(route.request().url()).searchParams.get("after");
      const rest = entries.map((entry) => entry.rule)
        .filter((rule) => rule.retirement === null && (after === null || rule.id > after))
        .sort((left, right) => (left.id < right.id ? -1 : 1));
      return route.fulfill({ json: { access, rules: rest.slice(0, 1), nextAfter: rest.length > 1 ? rest[0]!.id : null } });
    }
    const body: Create = route.request().postDataJSON();
    writes.push(body);
    const answer = options.define?.(body);
    if (answer) return route.fulfill(answer);
    if (entries.some((entry) => entry.rule.id === body.id)) return route.fulfill({ status: 409, json: { error: "rule_id_taken" } });
    const rule: Definition = {
      id: body.id, title: body.title, description: body.description, passesWhen: body.passesWhen,
      failsWhen: body.failsWhen, cadenceHours: body.cadenceHours, createdBy: priya, createdAt: "2026-12-06T10:00:00Z",
      version: 1, retirement: null,
    };
    entries = [...entries, { rule, state: "not_reported", latestReportedAt: null, results: noResults }];
    return route.fulfill({ json: { access, rule } });
  });
  await page.route(/\/api\/custom-rules\/[^/?]+\/(?:versions|retire)$/, (route) => {
    const [ruleId, action] = new URL(route.request().url()).pathname.split("/").slice(-2).map(decodeURIComponent);
    const entry = entries.find((candidate) => candidate.rule.id === ruleId);
    if (!entry) return route.fulfill({ status: 404, json: { error: "not_found" } });
    let rule: Definition;
    if (action === "versions") {
      const body: Revise = route.request().postDataJSON();
      revisions.push({ ...body, ruleId: ruleId! });
      if (body.version !== entry.rule.version) return route.fulfill({ status: 409, json: { error: "revision_changed" } });
      rule = {
        ...entry.rule, title: body.title, description: body.description, passesWhen: body.passesWhen,
        failsWhen: body.failsWhen, cadenceHours: body.cadenceHours, version: body.version + 1,
      };
    } else {
      retirements.push({ ruleId: ruleId!, requestId: route.request().postDataJSON().requestId });
      rule = { ...entry.rule, retirement: { retiredAt: "2026-12-07T10:00:00Z", retiredBy: priya } };
    }
    const saved: Entry = { ...entry, rule, state: rule.retirement ? "retired" : entry.state };
    entries = entries.map((candidate) => (candidate.rule.id === ruleId ? saved : candidate));
    return route.fulfill({ json: { access, rule } });
  });
  await page.route(/\/api\/custom-rules\/[^/?]+(?:\?|$)/, (route) => {
    const url = new URL(route.request().url());
    recordReads.push(url.searchParams);
    const answer = options.record?.();
    if (answer) return route.fulfill(answer);
    const id = decodeURIComponent(url.pathname.split("/").at(-1)!);
    const entry = entries.find((candidate) => candidate.rule.id === id);
    if (!entry) return route.fulfill({ status: 404, json: { error: "not_found" } });
    const all = entry.rule.id === restore.id ? options.results ?? restoreResults : [];
    const after = url.searchParams.get("after");
    const rest = after ? all.slice(all.findIndex((result) => result.checkId === after) + 1) : all;
    const results = rest.slice(0, resultPageSize);
    const detail: Detail = {
      access, entry, results, nextAfter: rest.length > resultPageSize ? results.at(-1)!.checkId : null,
      controls: access.role === "operator" ? [{ controlId: "14", title: "Backups are restorable", controlRevision: 2, checkId: "custom-1" }] : [],
    };
    return route.fulfill({ json: detail });
  });
  return { writes, revisions, retirements, catalogReads, recordReads };
}

async function signIn(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

/** Fills every field of the define form, with `id` as the identifier. */
async function fillDefinition(page: Page, id: string) {
  const drawer = page.getByRole("dialog", { name: "Define custom rule" });
  await drawer.getByRole("textbox", { name: /Identifier/ }).fill(id);
  await drawer.getByRole("textbox", { name: /Title/ }).fill("Firewall rules reviewed");
  await drawer.getByRole("textbox", { name: /What it checks/ }).fill("Every firewall rule has an owner and a reason.");
  await drawer.getByRole("textbox", { name: /Passes when/ }).fill("Every rule has both.");
  await drawer.getByRole("textbox", { name: /Fails when/ }).fill("A rule lacks either.");
  await drawer.getByRole("spinbutton", { name: /Expected every/ }).fill("168");
  return drawer;
}

async function openDefine(page: Page) {
  await page.getByRole("button", { name: "Define custom rule" }).click();
  return page.getByRole("dialog", { name: "Define custom rule" });
}

test("an operator defines a custom rule, which is not reported until a result arrives", async ({ page }) => {
  await signIn(page, operator);
  const { writes, catalogReads } = await mockCatalog(page, operator, [reported]);
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  await expect(region.getByRole("link", { name: restore.title })).toBeVisible();

  const drawer = await openDefine(page);
  const identifier = drawer.getByRole("textbox", { name: /Identifier/ });
  await expect(identifier).toBeFocused();
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(identifier).toHaveAttribute("aria-invalid", "true");
  // Every empty field is refused, so the list of fields that need attention takes focus a frame after the first
  // field shows its error. Typing before that is typing into a field that is about to lose focus.
  await expect(identifier).not.toBeFocused();
  expect(writes).toHaveLength(0);

  // A field that holds input is checked when it loses focus.
  await identifier.fill("Not An Identifier");
  await expect(identifier).not.toHaveAttribute("aria-invalid", "true");
  await page.keyboard.press("Tab");
  await expect(identifier).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);

  // An identifier a rule already has is refused under the field and keeps the input.
  await fillDefinition(page, restore.id);
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(identifier).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByRole("textbox", { name: /Title/ })).toHaveValue("Firewall rules reviewed");

  const reads = catalogReads.length;
  await identifier.fill(firewall.id);
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(drawer).toBeHidden();
  expect(writes.at(-1)).toEqual({
    id: firewall.id, title: "Firewall rules reviewed",
    description: "Every firewall rule has an owner and a reason.", passesWhen: "Every rule has both.",
    failsWhen: "A rule lacks either.", cadenceHours: 168, requestId,
  });
  await expectOneToastOnly(page);
  const row = region.getByRole("row").filter({ has: page.getByRole("link", { name: "Firewall rules reviewed" }) });
  await expect(row.getByText("Never reported", { exact: true })).toBeVisible();
  await expect(row.getByText("Passed", { exact: true })).toHaveCount(0);
  expect(catalogReads.length).toBeGreaterThan(reads);

  // Defining a custom rule from filtered Built-in tests clears built-in query parameters so the new rule is visible.
  await page.unrouteAll({ behavior: "wait" });
  await signIn(page, operator);
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [], nextBefore: null } }));
  await mockCatalog(page, operator, [reported], { builtIn: [builtInEntry] });
  await page.goto("/tests?q=github&provider=github");
  await expect(page.getByRole("navigation", { name: "Test lists" }).getByRole("link", { name: "Built-in tests" })).toHaveAttribute("aria-current", "page");
  const filteredDrawer = await openDefine(page);
  await fillDefinition(page, firewall.id);
  await filteredDrawer.getByRole("button", { name: "Define rule" }).click();
  await expect(filteredDrawer).toBeHidden();
  await expect(page).toHaveURL(/\/tests\?tab=custom$/);
  await expect(page.getByRole("navigation", { name: "Test lists" }).getByRole("link", { name: "Custom rules" })).toHaveAttribute("aria-current", "page");
  const customRegion = page.getByRole("region", { name: "Custom rules" });
  await expect(customRegion.getByRole("link", { name: "Firewall rules reviewed" })).toBeVisible();
  await expect(customRegion.getByRole("heading", { name: "No custom rules match" })).toHaveCount(0);
});

test("a rule's record shows each result self-reported, and an incomplete one never as passed", async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale]);
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const staleRow = region.getByRole("row").filter({ has: page.getByRole("link", { name: rotation.title }) });
  await expect(staleRow.getByText(/^(Never reported|Not reported since\b)/)).toBeVisible();
  const reportedRow = region.getByRole("row").filter({ has: page.getByRole("link", { name: restore.title }) });
  await expect(reportedRow.getByText(/^Reported\b/)).toBeVisible();
  // The worst of the subjects' latest results, and how many subjects have it.
  await expect(reportedRow.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(reportedRow.getByText(/\b1 of 2\b/)).toBeVisible();
  await expect(reportedRow.getByText("Passed", { exact: true })).toHaveCount(0);

  await reportedRow.getByRole("link", { name: restore.title }).click();
  await expect(page).toHaveURL(/[?&]custom=backups\.restore-tested\b/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  const heading = page.getByRole("heading", { name: restore.title, level: 1 });
  await expect(heading).toBeFocused();
  const crumbs = page.getByRole("navigation", { name: "Test navigation" });
  await expect(crumbs.getByRole("link", { name: "Tests", exact: true })).toHaveAttribute("href", "/tests");
  const results = page.getByRole("region", { name: "Results" }).getByRole("table");
  const incomplete = results.getByRole("row").filter({ hasText: "billing-db" });
  await expect(incomplete.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(incomplete.getByText("Passed", { exact: true })).toHaveCount(0);
  await expect(incomplete.getByText(/Self-reported/)).toBeVisible();
  await expect(results.getByRole("row").filter({ hasText: "orders-db" }).getByRole("link"))
    .toHaveAttribute("href", /check=custom-1/);
  // A pinned control opens at its current revision, as it does from a shipped test.
  const pinnedControl = page.getByRole("region", { name: "Pinned to controls" }).getByRole("link", { name: "Backups are restorable" });
  await expect(pinnedControl).toHaveAttribute("href", /\/controls\/14(?:\?|$)/);
  await expect(pinnedControl).not.toHaveAttribute("href", /revision=/);
});

test("a reviewer reads the custom rules behind their selections, defines none and is not sent to Evidence", async ({ page }) => {
  await signIn(page, reviewer);
  const { writes } = await mockCatalog(page, reviewer, [reported]);
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  await expect(region.getByRole("link", { name: restore.title })).toBeVisible();
  // Only custom rules are selected for this reviewer: the catalog is not empty.
  await expect(page.getByRole("heading", { name: "No tests to show" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Define custom rule" })).toHaveCount(0);
  await region.getByRole("link", { name: restore.title }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { name: restore.title, level: 1 })).toBeVisible();
  const results = page.getByRole("region", { name: "Results" });
  await expect(results.getByRole("row").filter({ hasText: "orders-db" })).toBeVisible();
  await expect(results.getByRole("link")).toHaveCount(0);
  await expect(page.getByRole("region", { name: "Pinned to controls" })).toHaveCount(0);
  expect(writes).toHaveLength(0);
});

test("a reviewer with nothing selected sees that no tests are shown", async ({ page }) => {
  await signIn(page, reviewer);
  const { catalogReads } = await mockCatalog(page, reviewer, []);
  await page.goto("/?view=tests");
  await expect(page.getByRole("heading", { name: "No tests to show" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Custom rules" })).toHaveCount(0);
  expect(catalogReads).toHaveLength(1);

  // Deep-linking to ?tab=custom with built-in tests and zero shared custom rules shows a reviewer empty state instead of a blank tabpanel.
  await page.unrouteAll({ behavior: "wait" });
  await signIn(page, reviewer);
  await mockCatalog(page, reviewer, [], { builtIn: [builtInEntry] });
  await page.goto("/tests?tab=custom");
  await expect(page.getByRole("navigation", { name: "Test lists" }).getByRole("link", { name: "Custom rules" })).toHaveAttribute("aria-current", "page");
  const tabpanel = page.getByRole("region", { name: "Custom rules" });
  await expect(tabpanel.getByRole("heading", { name: "No shared custom rules" })).toBeVisible();
});

test("a rule the workspace does not have, or the reviewer may not read, opens as unavailable", async ({ page }) => {
  await signIn(page, reviewer);
  await mockCatalog(page, reviewer, []);
  await page.goto("/?view=tests&custom=keys.rotation");
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  const backToTests = page.getByRole("link", { name: "Back to tests", exact: true });
  await expect(backToTests).toBeVisible();
  await expect(backToTests).toHaveAttribute("href", "/tests");
  await expect(page.getByRole("button", { name: "Recheck access" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "Custom rule unavailable" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Custom rules" })).toHaveCount(0);
});

test("a custom rule's page has one page title with its breadcrumb back to Tests", async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported]);
  await page.goto(`/?view=tests&custom=${restore.id}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(restore.title);

  const crumbs = page.getByRole("navigation", { name: "Test navigation" });
  const testsLink = crumbs.getByRole("link", { name: "Tests", exact: true });
  await expect(testsLink).toHaveAttribute("href", "/tests");
  await expect(crumbs.getByText(restore.title, { exact: true })).toHaveAttribute("aria-current", "page");

  await testsLink.click();
  await expect(page).toHaveURL(/\/tests$/);
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Tests");
});

test("the catalog reads custom rules a page at a time, and the search reads them from the first page", async ({ page }) => {
  await signIn(page, operator);
  const { catalogReads } = await mockCatalog(page, operator, [reported, stale, reviewed], { pageSize: 2 });
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const titles = region.getByRole("row").getByRole("link");
  await expect(titles).toHaveText([restore.title, rotation.title]);
  expect(catalogReads.map((params) => params.toString())).toEqual([""]);
  // With no shipped test, the search still shows for the custom rules.
  await expect(page.getByRole("textbox", { name: "Search tests" })).toBeVisible();

  await region.getByRole("button", { name: "Go to next page" }).click();
  await expect(titles).toHaveText([firewall.title]);
  expect(catalogReads.at(-1)!.get("after")).toBe(rotation.id);
  await expect(region.getByRole("button", { name: "Go to next page" })).toBeDisabled();
  await region.getByRole("button", { name: "Go to previous page" }).click();
  await expect(titles).toHaveText([restore.title, rotation.title]);

  await region.getByRole("button", { name: "Go to next page" }).click();
  await expect(titles).toHaveText([firewall.title]);
  await page.getByRole("textbox", { name: "Search tests" }).fill("KEY");
  await expect(titles).toHaveText([rotation.title]);
  const searched = catalogReads.at(-1)!;
  expect(searched.get("search")).toBe("KEY");
  expect(searched.get("after")).toBeNull();
  await expect(region.getByRole("navigation")).toHaveCount(0);

  await page.getByRole("textbox", { name: "Search tests" }).fill("nothing like it");
  await expect(region.getByRole("heading", { name: "No custom rules match" })).toBeVisible();
  await expect(page.getByRole("textbox", { name: "Search tests" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No tests to show" })).toHaveCount(0);
});

test("a failed read of the next page or of a search keeps the page shown, and clearing a search starts at page 1", async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale, reviewed], { pageSize: 2 });
  let failing = true;
  // A read with a query string: a later page or a search.
  await page.route(/\/api\/test-catalog\/custom-rules\?/, (route) =>
    failing ? route.fulfill({ status: 500, json: { error: "access_unavailable" } }) : route.fallback());
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const titles = region.getByRole("row").getByRole("link");
  const search = page.getByRole("textbox", { name: "Search tests" });
  await expect(titles).toHaveText([restore.title, rotation.title]);

  await region.getByRole("button", { name: "Go to next page" }).click();
  await expect(region.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(titles).toHaveText([restore.title, rotation.title]);
  await expect(region.getByRole("button", { name: "Go to previous page" })).toBeEnabled();
  await expect(search).toBeVisible();
  failing = false;
  await region.getByRole("button", { name: "Retry" }).click();
  await expect(titles).toHaveText([firewall.title]);

  failing = true;
  await search.fill("KEY");
  await expect(region.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(titles).toHaveText([firewall.title]);
  await expect(search).toBeVisible();
  failing = false;
  await region.getByRole("button", { name: "Retry" }).click();
  await expect(titles).toHaveText([rotation.title]);

  await search.fill("");
  await expect(titles).toHaveText([restore.title, rotation.title]);
});

test("a later page that comes back empty keeps Pagination, so the first page stays in reach", async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale, reviewed], { pageSize: 2 });
  await page.route(/\/api\/test-catalog\/custom-rules\?after=/, (route) =>
    route.fulfill({ json: { access: operator, rules: [], nextAfter: null, total: 2 } }));
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const titles = region.getByRole("row").getByRole("link");
  await expect(titles).toHaveText([restore.title, rotation.title]);
  await region.getByRole("button", { name: "Go to next page" }).click();
  await expect(titles).toHaveCount(0);
  await region.getByRole("button", { name: "Go to previous page" }).click();
  await expect(titles).toHaveText([restore.title, rotation.title]);
});

test("Search tests stays while the next page of custom rules loads, with no shipped test to search", async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale, reviewed], { pageSize: 2 });
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route(/\/api\/test-catalog\/custom-rules\?after=/, async (route) => {
    await held;
    await route.fallback();
  });
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const titles = region.getByRole("row").getByRole("link");
  const search = page.getByRole("textbox", { name: "Search tests" });
  await expect(titles).toHaveText([restore.title, rotation.title]);
  const asked = page.waitForRequest(/\/api\/test-catalog\/custom-rules\?after=/);
  await region.getByRole("button", { name: "Go to next page" }).click();
  await asked;
  await expect(search).toBeVisible();
  release();
  await expect(titles).toHaveText([firewall.title]);
  await expect(search).toBeVisible();
});

test("a search that is loading or failed counts the rules still shown, never as matches", async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale, reviewed], { pageSize: 2 });
  let release: () => void = () => undefined;
  const held = new Promise<void>((resolve) => { release = resolve; });
  await page.route(/\/api\/test-catalog\/custom-rules\?(?:.*&)?search=/, async (route) => {
    await held;
    await route.fulfill({ status: 500, json: { error: "access_unavailable" } });
  });
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const titles = region.getByRole("row").getByRole("link");
  const count = region.getByText(/^\d+ rules?( match)?$/);
  await expect(titles).toHaveText([restore.title, rotation.title]);
  await expect(count).toHaveText("3 rules");

  const asked = page.waitForRequest(/\/api\/test-catalog\/custom-rules\?(?:.*&)?search=KEY/);
  await page.getByRole("textbox", { name: "Search tests" }).fill("KEY");
  await asked;
  // The unfiltered page stays shown while the search loads, counted as all the rules.
  await expect(titles).toHaveText([restore.title, rotation.title]);
  await expect(count).toHaveText("3 rules");
  release();
  await expect(region.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(titles).toHaveText([restore.title, rotation.title]);
  await expect(count).toHaveText("3 rules");
});

test("a second search never counts an earlier search's page as matches while loading or failed", async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale, reviewed], { pageSize: 2 });
  let releaseBackup: () => void = () => undefined;
  let backupHeld: Promise<void> | null = null;
  let failBackup = true;
  let releaseFirewall: () => void = () => undefined;
  let firewallHeld: Promise<void> | null = null;
  let failFirewall = true;
  await page.route(/\/api\/test-catalog\/custom-rules\?(?:.*&)?search=(BACKUP|FIREWALL)\b/, async (route) => {
    const search = new URL(route.request().url()).searchParams.get("search");
    if (search === "BACKUP") {
      if (backupHeld) {
        const wait = backupHeld;
        backupHeld = null;
        await wait;
      }
      if (failBackup) {
        failBackup = false;
        return route.fulfill({ status: 500, json: { error: "access_unavailable" } });
      }
    }
    if (search === "FIREWALL") {
      if (firewallHeld) {
        const wait = firewallHeld;
        firewallHeld = null;
        await wait;
      }
      if (failFirewall) {
        failFirewall = false;
        return route.fulfill({ status: 500, json: { error: "access_unavailable" } });
      }
    }
    return route.fallback();
  });

  await page.goto("/tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const titles = region.getByRole("row").getByRole("link");
  const search = page.getByRole("textbox", { name: "Search tests" });
  const matchCount = region.getByText(/^\d+ rules? match(?:es)?$/);
  await expect(titles).toHaveText([restore.title, rotation.title]);

  // 0-match earlier search ("ZZZ") -> second search ("BACKUP") loading, then 500, then Retry.
  await search.fill("ZZZ");
  await expect(region.getByRole("heading", { name: "No custom rules match" })).toBeVisible();
  await expect(matchCount).toHaveText("0 rules match");

  backupHeld = new Promise<void>((resolve) => { releaseBackup = resolve; });
  const askedBackup = page.waitForRequest(/\/api\/test-catalog\/custom-rules\?(?:.*&)?search=BACKUP/);
  await search.fill("BACKUP");
  await askedBackup;
  await expect(region.locator('[aria-busy="true"]')).toBeVisible();
  await expect(matchCount).toHaveCount(0);
  await expect(region.getByRole("heading", { name: "No custom rules match" })).toHaveCount(0);

  releaseBackup();
  await expect(region.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(region.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(matchCount).toHaveCount(0);
  await expect(region.getByRole("heading", { name: "No custom rules match" })).toHaveCount(0);

  await region.getByRole("button", { name: "Retry" }).click();
  await expect(titles).toHaveText([restore.title]);
  await expect(matchCount).toHaveText("1 rule matches");

  // 1-match earlier search ("KEY") -> second search ("FIREWALL") loading, then 500, then Retry.
  await search.fill("KEY");
  await expect(titles).toHaveText([rotation.title]);
  await expect(matchCount).toHaveText("1 rule matches");

  firewallHeld = new Promise<void>((resolve) => { releaseFirewall = resolve; });
  const askedFirewall = page.waitForRequest(/\/api\/test-catalog\/custom-rules\?(?:.*&)?search=FIREWALL/);
  await search.fill("FIREWALL");
  await askedFirewall;
  await expect(region.locator('[aria-busy="true"]')).toBeVisible();
  await expect(titles).toHaveCount(0);
  await expect(matchCount).toHaveCount(0);

  releaseFirewall();
  await expect(region.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(region.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(titles).toHaveCount(0);
  await expect(matchCount).toHaveCount(0);

  await region.getByRole("button", { name: "Retry" }).click();
  await expect(titles).toHaveText([firewall.title]);
  await expect(matchCount).toHaveText("1 rule matches");
});

test("clearing a search to an uncached empty search never counts the earlier search or hides the region", async ({ page }) => {
  // Operator with no shipped tests, landing directly on a 0-match search so the unfiltered page is uncached.
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale, reviewed]);
  let releaseEmpty: () => void = () => undefined;
  let emptyHeld: Promise<void> | null = null;
  let failEmpty = true;
  await page.route(/\/api\/test-catalog\/custom-rules$/, async (route) => {
    if (emptyHeld) {
      const wait = emptyHeld;
      emptyHeld = null;
      await wait;
    }
    if (failEmpty) {
      failEmpty = false;
      return route.fulfill({ status: 500, json: { error: "access_unavailable" } });
    }
    return route.fallback();
  });

  await page.goto("/tests?q=ZZZ");
  const region = page.getByRole("region", { name: "Custom rules" });
  const titles = region.getByRole("row").getByRole("link");
  const search = page.getByRole("textbox", { name: "Search tests" });
  const matchCount = region.getByText(/^\d+ rules? match(?:es)?$/);
  await expect(region.getByRole("heading", { name: "No custom rules match" })).toBeVisible();
  await expect(matchCount).toHaveText("0 rules match");

  emptyHeld = new Promise<void>((resolve) => { releaseEmpty = resolve; });
  const askedEmpty = page.waitForRequest(/\/api\/test-catalog\/custom-rules$/);
  await search.fill("");
  await askedEmpty;
  await expect(region.locator('[aria-busy="true"]')).toBeVisible();
  await expect(matchCount).toHaveCount(0);
  await expect(region.getByRole("heading", { name: "No custom rules match" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No tests to show" })).toHaveCount(0);
  await expect(search).toBeVisible();

  releaseEmpty();
  await expect(region.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(region.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(matchCount).toHaveCount(0);
  await expect(region.getByRole("heading", { name: "No custom rules match" })).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No tests to show" })).toHaveCount(0);
  await expect(search).toBeVisible();

  await region.getByRole("button", { name: "Retry" }).click();
  await expect(titles).toHaveText([restore.title, rotation.title, firewall.title]);
  await expect(region.getByText("3 rules", { exact: true })).toBeVisible();

  // Reviewer landing directly on a 0-match search keeps the Custom rules region and Retry when clearing to an uncached empty search.
  await page.unrouteAll({ behavior: "wait" });
  await signIn(page, reviewer);
  await mockCatalog(page, reviewer, [reported]);
  let releaseReviewerEmpty: () => void = () => undefined;
  let reviewerEmptyHeld: Promise<void> | null = null;
  let failReviewerEmpty = true;
  await page.route(/\/api\/test-catalog\/custom-rules$/, async (route) => {
    if (reviewerEmptyHeld) {
      const wait = reviewerEmptyHeld;
      reviewerEmptyHeld = null;
      await wait;
    }
    if (failReviewerEmpty) {
      failReviewerEmpty = false;
      return route.fulfill({ status: 500, json: { error: "access_unavailable" } });
    }
    return route.fallback();
  });

  await page.goto("/tests?q=ZZZ");
  await expect(region.getByRole("heading", { name: "No custom rules match" })).toBeVisible();

  reviewerEmptyHeld = new Promise<void>((resolve) => { releaseReviewerEmpty = resolve; });
  const askedReviewerEmpty = page.waitForRequest(/\/api\/test-catalog\/custom-rules$/);
  await search.fill("");
  await askedReviewerEmpty;
  await expect(region).toBeVisible();
  await expect(region.locator('[aria-busy="true"]')).toBeVisible();
  await expect(matchCount).toHaveCount(0);
  await expect(page.getByRole("heading", { name: "No tests to show" })).toHaveCount(0);
  await expect(search).toBeVisible();

  releaseReviewerEmpty();
  await expect(region).toBeVisible();
  await expect(region.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(region.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(page.getByRole("heading", { name: "No tests to show" })).toHaveCount(0);

  await region.getByRole("button", { name: "Retry" }).click();
  await expect(titles).toHaveText([restore.title]);
  await expect(region.getByText("1 rule", { exact: true })).toBeVisible();
});

test("custom rules read for another session withdraw what was shown and wait for manual access recheck", async ({ page }) => {
  await page.clock.install();
  let sessionReads = 0;
  let catalogAttempts = 0;
  let foreign = false;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await mockCatalog(page, operator, [reported, stale, reviewed], { pageSize: 2 });
  await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) => {
    catalogAttempts += 1;
    if (!foreign) return route.fallback();
    return route.fulfill({ json: { access: { ...operator, memberId: "someone-else" }, rules: [reported], nextAfter: null, total: 1 } });
  });
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const titles = region.getByRole("row").getByRole("link");
  await expect(titles).toHaveText([restore.title, rotation.title]);
  await region.getByRole("button", { name: "Go to next page" }).click();
  await expect(titles).toHaveText([firewall.title]);
  const beforeSession = sessionReads;
  const beforeCatalog = catalogAttempts;
  foreign = true;
  // Page 1 is read again on the way back, and answers for another member.
  await region.getByRole("button", { name: "Go to previous page" }).click();
  const alert = region.getByRole("alert").filter({ hasText: /\S/ });
  const recheck = region.getByRole("button", { name: "Recheck access", exact: true });
  await expect(alert).toBeVisible();
  await expect(recheck).toBeVisible();
  await expect(region.getByRole("table")).toHaveCount(0);
  await expect(region.getByRole("button", { name: "Retry" })).toHaveCount(0);

  await page.clock.fastForward(300);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  expect(sessionReads).toBe(beforeSession);
  expect(catalogAttempts).toBe(beforeCatalog + 1);

  foreign = false;
  await recheck.click();
  await expect(titles).toHaveText([restore.title, rotation.title]);
  expect(sessionReads).toBe(beforeSession + 1);
  expect(catalogAttempts).toBe(beforeCatalog + 2);
});

const outOfScopeCustomCatalogReplies: ReadonlyArray<{ kind: string; reply: Answer }> = [
  {
    kind: "an unreadable non-JSON body",
    reply: { status: 200, contentType: "text/html", body: "<html><body>proxy error</body></html>" },
  },
  {
    kind: "mismatched workspace access",
    reply: {
      json: {
        access: { ...operator, workspaceId: "other-workspace" },
        rules: [reported],
        nextAfter: null,
        total: 1,
      },
    },
  },
];

for (const { kind, reply } of outOfScopeCustomCatalogReplies) {
  test(`a custom rules catalog reply with ${kind} settles as unavailable without repeating requests and recovers on manual recheck`, async ({ page }) => {
    await page.clock.install();
    let sessionReads = 0;
    let catalogReadCount = 0;
    let replyValid = false;
    await page.route("**/api/session", (route) => {
      sessionReads += 1;
      return route.fulfill({ json: operator });
    });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await mockCatalog(page, operator, [reported]);
    await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) => {
      catalogReadCount += 1;
      return replyValid ? route.fallback() : route.fulfill(reply);
    });

    await page.goto("/?view=tests");
    const region = page.getByRole("region", { name: "Custom rules" });
    const alert = region.getByRole("alert").filter({ hasText: /\S/ });
    const recheck = region.getByRole("button", { name: "Recheck access", exact: true });
    await expect(alert).toBeVisible();
    await expect(recheck).toBeVisible();
    await expect(region.getByRole("table")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Define custom rule" })).toHaveCount(0);
    await expect(region.getByRole("button", { name: "Retry" })).toHaveCount(0);

    await page.clock.fastForward(300);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    expect(sessionReads).toBe(1);
    expect(catalogReadCount).toBe(1);
    await expect(alert).toBeVisible();

    replyValid = true;
    await recheck.click();
    await expect(region.getByRole("link", { name: restore.title })).toBeVisible();
    await expect(alert).toHaveCount(0);
    expect(sessionReads).toBe(2);
    expect(catalogReadCount).toBe(2);
  });
}

for (const [status, heading] of [[401, /^Sign in/], [403, /^View unavailable$/]] as const) {
  test(`a custom rules catalog reply that answers ${status} goes through the shared session handler`, async ({ page }) => {
    await signIn(page, operator);
    await mockCatalog(page, operator, [reported]);
    await page.route(/\/api\/test-catalog\/custom-rules(?:\?|$)/, (route) =>
      route.fulfill({ status, json: { error: status === 401 ? "session_required" : "role_not_allowed" } }));
    await page.goto("/?view=tests");
    await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
    await expect(page.getByRole("region", { name: "Custom rules" })).toHaveCount(0);
  });
}

test("a failed read of a rule's next results keeps the record and its first results, and Retry reads them", async ({ page }) => {
  await signIn(page, operator);
  const results: Result[] = ["alpha", "beta", "gamma"].map((subject, index) => ({
    ...restoreResults[0]!, subject: `${subject}-db`, checkId: `custom-${index + 1}`,
  }));
  await mockCatalog(page, operator, [reported], { results, resultPageSize: 2 });
  let failing = true;
  await page.route(/\/api\/custom-rules\/[^/?]+\?after=/, (route) =>
    failing ? route.fulfill({ status: 500, json: { error: "access_unavailable" } }) : route.fallback());
  await page.goto(`/?view=tests&custom=${restore.id}`);
  const region = page.getByRole("region", { name: "Results" });
  const rows = region.getByRole("row").filter({ hasText: /-db/ });
  await expect(rows).toHaveCount(2);
  await region.getByRole("button", { name: "Go to next page" }).click();
  await expect(page.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: restore.title })).toBeVisible();
  await expect(rows.first()).toContainText("alpha-db");
  await expect(page.getByRole("region", { name: "Definition" })).toBeVisible();
  await expect(region.getByRole("button", { name: "Go to previous page" })).toBeEnabled();
  failing = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("gamma-db");
});

test("a rule's record that stops answering for the viewer withdraws what it showed", async ({ page }) => {
  await signIn(page, operator);
  const results: Result[] = ["alpha", "beta", "gamma"].map((subject, index) => ({
    ...restoreResults[0]!, subject: `${subject}-db`, checkId: `custom-${index + 1}`,
  }));
  let gone = false;
  await mockCatalog(page, operator, [reported], {
    results, resultPageSize: 2, record: () => gone ? { status: 404, json: { error: "not_found" } } : undefined,
  });
  await page.goto(`/?view=tests&custom=${restore.id}`);
  const region = page.getByRole("region", { name: "Results" });
  const rows = region.getByRole("row").filter({ hasText: /-db/ });
  await expect(rows).toHaveCount(2);
  await region.getByRole("button", { name: "Go to next page" }).click();
  await expect(rows.first()).toContainText("gamma-db");
  gone = true;
  // Page 1 is read again on the way back, and the rule is no longer there.
  await region.getByRole("button", { name: "Go to previous page" }).click();
  await expect(page.getByRole("link", { name: "Back to tests", exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Recheck access" })).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 2, name: "Custom rule unavailable" })).toBeVisible();
  await expect(page.getByText(/-db/)).toHaveCount(0);
  await expect(page.getByRole("heading", { level: 1, name: restore.title })).toHaveCount(0);
});

test("a custom rule with a coverage this release does not know shows an error, and Retry reads it again", async ({ page }) => {
  await signIn(page, operator);
  let malformed = true;
  const { recordReads } = await mockCatalog(page, operator, [reported], {
    record: () => malformed ? {
      status: 200,
      json: {
        access: operator, entry: reported, nextAfter: null, controls: [],
        results: [{ ...restoreResults[1]!, coverage: "partial" }],
      },
    } : undefined,
  });
  await page.goto(`/?view=tests&custom=${restore.id}`);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  malformed = false;
  await page.getByRole("button", { name: "Retry" }).click();
  await expect(page.getByRole("heading", { name: restore.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Results" }).getByRole("row").filter({ hasText: "billing-db" })).toBeVisible();
  expect(recordReads).toHaveLength(2);
});

test("a rule's record pages its results and a failed read recovers with Retry", async ({ page }) => {
  await signIn(page, operator);
  const results: Result[] = ["alpha", "beta", "gamma"].map((subject, index) => ({
    ...restoreResults[0]!, subject: `${subject}-db`, checkId: `custom-${index + 1}`,
  }));
  let failNext = true;
  const { recordReads } = await mockCatalog(page, operator, [reported], {
    results, resultPageSize: 2,
    record: () => {
      if (!failNext) return undefined;
      failNext = false;
      return { status: 500, json: { error: "access_unavailable" } };
    },
  });
  await page.goto(`/?view=tests&custom=${restore.id}`);
  await expect(page.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await page.getByRole("button", { name: "Retry" }).click();

  const region = page.getByRole("region", { name: "Results" });
  const rows = region.getByRole("row").filter({ hasText: /-db/ });
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText("alpha-db");
  await region.getByRole("button", { name: "Go to next page" }).click();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("gamma-db");
  expect(recordReads.at(-1)!.get("after")).toBe("custom-2");
  await region.getByRole("button", { name: "Go to previous page" }).click();
  await expect(rows).toHaveCount(2);
  await expect(rows.first()).toContainText("alpha-db");
});

for (const [status, heading] of [[401, /^Sign in/], [403, /^View unavailable$/], [404, /^Custom rule unavailable$/]] as const) {
  test(`a rule's record that answers ${status} shows no results`, async ({ page }) => {
    await signIn(page, operator);
    await mockCatalog(page, operator, [reported], {
      record: () => ({ status, json: { error: status === 404 ? "not_found" : "role_not_allowed" } }),
    });
    await page.goto(`/?view=tests&custom=${restore.id}`);
    await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
    await expect(page.getByRole("region", { name: "Results" })).toHaveCount(0);
  });
}

const outOfScopeCustomRecordReplies: ReadonlyArray<{ kind: string; reply: Answer }> = [
  {
    kind: "an unreadable non-JSON body",
    reply: { status: 200, contentType: "text/html", body: "<html><body>proxy error</body></html>" },
  },
  {
    kind: "mismatched workspace access",
    reply: {
      json: {
        access: { ...operator, workspaceId: "other-workspace" },
        entry: reported,
        results: restoreResults,
        nextAfter: null,
        controls: [],
      },
    },
  },
];

for (const { kind, reply } of outOfScopeCustomRecordReplies) {
  test(`a custom rule record reply with ${kind} settles as unavailable without repeating requests and recovers on manual recheck`, async ({ page }) => {
    await page.clock.install();
    let sessionReads = 0;
    let recordReads = 0;
    let replyValid = false;
    await page.route("**/api/session", (route) => {
      sessionReads += 1;
      return route.fulfill({ json: operator });
    });
    await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
    await mockCatalog(page, operator, [reported], {
      record: () => {
        recordReads += 1;
        return replyValid ? undefined : reply;
      },
    });

    await page.goto(`/?view=tests&custom=${restore.id}`);
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    const alert = page.getByRole("alert").filter({ hasText: /\S/ });
    const recheck = page.getByRole("button", { name: "Recheck access", exact: true });
    await expect(alert).toBeVisible();
    await expect(recheck).toBeVisible();
    await expect(page.getByRole("region", { name: "Results" })).toHaveCount(0);

    await page.clock.fastForward(300);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    expect(sessionReads).toBe(1);
    expect(recordReads).toBe(1);
    await expect(alert).toBeVisible();

    replyValid = true;
    await recheck.click();
    await expect(page.getByRole("heading", { name: restore.title, level: 1 })).toBeVisible();
    await expect(page.getByRole("region", { name: "Results" }).getByRole("row").filter({ hasText: "orders-db" })).toBeVisible();
    expect(sessionReads).toBe(2);
    expect(recordReads).toBe(2);
  });
}

test("closing a define form with input asks first", async ({ page }) => {
  await signIn(page, operator);
  const { writes } = await mockCatalog(page, operator, [reported]);
  await page.goto("/?view=tests");
  await expectChangedAsksFirst(page, () => openDefine(page),
    (drawer) => drawer.getByRole("textbox", { name: /Title/ }).fill("Firewall rules reviewed"),
    (drawer) => expect(drawer.getByRole("textbox", { name: /Title/ })).toHaveValue("Firewall rules reviewed"));
  expect(writes).toHaveLength(0);
});

test("hours Expected every refuses are never sent in place of the hours it took before, and count as input", async ({ page }) => {
  await signIn(page, operator);
  const { writes } = await mockCatalog(page, operator, [reported]);
  await page.goto("/?view=tests");
  let drawer = await openDefine(page);
  await fillDefinition(page, firewall.id);
  const hours = drawer.getByRole("spinbutton", { name: /Expected every/ });
  await page.keyboard.press("Tab");
  for (const refused of ["1.5", "24h"]) {
    await hours.fill(refused);
    await drawer.getByRole("button", { name: "Define rule" }).click();
    await expect(hours).toHaveAttribute("aria-invalid", "true");
    await expect(hours).toBeFocused();
    await expect(drawer).toBeVisible();
  }
  expect(writes).toHaveLength(0);
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await discardDialog(page).getByRole("button", { name: "Discard changes" }).click();
  await expect(drawer).toBeHidden();

  // Refused text alone is input: closing the form asks first.
  drawer = await openDefine(page);
  await drawer.getByRole("spinbutton", { name: /Expected every/ }).fill("24h");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Escape");
  await expect(discardDialog(page)).toBeVisible();
  expect(writes).toHaveLength(0);
});

test("Expected every is checked when it loses focus, against the hours it has just taken", async ({ page }) => {
  await signIn(page, operator);
  const { writes } = await mockCatalog(page, operator, [reported]);
  await page.goto("/?view=tests");
  const drawer = await openDefine(page);
  const hours = drawer.getByRole("spinbutton", { name: /Expected every/ });
  await hours.fill("9999999999");
  await expect(hours).not.toHaveAttribute("aria-invalid", "true");
  await page.keyboard.press("Tab");
  await expect(hours).toHaveAttribute("aria-invalid", "true");
  await hours.fill("24");
  await page.keyboard.press("Tab");
  await expect(hours).not.toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);
});

test("a define refused twice for a taken identifier says so both times", async ({ page }) => {
  await signIn(page, operator);
  const { writes } = await mockCatalog(page, operator, [reported, stale]);
  await page.goto("/?view=tests");
  const drawer = await openDefine(page);
  const identifier = drawer.getByRole("textbox", { name: /Identifier/ });
  await fillDefinition(page, restore.id);
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(identifier).toHaveAttribute("aria-invalid", "true");
  await expect(identifier).toBeFocused();

  await identifier.fill(rotation.id);
  await expect(identifier).not.toHaveAttribute("aria-invalid", "true");
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect.poll(() => writes.length).toBe(2);
  await expect(identifier).toHaveAttribute("aria-invalid", "true");
  await expect(identifier).toBeFocused();
  await expect(drawer).toBeVisible();
});

test("a define the server fails keeps the input and says so", async ({ page }) => {
  await signIn(page, operator);
  const { writes } = await mockCatalog(page, operator, [reported], {
    define: () => ({ status: 500, json: { error: "access_unavailable" } }),
  });
  await page.goto("/?view=tests");
  const drawer = await openDefine(page);
  await fillDefinition(page, firewall.id);
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /Identifier/ })).toHaveValue(firewall.id);
  await expect(drawer.getByRole("textbox", { name: /Title/ })).toHaveValue("Firewall rules reviewed");
  expect(writes).toHaveLength(1);
});

for (const [status, heading] of [[401, /^Sign in/], [403, /^View unavailable$/]] as const) {
  test(`a define the server answers ${status} keeps the drawer with what was typed, and closing it goes through the session's path`, async ({ page }) => {
    await signIn(page, operator);
    const { writes } = await mockCatalog(page, operator, [reported], {
      define: () => ({ status, json: { error: status === 401 ? "session_required" : "role_not_allowed" } }),
    });
    await page.goto("/?view=tests");
    const drawer = await openDefine(page);
    await fillDefinition(page, firewall.id);
    if (status === 401) {
      await page.route("**/api/session", (route) => route.fulfill({ status: 401, json: { error: "sign_in_required" } }));
    }
    await drawer.getByRole("button", { name: "Define rule" }).click();
    await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
    await expect(drawer.getByRole("textbox", { name: /Identifier/ })).toHaveValue(firewall.id);
    await expect(page.getByRole("heading", { name: heading })).toHaveCount(0);

    await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
    await page.getByRole("button", { name: "Discard changes", exact: true }).click();
    await expect(page.getByRole("heading", { name: heading }).first()).toBeVisible();
    await expect(page.getByRole("dialog", { name: "Define custom rule" })).toHaveCount(0);
    expect(writes).toHaveLength(1);
  });
}

test("a define that answers with an unreadable reply closes the drawer and waits for manual access recheck", async ({ page }) => {
  await page.clock.install();
  let sessionReads = 0;
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  const { writes, catalogReads } = await mockCatalog(page, operator, [reported], {
    define: () => ({ status: 200, contentType: "text/html", body: "<html><body>proxy error</body></html>" }),
  });
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  await expect(region.getByRole("link", { name: restore.title })).toBeVisible();
  const beforeSession = sessionReads;
  const beforeCatalog = catalogReads.length;

  const drawer = await openDefine(page);
  await fillDefinition(page, firewall.id);
  await drawer.getByRole("button", { name: "Define rule" }).click();

  const alert = region.getByRole("alert").filter({ hasText: /\S/ });
  const recheck = region.getByRole("button", { name: "Recheck access", exact: true });
  await expect(drawer).toHaveCount(0);
  await expect(alert).toBeVisible();
  await expect(recheck).toBeVisible();
  await expect(region.getByRole("table")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Define custom rule" })).toHaveCount(0);
  await expect(region.getByRole("button", { name: "Retry" })).toHaveCount(0);
  expect(writes).toHaveLength(1);

  await page.clock.fastForward(300);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  expect(sessionReads).toBe(beforeSession);
  expect(catalogReads).toHaveLength(beforeCatalog);

  await recheck.click();
  await expect(region.getByRole("link", { name: restore.title })).toBeVisible();
  await expect(alert).toHaveCount(0);
  expect(sessionReads).toBe(beforeSession + 1);
  expect(catalogReads).toHaveLength(beforeCatalog + 1);

  // When Built-in tests are present (tabbed catalog) and define returns an unreadable reply from Built-in tests,
  // the screen switches to Custom rules so the unavailable alert and Recheck access stay visible.
  await page.unrouteAll({ behavior: "wait" });
  await page.route("**/api/session", (route) => {
    sessionReads += 1;
    return route.fulfill({ json: operator });
  });
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [], nextBefore: null } }));
  const tabbed = await mockCatalog(page, operator, [reported], {
    builtIn: [builtInEntry],
    define: () => ({ status: 200, contentType: "text/html", body: "<html><body>proxy error</body></html>" }),
  });
  await page.goto("/tests");
  await expect(page.getByRole("navigation", { name: "Test lists" }).getByRole("link", { name: "Built-in tests" })).toHaveAttribute("aria-current", "page");
  const beforeTabSession = sessionReads;
  const beforeTabCatalog = tabbed.catalogReads.length;

  const tabbedDrawer = await openDefine(page);
  await fillDefinition(page, firewall.id);
  await tabbedDrawer.getByRole("button", { name: "Define rule" }).click();

  await expect(tabbedDrawer).toHaveCount(0);
  await expect(page.getByRole("navigation", { name: "Test lists" }).getByRole("link", { name: "Custom rules" })).toHaveAttribute("aria-current", "page");
  await expect(alert).toBeVisible();
  await expect(recheck).toBeVisible();
  await expect(page.getByRole("button", { name: "Define custom rule" })).toHaveCount(0);
  await page.clock.fastForward(300);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  expect(sessionReads).toBe(beforeTabSession);
  expect(tabbed.catalogReads).toHaveLength(beforeTabCatalog);
});

test("an operator who does not manage the program reads custom rules but defines none", async ({ page }) => {
  await signIn(page, controlOwner);
  await mockCatalog(page, controlOwner, [reported]);
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  await expect(region.getByRole("link", { name: restore.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Define custom rule" })).toHaveCount(0);
});

test("an administrator creates a push token for the custom rules it reports", async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale]);
  const writes: CreateToken[] = [];
  const expiry = { defaultExpiresOn: "2027-01-05", earliestExpiresOn: "2026-12-07", latestExpiresOn: "2027-12-07" };
  const value = `oct_9f8e7d6c5b4a3921_${"c".repeat(64)}`;
  await page.route(/\/api\/api-tokens(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") {
      return route.fulfill({ json: { access: operator, tokens: [], nextAfter: null, expiry, requestsPerMinute: 60 } });
    }
    const body: CreateToken = route.request().postDataJSON();
    writes.push(body);
    const token: TokenRow = {
      id: "8", name: body.name, scopes: body.scopes, hint: value.slice(0, 20), state: "active",
      customRules: [{ id: restore.id, title: restore.title }], controls: [], evidenceRequests: [],
      createdBy: priya, createdAt: "2026-12-06T10:00:00Z", expiresAt: `${body.expiresOn}T00:00:00Z`, lastUsedAt: null,
      revokedAt: null, revokedBy: null,
    };
    return route.fulfill({ json: { access: operator, token, value } });
  });
  await page.goto("/?view=api-tokens");
  await page.getByRole("button", { name: "Create API token", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Create API token", exact: true });
  await drawer.getByRole("textbox", { name: /Name/ }).fill("Backup script");
  await drawer.getByRole("checkbox", { name: /Read status/ }).uncheck();
  await drawer.getByRole("checkbox", { name: /Push results/ }).check();
  await expect(drawer.getByRole("checkbox", { name: new RegExp(restore.title) })).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: new RegExp(rotation.title) })).toHaveCount(0);
  await drawer.getByRole("button", { name: "Create API token" }).click();
  expect(writes).toHaveLength(0);

  await drawer.getByRole("checkbox", { name: new RegExp(restore.title) }).check();
  await drawer.getByRole("button", { name: "Load more custom rules" }).click();
  await expect(drawer.getByRole("checkbox", { name: new RegExp(rotation.title) })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Load more custom rules" })).toHaveCount(0);
  await expect(drawer.getByRole("checkbox", { name: new RegExp(restore.title) })).toBeChecked();
  await drawer.getByRole("button", { name: "Create API token" }).click();
  await expect(page.getByRole("alertdialog", { name: "New API token" })).toBeVisible();
  expect(writes).toEqual([{
    name: "Backup script", scopes: ["push_results"], customRules: [restore.id], expiresOn: expiry.defaultExpiresOn, requestId,
  }]);
});

test("an operator edits a rule as a new version, links to its token and retires it behind the Archived filter", async ({ page }) => {
  await signIn(page, operator);
  const { revisions, retirements } = await mockCatalog(page, operator, [reported, stale]);
  await page.goto(`/tests?custom=${restore.id}`);
  const heading = page.getByRole("heading", { name: restore.title, level: 1 });
  await expect(heading).toBeVisible();
  const token = page.getByRole("link", { name: "Create API token" });
  const href = new URL(await token.getAttribute("href") ?? "", page.url());
  expect(href.pathname).toBe("/settings/api-tokens");
  expect(Object.fromEntries(href.searchParams)).toEqual({ create: "push_results", rule: restore.id });

  // The identifier never changes; the rest saves as the rule's next version.
  await page.getByRole("button", { name: "Edit rule" }).click();
  const drawer = page.getByRole("dialog", { name: "Edit custom rule" });
  const identifier = drawer.getByRole("textbox", { name: /Identifier/ });
  await expect(identifier).toHaveValue(restore.id);
  await expect(identifier).not.toBeEditable();
  await expect(drawer.getByRole("textbox", { name: /Title/ })).toHaveValue(restore.title);
  await drawer.getByRole("textbox", { name: /Title/ }).fill("Backup restore drill");
  await drawer.getByRole("spinbutton", { name: /Expected every/ }).fill("48");
  await drawer.getByRole("button", { name: "Save changes" }).click();
  await expect(drawer).toBeHidden();
  expect(revisions).toEqual([{
    ruleId: restore.id, version: 1, title: "Backup restore drill", description: restore.description,
    passesWhen: restore.passesWhen, failsWhen: restore.failsWhen, cadenceHours: 48, requestId,
  }]);
  await expect(page.getByRole("heading", { name: "Backup restore drill", level: 1 })).toBeVisible();
  await expectOneToastOnly(page);

  // Retiring asks first; Cancel retires nothing.
  const more = page.getByRole("button", { name: /^More actions for / });
  await more.click();
  await page.getByRole("menuitem", { name: "Retire rule" }).click();
  const confirm = page.getByRole("alertdialog");
  await expect(confirm.getByRole("button", { name: "Cancel" })).toBeFocused();
  await confirm.getByRole("button", { name: "Cancel" }).click();
  await expect(confirm).toBeHidden();
  expect(retirements).toHaveLength(0);
  await more.click();
  await page.getByRole("menuitem", { name: "Retire rule" }).click();
  await page.getByRole("alertdialog").getByRole("button", { name: "Retire rule" }).click();
  await expect(page.getByRole("alertdialog")).toBeHidden();
  expect(retirements).toEqual([{ ruleId: restore.id, requestId }]);
  // A retired rule is not edited, not retired again and gets no new token.
  await expect(page.getByRole("button", { name: "Edit rule" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^More actions for / })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Create API token" })).toHaveCount(0);

  // It leaves the Custom rules list and is listed under Archived.
  await page.goto("/tests?tab=custom");
  const region = page.getByRole("region", { name: "Custom rules" });
  await expect(region.getByRole("link", { name: rotation.title })).toBeVisible();
  await expect(region.getByRole("link", { name: "Backup restore drill" })).toHaveCount(0);
  const shown = page.getByRole("search", { name: "Filter tests" }).getByRole("combobox", { name: "Custom rules shown" });
  await shown.click();
  await page.getByRole("option", { name: "Archived", exact: true }).click();
  await expect(page).toHaveURL(/[?&]status=archived\b/);
  await expect(region.getByRole("link", { name: "Backup restore drill" })).toBeVisible();
  await expect(region.getByRole("link", { name: rotation.title })).toHaveCount(0);
  await page.reload();
  await expect(region.getByRole("link", { name: "Backup restore drill" })).toBeVisible();
});

test("an administrator who does not manage the program links to a token for a rule but edits and retires none", async ({ page }) => {
  const administrator = {
    ...operator, presets: ["administrator", "control_owner"], capabilities: [
      { capability: "workspace_administration", reach: "workspace" }, { capability: "contribution", reach: "own_controls" },
    ],
  } satisfies WorkspaceAccess;
  await signIn(page, administrator);
  await mockCatalog(page, administrator, [reported]);
  await page.goto(`/tests?custom=${restore.id}`);
  await expect(page.getByRole("heading", { name: restore.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Create API token" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit rule" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^More actions for / })).toHaveCount(0);

  // A member who may do neither gets neither.
  await page.unrouteAll({ behavior: "wait" });
  await signIn(page, controlOwner);
  await mockCatalog(page, controlOwner, [reported]);
  await page.goto(`/tests?custom=${restore.id}`);
  await expect(page.getByRole("heading", { name: restore.title, level: 1 })).toBeVisible();
  await expect(page.getByRole("link", { name: "Create API token" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Edit rule" })).toHaveCount(0);
});

test("a self-reported check names its token and coverage instead of a connector", async ({ page }) => {
  await page.route("**/api/session", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  const check = {
    id: "custom-2", title: restore.title, description: restore.description, repository: "billing-db",
    checkedAt: "2026-12-06T03:00:00Z", status: "insufficient_evidence", rule: restore.passesWhen,
    observations: [{
      id: "1", label: "Restore", detail: "Two tables were skipped.", recordedAt: "2026-12-06T03:00:00Z",
      source: "Self-reported through the API token Backup script",
    }],
    selfReported: {
      ruleId: restore.id, ruleTitle: restore.title, tokenName: "Backup script",
      coverage: "incomplete", coverageReason: "Two tables were skipped",
    },
  } as const satisfies Check;
  await routeChecks(page, (route) => route.fulfill({ json: { checks: [check] } }));
  await page.goto("/evidence");
  await page.getByRole("link", { name: `${check.title} ${check.repository} Self-reported`, exact: true }).click();
  const details = page.getByRole("article", { name: check.title, exact: true });
  await expect(details.getByText(/Self-reported/).first()).toBeVisible();
  await expect(details.getByText("Backup script").first()).toBeVisible();
  await expect(details.getByText("Passed", { exact: true })).toHaveCount(0);
  const fact = (label: string) => details.getByRole("term").filter({ hasText: new RegExp(`^${label}$`) }).locator("+ dd");
  await expect(fact("Subject")).toContainText(check.repository);
  await expect(fact("Source")).toContainText("Backup script");
  await expect(fact("Coverage")).toContainText("Two tables were skipped");
  await expect(details.getByRole("term").filter({ hasText: /^Repository$/ })).toHaveCount(0);
});

test("a refused define keeps the drawer and what was typed, and the retry defines the rule", async ({ page }) => {
  await signIn(page, operator);
  let refuse = true;
  const { writes } = await mockCatalog(page, operator, [reported], {
    define: () => (refuse ? { status: 403, json: { error: "role_not_allowed" } } : undefined),
  });
  await page.goto("/?view=tests");
  const drawer = await openDefine(page);
  await fillDefinition(page, firewall.id);
  await drawer.getByRole("button", { name: "Define rule" }).click();

  // The refusal stays in the drawer with every field as typed, and the catalog behind it stays.
  await expect(drawer.getByRole("alert").filter({ hasText: /\S/ })).toBeVisible();
  await expect(drawer.getByRole("textbox", { name: /Title/ })).toHaveValue("Firewall rules reviewed");
  await expect(drawer.getByRole("textbox", { name: /Identifier/ })).toHaveValue(firewall.id);
  expect(writes).toHaveLength(1);

  refuse = false;
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(drawer).toBeHidden();
  expect(writes).toHaveLength(2);
  expect(writes[1]).toEqual(writes[0]);
  await expect(page.getByRole("region", { name: "Custom rules" }).getByRole("link", { name: "Firewall rules reviewed" })).toBeVisible();
});
