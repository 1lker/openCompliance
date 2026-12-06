import { expect, test, type Page } from "@playwright/test";
import type { Check, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { routeChecks } from "./support/checkRoutes";
import { expectOneToastOnly } from "./support/toast";

type Catalog = components["schemas"]["TestCatalog"];
type Entry = components["schemas"]["CustomCatalogEntry"];
type Definition = components["schemas"]["CustomRuleDefinition"];
type Detail = components["schemas"]["CustomRuleDetail"];
type Create = components["schemas"]["CreateCustomRule"];
type TokenRow = components["schemas"]["ApiTokenRow"];
type CreateToken = components["schemas"]["CreateApiToken"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const reviewer = { workspaceId: "northwind", memberId: "daniel-okafor", role: "reviewer" } satisfies WorkspaceAccess;
const priya = { id: "priya-shah", displayName: "Priya Shah", active: true };
const requestId = expect.stringMatching(/^[a-z0-9_-]{1,64}$/);

const restore: Definition = {
  id: "backups.restore-tested", title: "Backup restore tested",
  description: "A backup of each production database was restored into a scratch instance and read back.",
  passesWhen: "The restore finished and every table was read.", failsWhen: "The restore failed or a table could not be read.",
  cadenceHours: 24, createdBy: priya, createdAt: "2026-12-01T09:00:00Z",
};
const rotation: Definition = {
  ...restore, id: "keys.rotation", title: "Signing key rotated", cadenceHours: 720,
};

const reported: Entry = {
  rule: restore, state: "reported", latestReportedAt: "2026-12-06T04:00:00Z",
  subjects: [
    { subject: "orders-db", result: "passed", coverage: "complete", coverageReason: null, checkedAt: "2026-12-06T04:00:00Z", checkId: "custom-1", tokenName: "Backup script" },
    { subject: "billing-db", result: "insufficient_evidence", coverage: "incomplete", coverageReason: "Two tables were skipped", checkedAt: "2026-12-06T03:00:00Z", checkId: "custom-2", tokenName: "Backup script" },
  ],
};
const stale: Entry = { rule: rotation, state: "not_reported", latestReportedAt: null, subjects: [] };

function catalog(access: WorkspaceAccess, custom: Entry[]): Catalog {
  return { access, entries: [], unknown: [], custom };
}

function detail(access: WorkspaceAccess, entry: Entry): Detail {
  return {
    access, entry, nextAfter: null,
    results: entry.subjects.map((subject) => ({ ...subject, reportedOutcome: subject.coverage === "complete" ? subject.result : "passed" })),
    controls: access.role === "operator" ? [{ controlId: "14", title: "Backups are restorable", controlRevision: 2, checkId: "custom-1" }] : [],
  };
}

async function signIn(page: Page, access: WorkspaceAccess) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

async function mockCatalog(page: Page, access: WorkspaceAccess, custom: Entry[]) {
  let entries = [...custom];
  const writes: Create[] = [];
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({ json: catalog(access, entries) }));
  await page.route(/\/api\/custom-rules(?:\?|$)/, (route) => {
    if (route.request().method() !== "POST") {
      // One rule a page, by identifier: the drawer reads the next page on demand.
      const after = new URL(route.request().url()).searchParams.get("after");
      const rest = entries.map((entry) => entry.rule).filter((rule) => after === null || rule.id > after)
        .sort((left, right) => (left.id < right.id ? -1 : 1));
      return route.fulfill({ json: { access, rules: rest.slice(0, 1), nextAfter: rest.length > 1 ? rest[0]!.id : null } });
    }
    const body: Create = route.request().postDataJSON();
    writes.push(body);
    if (body.id === restore.id) return route.fulfill({ status: 409, json: { error: "rule_id_taken" } });
    const rule: Definition = {
      id: body.id, title: body.title, description: body.description, passesWhen: body.passesWhen,
      failsWhen: body.failsWhen, cadenceHours: body.cadenceHours, createdBy: priya, createdAt: "2026-12-06T10:00:00Z",
    };
    entries = [...entries, { rule, state: "not_reported", latestReportedAt: null, subjects: [] }];
    return route.fulfill({ json: { access, rule } });
  });
  await page.route(/\/api\/custom-rules\/[^/?]+(?:\?|$)/, (route) => {
    const id = decodeURIComponent(new URL(route.request().url()).pathname.split("/").at(-1)!);
    const entry = entries.find((candidate) => candidate.rule.id === id);
    return entry
      ? route.fulfill({ json: detail(access, entry) })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  return writes;
}

test("an operator defines a custom rule, which is not reported until a result arrives", { tag: "@matrix" }, async ({ page }) => {
  await signIn(page, operator);
  const writes = await mockCatalog(page, operator, [reported]);
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  await expect(region.getByRole("link", { name: restore.title })).toBeVisible();
  const scan = await scanAccessibility(page, (axe) =>
    axe.include("#astryx-app-shell-main").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]));
  expect(scan.violations).toEqual([]);

  const open = region.getByRole("button", { name: "Define custom rule" });
  await open.click();
  const drawer = page.getByRole("dialog", { name: "Define custom rule" });
  await expect(drawer.getByRole("textbox", { name: /Identifier/ })).toBeFocused();
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(drawer.getByRole("textbox", { name: /Identifier/ })).toHaveAttribute("aria-invalid", "true");
  expect(writes).toHaveLength(0);

  // An identifier a rule already has is refused under the field and keeps the input.
  await drawer.getByRole("textbox", { name: /Identifier/ }).fill(restore.id);
  await drawer.getByRole("textbox", { name: /Title/ }).fill("Firewall rules reviewed");
  await drawer.getByRole("textbox", { name: /What it checks/ }).fill("Every firewall rule has an owner and a reason.");
  await drawer.getByRole("textbox", { name: /Passes when/ }).fill("Every rule has both.");
  await drawer.getByRole("textbox", { name: /Fails when/ }).fill("A rule lacks either.");
  await drawer.getByRole("spinbutton", { name: /Expected every/ }).fill("168");
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(drawer.getByRole("textbox", { name: /Identifier/ })).toHaveAttribute("aria-invalid", "true");
  await expect(drawer.getByRole("textbox", { name: /Title/ })).toHaveValue("Firewall rules reviewed");

  await drawer.getByRole("textbox", { name: /Identifier/ }).fill("network.firewall-reviewed");
  await drawer.getByRole("button", { name: "Define rule" }).click();
  await expect(drawer).toBeHidden();
  expect(writes.at(-1)).toEqual({
    id: "network.firewall-reviewed", title: "Firewall rules reviewed",
    description: "Every firewall rule has an owner and a reason.", passesWhen: "Every rule has both.",
    failsWhen: "A rule lacks either.", cadenceHours: 168, requestId,
  });
  await expectOneToastOnly(page);
  const row = region.getByRole("row").filter({ has: page.getByRole("link", { name: "Firewall rules reviewed" }) });
  await expect(row.getByText("Not reported", { exact: true })).toBeVisible();
  await expect(row.getByText("Passed", { exact: true })).toHaveCount(0);
});

test("a rule's record shows each result self-reported, and an incomplete one never as passed", { tag: "@matrix" }, async ({ page }) => {
  await signIn(page, operator);
  await mockCatalog(page, operator, [reported, stale]);
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  const staleRow = region.getByRole("row").filter({ has: page.getByRole("link", { name: rotation.title }) });
  await expect(staleRow.getByText("Not reported", { exact: true })).toBeVisible();
  const reportedRow = region.getByRole("row").filter({ has: page.getByRole("link", { name: restore.title }) });
  await expect(reportedRow.getByText("Reported", { exact: true })).toBeVisible();
  await expect(reportedRow.getByText(/Self-reported/).first()).toBeVisible();

  await reportedRow.getByRole("link", { name: restore.title }).click();
  await expect(page).toHaveURL(/[?&]custom=backups\.restore-tested\b/);
  const heading = page.getByRole("heading", { name: restore.title, level: 2 });
  await expect(heading).toBeFocused();
  const results = page.getByRole("region", { name: "Results" }).getByRole("table");
  const incomplete = results.getByRole("row").filter({ hasText: "billing-db" });
  await expect(incomplete.getByText("Insufficient evidence", { exact: true })).toBeVisible();
  await expect(incomplete.getByText("Passed", { exact: true })).toHaveCount(0);
  await expect(incomplete.getByText(/Self-reported/)).toBeVisible();
  await expect(results.getByRole("row").filter({ hasText: "orders-db" }).getByRole("link"))
    .toHaveAttribute("href", /check=custom-1/);
  await expect(page.getByRole("region", { name: "Pinned to controls" }).getByRole("link", { name: "Backups are restorable" }))
    .toBeVisible();
  const viewport = await page.evaluate(() => ({
    available: document.documentElement.clientWidth,
    document: document.documentElement.scrollWidth,
  }));
  expect(viewport.document).toBeLessThanOrEqual(viewport.available);
  const scan = await scanAccessibility(page, (axe) =>
    axe.include("#astryx-app-shell-main").withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]));
  expect(scan.violations).toEqual([]);
});

test("a reviewer reads the custom rules behind their selections and defines none", async ({ page }) => {
  await signIn(page, reviewer);
  const writes = await mockCatalog(page, reviewer, [reported]);
  await page.goto("/?view=tests");
  const region = page.getByRole("region", { name: "Custom rules" });
  await expect(region.getByRole("link", { name: restore.title })).toBeVisible();
  await expect(page.getByRole("button", { name: "Define custom rule" })).toHaveCount(0);
  await region.getByRole("link", { name: restore.title }).click();
  await expect(page.getByRole("heading", { name: restore.title, level: 2 })).toBeVisible();
  await expect(page.getByRole("region", { name: "Pinned to controls" })).toHaveCount(0);
  expect(writes).toHaveLength(0);
});

test("a rule the workspace does not have, or the reviewer may not read, opens as unavailable", async ({ page }) => {
  await signIn(page, reviewer);
  await mockCatalog(page, reviewer, []);
  await page.goto("/?view=tests&custom=keys.rotation");
  await expect(page.getByRole("heading", { name: "Custom rule unavailable" })).toBeVisible();
  await expect(page.getByRole("region", { name: "Custom rules" })).toHaveCount(0);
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
      customRules: [{ id: restore.id, title: restore.title }],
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

test("a self-reported check names its token and coverage instead of a connector", { tag: "@matrix" }, async ({ page }) => {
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
  await page.getByRole("button", { name: `${check.title} ${check.repository}`, exact: true }).click();
  const details = page.getByRole("article", { name: check.title, exact: true });
  await expect(details.getByText(/Self-reported/).first()).toBeVisible();
  await expect(details.getByText("Backup script").first()).toBeVisible();
  await expect(details.getByText("Passed", { exact: true })).toHaveCount(0);
  await expect(details.locator("code", { hasText: check.repository })).toHaveCount(0);
  const scan = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]));
  expect(scan.violations).toEqual([]);
});
