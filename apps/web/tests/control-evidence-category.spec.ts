import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";

type Catalog = components["schemas"]["TestCatalog"];
type Entry = components["schemas"]["TestCatalogEntry"];

const controlsPath = /\/api\/controls(?:\?|$)/;
const operator: WorkspaceAccess = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" };

const GITHUB_RULE = "github.change-approval@1";
const GOOGLE_RULE = "google-workspace.selected-super-admin-2sv@1";

const base: Control = {
  id: "1",
  title: "",
  objective: "Keep the evidence this control needs.",
  scope: "Production systems",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-01",
  createdByMemberId: operator.memberId,
  createdAt: "2026-12-02T12:00:00Z",
  revision: 1,
  revisedByMemberId: operator.memberId,
  revisedAt: "2026-12-02T12:00:00Z",
};
const twoStep: Control = {
  ...base, id: "5", title: "Two-step verification for administrators",
  evidenceCategory: "automated_rule", automatedRule: GOOGLE_RULE,
};
const approval: Control = {
  ...base, id: "4", title: "Independent approval of production changes",
  evidenceCategory: "automated_rule", automatedRule: GITHUB_RULE,
};
const recurring: Control = { ...base, id: "3", title: "Quarterly access review", evidenceCategory: "recurring_manual_evidence" };
const policy: Control = { ...base, id: "2", title: "Information security policy", evidenceCategory: "policy" };
const record: Control = { ...base, id: "6", title: "Incident register", evidenceCategory: "record" };
const handWritten: Control = { ...base, id: "1", title: "Vendor onboarding checklist" };
const all = [twoStep, approval, recurring, policy, record, handWritten];

function entry(provider: "github" | "google_workspace", health: Entry["connectorHealth"]): Entry {
  const github = provider === "github";
  const version = github ? GITHUB_RULE : GOOGLE_RULE;
  return {
    ruleId: version.slice(0, version.lastIndexOf("@")), title: github ? "Change approval" : "Super admin 2-Step Verification", provider, version,
    permissions: [], resourceScope: github ? "Merged pull requests." : "The selected super admin accounts.",
    cadence: github ? { kind: "scheduled", intervalHours: 24 } : { kind: "on_request" },
    requirements: [], howToFix: "Connect the source and run the test.",
    versions: [{ version, checks: "It checks.", passesWhen: "It passes.", failsWhen: "It fails.", insufficientWhen: "It cannot read." }],
    connectorHealth: health, state: health === "not_configured" ? "disabled" : "never_run", scopes: [],
  };
}

const catalog: Catalog = {
  access: operator,
  entries: [entry("github", "configured"), entry("google_workspace", "not_configured")],
  unknown: [],
};

async function mockSession(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/test-catalog", (route) => route.fulfill({ json: catalog }));
}

/** The register as the API serves it: the category filter is applied by the server. */
async function mockRegister(page: Page, requests: (string | null)[] = []) {
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const category = new URL(route.request().url()).searchParams.get("evidenceCategory");
    requests.push(category);
    const controls = category ? all.filter((control) => (control.evidenceCategory ?? "no_category") === category) : all;
    return route.fulfill({ json: { access: operator, controls, nextBefore: null } });
  });
}

test("shows the category of every control and, for an automated one, its test and connection", async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);
  await page.goto("/?view=controls");

  const table = page.getByRole("table", { name: "Control definitions" });
  await expect(table.getByRole("columnheader", { name: "Evidence category" })).toBeVisible();
  const row = (title: string) => table.getByRole("row").filter({ has: page.getByRole("button", { name: title }) });
  await expect(row(twoStep.title)).toContainText("Automated test");
  await expect(row(recurring.title)).toContainText("Recurring evidence");
  await expect(row(policy.title)).toContainText("Policy");
  await expect(row(record.title)).toContainText("Record");
  await expect(row(handWritten.title)).toContainText("No category");

  await page.getByRole("button", { name: twoStep.title }).click();
  const detail = page.getByRole("region", { name: twoStep.title, exact: true });
  await expect(detail.getByText("Evidence category", { exact: true })).toBeVisible();
  const test = detail.getByRole("region", { name: "Automated test" });
  await expect(test.getByRole("link", { name: "Super admin 2-Step Verification" }))
    .toHaveAttribute("href", `/?view=tests&rule=${encodeURIComponent("google-workspace.selected-super-admin-2sv")}`);
  await expect(test.getByText("Version 1", { exact: true })).toBeVisible();
  await expect(test.getByText("Google Workspace", { exact: true })).toBeVisible();
  await expect(test.getByText("Not connected", { exact: true })).toBeVisible();
  await expect(test.getByRole("link", { name: "Open Google Workspace" })).toBeVisible();
  await expect(detail.getByText(/passed|passing|compliant/i)).toHaveCount(0);
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  await page.getByRole("button", { name: approval.title }).click();
  const connected = page.getByRole("region", { name: approval.title, exact: true }).getByRole("region", { name: "Automated test" });
  await expect(connected.getByText("Connected", { exact: true })).toBeVisible();
  await expect(connected.getByText("GitHub", { exact: true })).toBeVisible();

  await page.getByRole("button", { name: policy.title }).click();
  const plain = page.getByRole("region", { name: policy.title, exact: true });
  await expect(plain.getByText("Policy", { exact: true })).toBeVisible();
  await expect(plain.getByRole("region", { name: "Automated test" })).toHaveCount(0);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("filters the register by category in the URL and keeps the filter on reload", async ({ page }) => {
  await mockSession(page);
  const requests: (string | null)[] = [];
  await mockRegister(page, requests);
  await page.goto("/?view=controls");
  await expect(page.getByText(`${all.length} controls`, { exact: true })).toBeVisible();

  const filter = page.getByRole("combobox", { name: "Evidence category" });
  await filter.click();
  await page.getByRole("option", { name: "Policy", exact: true }).click();
  await expect(page).toHaveURL(/[?&]category=policy(?:&|$)/);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: policy.title })).toBeVisible();
  await expect(page.getByRole("button", { name: record.title })).toHaveCount(0);
  expect(requests.at(-1)).toBe("policy");

  await page.reload();
  await expect(page.getByRole("button", { name: policy.title })).toBeVisible();
  await expect(page.getByRole("button", { name: twoStep.title })).toHaveCount(0);
  expect(requests.at(-1)).toBe("policy");

  await page.goto("/?view=controls&category=no_category");
  await expect(page.getByRole("button", { name: handWritten.title })).toBeVisible();
  expect(requests.at(-1)).toBe("no_category");
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  await page.goBack();
  await expect(page.getByRole("button", { name: policy.title })).toBeVisible();
  await page.getByRole("button", { name: "Clear Evidence category" }).click();
  await expect(page).not.toHaveURL(/category=/);
  await expect(page.getByText(`${all.length} controls`, { exact: true })).toBeVisible();
  expect(requests.at(-1)).toBeNull();
});

test("explains a filter that matches nothing and clears it", async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);
  await page.route(controlsPath, (route) => {
    if (new URL(route.request().url()).searchParams.get("evidenceCategory") === "record") {
      return route.fulfill({ json: { access: operator, controls: [], nextBefore: null } });
    }
    return route.fallback();
  });
  await page.goto("/?view=controls&category=record");
  await expect(page.getByRole("heading", { name: "No controls match" })).toBeVisible();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page).toHaveURL(/\?view=controls$/);
  await expect(page.getByRole("button", { name: twoStep.title })).toBeVisible();
});

test("saves a category and its test as a revision and drops the test when the category changes", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }));
  const submissions: components["schemas"]["ReviseControl"][] = [];
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [handWritten], nextBefore: null } }));
  let current: Control = handWritten;
  await page.route("**/api/controls/1/revisions*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, expectedRevision, ...definition } = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    submissions.push(route.request().postDataJSON());
    current = { ...handWritten, ...definition, revision: expectedRevision + 1 };
    return route.fulfill({ status: 200, json: { access: operator, control: current } });
  });

  await page.goto("/?view=controls");
  await page.getByRole("button", { name: handWritten.title }).click();
  await page.getByRole("region", { name: handWritten.title, exact: true }).getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByRole("combobox", { name: "Evidence category" }).click();
  await page.getByRole("option", { name: "Automated test", exact: true }).click();
  const save = form.getByRole("button", { name: "Save revision" });
  await save.click();
  await expect(form.getByRole("alert").filter({ hasText: "Choose the automated test that checks this control." })).toBeVisible();
  expect(submissions).toHaveLength(0);

  await form.getByRole("combobox", { name: "Automated test" }).click();
  await page.getByRole("option", { name: /Super admin 2-Step Verification/ }).click();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await save.click();
  await expect(page.getByRole("status").filter({ hasText: "Control revision saved." })).toBeVisible();
  expect(submissions).toHaveLength(1);
  expect(submissions[0]).toMatchObject({ expectedRevision: 1, evidenceCategory: "automated_rule", automatedRule: GOOGLE_RULE });
  await expect(page.getByRole("region", { name: handWritten.title, exact: true }).getByRole("region", { name: "Automated test" })).toBeVisible();

  await page.getByRole("region", { name: handWritten.title, exact: true }).getByRole("button", { name: "Edit control", exact: true }).click();
  await form.getByRole("combobox", { name: "Evidence category" }).click();
  await page.getByRole("option", { name: "Policy", exact: true }).click();
  await expect(form.getByRole("combobox", { name: "Automated test" })).toHaveCount(0);
  await save.click();
  await expect(page.getByRole("status").filter({ hasText: "Control revision saved." })).toBeVisible();
  expect(submissions[1]).toMatchObject({ expectedRevision: 2, evidenceCategory: "policy" });
  expect(submissions[1]?.automatedRule).toBeUndefined();
});

test("saves the category and the evidence schedule together in one revision", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [handWritten], nextBefore: null } }));
  await page.route("**/api/controls/1/evidence-periods*", (route) => route.fulfill({
    json: { access: operator, asOf: "2026-12-03T09:15:00Z", evidenceCadence: "periodic_manual", evidenceInterval: "quarterly", periods: [], nextBefore: null },
  }));
  const submissions: components["schemas"]["ReviseControl"][] = [];
  let current: Control = handWritten;
  await page.route("**/api/controls/1/revisions*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, expectedRevision, ...definition } = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    submissions.push(route.request().postDataJSON());
    current = { ...handWritten, ...definition, revision: expectedRevision + 1 };
    return route.fulfill({ status: 200, json: { access: operator, control: current } });
  });

  await page.goto("/?view=controls");
  await page.getByRole("button", { name: handWritten.title }).click();
  await page.getByRole("region", { name: handWritten.title, exact: true }).getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByRole("combobox", { name: "Evidence category" }).click();
  await page.getByRole("option", { name: "Recurring evidence", exact: true }).click();
  await form.getByRole("combobox", { name: "Evidence collection" }).click();
  await page.getByRole("option", { name: /Periodic manual evidence/ }).click();
  await form.getByRole("combobox", { name: "Collection interval" }).click();
  await page.getByRole("option", { name: "Every quarter", exact: true }).click();
  await form.getByRole("button", { name: "Save revision" }).click();
  await expect(page.getByRole("status").filter({ hasText: "Control revision saved." })).toBeVisible();
  expect(submissions).toHaveLength(1);
  expect(submissions[0]).toMatchObject({
    expectedRevision: 1,
    evidenceCategory: "recurring_manual_evidence",
    evidenceCadence: "periodic_manual",
    evidenceInterval: "quarterly",
  });
  const detail = page.getByRole("region", { name: handWritten.title, exact: true });
  await expect(detail.getByText("Recurring evidence", { exact: true })).toBeVisible();
  await expect(detail.getByText("Periodic manual evidence · Every quarter")).toBeVisible();
});

test("names the rule in the message when the release does not know it", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [twoStep], nextBefore: null } }));
  await page.route("**/api/controls/5/revisions*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [twoStep], nextBefore: null } });
    return route.fulfill({ status: 400, json: { error: "automated_rule_unknown" } });
  });
  await page.goto("/?view=controls");
  await page.getByRole("button", { name: twoStep.title }).click();
  await page.getByRole("region", { name: twoStep.title, exact: true }).getByRole("button", { name: "Edit control", exact: true }).click();
  const form = page.getByRole("dialog", { name: "Edit control definition" });
  await form.getByRole("button", { name: "Save revision" }).click();
  await expect(form.getByRole("alert").filter({ hasText: `This release does not run ${GOOGLE_RULE}.` })).toBeVisible();
});
