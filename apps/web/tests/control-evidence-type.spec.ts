import { expect, test, type Locator, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { scanAccessibility } from "./support/accessibility";
import { fieldError } from "./support/fields";
import { revealFilterCombobox } from "./support/filterBar";
import { dismissToasts, expectToastsClearedByForm, notifications } from "./support/toast";
import { chosenPerson, memberPage } from "./support/personPicker";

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
  evidenceCadence: "continuous_automated", automatedRule: GOOGLE_RULE,
};
const approval: Control = {
  ...base, id: "4", title: "Independent approval of production changes",
  evidenceCadence: "continuous_automated", automatedRule: GITHUB_RULE,
};
const recurring: Control = {
  ...base, id: "3", title: "Quarterly access review",
  evidenceCadence: "periodic_manual", evidenceInterval: "quarterly", evidenceGraceDays: 10,
};
const policy: Control = { ...base, id: "2", title: "Information security policy", evidenceCadence: "policy" };
const record: Control = { ...base, id: "6", title: "Incident register", evidenceCadence: "event_driven" };
const design: Control = { ...base, id: "7", title: "Network segmentation design", evidenceCadence: "one_time_design" };
const handWritten: Control = { ...base, id: "1", title: "Vendor onboarding checklist" };
const all = [design, twoStep, approval, recurring, policy, record, handWritten];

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

async function openPeekMenuAction(page: Page, peek: Locator, title: string, action: "Edit control" | "Request evidence") {
  await peek.getByRole("button", { name: `Actions for ${title}`, exact: true }).click();
  await page.getByRole("menuitem", { name: action, exact: true }).click();
}

/** The register as the API serves it: the evidence type filter is applied by the server. */
async function mockRegister(page: Page, requests: (string | null)[] = []) {
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const evidence = new URL(route.request().url()).searchParams.get("evidenceCadence");
    requests.push(evidence);
    const controls = evidence ? all.filter((control) => (control.evidenceCadence ?? "not_set") === evidence) : all;
    return route.fulfill({ json: { access: operator, controls, nextBefore: null } });
  });
}

test("shows the evidence type of every control and, for an automated one, its test and connection", { tag: "@narrow" }, async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);
  await page.route("**/api/controls/*/revisions*", (route) => {
    const id = new URL(route.request().url()).pathname.split("/")[3];
    const match = all.find((control) => control.id === id);
    return match
      ? route.fulfill({ json: { access: operator, revisions: [match], nextBefore: null } })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/controls/*/reviews", (route) => route.fulfill({
    json: { access: operator, reviews: [], nextBefore: null, schedule: { intervalMonths: null, dueOn: "2027-03-01", state: null, revision: 1, intervalMonthsMax: 12 } },
  }));
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));

  await page.goto("/?view=controls");

  const table = page.getByRole("table", { name: "Control definitions" });
  const row = (title: string) => table.getByRole("row").filter({ has: page.getByRole("link", { name: title }) });
  // The register row leaves the evidence type to the peek and the record's Details.
  await expect(row(twoStep.title)).toBeVisible();
  await expect(row(handWritten.title)).not.toContainText("Evidence type:");

  const isNarrow = (page.viewportSize()?.width ?? 1440) < 640;
  await page.getByRole("link", { name: twoStep.title }).click();
  if (isNarrow) {
    await expect(page).toHaveURL(/\/controls\/5(?:\?|$)/);
    await page.getByRole("button", { name: "Details", exact: true }).click();
  } else {
    const peek = page.getByRole("dialog", { name: twoStep.title, exact: true });
    await expect(peek.getByText("Evidence type", { exact: true })).toHaveCount(1);
    await expect(peek.getByText("Automated test", { exact: true }).first()).toBeVisible();
    await peek.getByRole("link", { name: "Open full record", exact: true }).click();
    await page.getByRole("button", { name: "Details", exact: true }).click();
  }
  await expect(page).toHaveURL(/\/controls\/5\?tab=details/);
  const detail = page.getByRole("region", { name: twoStep.title, exact: true });
  const automated = detail.getByRole("region", { name: "Automated test" });
  await expect(automated.getByRole("link", { name: "Super admin 2-Step Verification" }))
    .toHaveAttribute("href", `/tests?rule=${encodeURIComponent("google-workspace.selected-super-admin-2sv")}`);
  await expect(automated.getByText("Version 1", { exact: true })).toBeVisible();
  await expect(automated.getByText("Google Workspace", { exact: true })).toBeVisible();
  await expect(automated.getByText("Not connected", { exact: true })).toBeVisible();
  await expect(automated.getByRole("link", { name: "Connect Google Workspace", exact: true })).toHaveAttribute("href", "/google-workspace");
  await expect(automated.getByRole("link", { name: "Open Google Workspace" })).toHaveCount(0);
  await expect(detail.getByText(/passed|passing|compliant/i)).toHaveCount(0);
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  await page.goto("/controls/4?tab=details");
  const connected = page.getByRole("region", { name: approval.title, exact: true }).getByRole("region", { name: "Automated test" });
  await expect(connected.getByText("Connected", { exact: true })).toBeVisible();
  await expect(connected.getByText("GitHub", { exact: true })).toBeVisible();

  // A revoked connection is opened, not connected anew: its link keeps the source's own "Open" label.
  await page.route("**/api/test-catalog", (route) =>
    route.fulfill({ json: { access: operator, entries: [entry("github", "revoked"), entry("google_workspace", "not_configured")], unknown: [] } }));
  await page.goto("/controls/4?tab=details");
  const revoked = page.getByRole("region", { name: approval.title, exact: true }).getByRole("region", { name: "Automated test" });
  await expect(revoked.getByRole("link", { name: "Open GitHub connection", exact: true })).toHaveAttribute("href", "/github");
  await expect(revoked.getByRole("link", { name: "Connect GitHub" })).toHaveCount(0);

  await page.goto("/controls/2?tab=details");
  const plain = page.getByRole("region", { name: policy.title, exact: true });
  await expect(plain.getByText("Policy", { exact: true }).first()).toBeVisible();
  await expect(plain.getByRole("region", { name: "Automated test" })).toHaveCount(0);

  await page.goto("/controls/1?tab=details");
  await expect(page.getByRole("region", { name: handWritten.title, exact: true }).getByText("Not set", { exact: true }).first()).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(page.viewportSize()!.width);
});

test("filters the register by evidence type in the URL and keeps the filter on reload", async ({ page }) => {
  await mockSession(page);
  const requests: (string | null)[] = [];
  await mockRegister(page, requests);
  await page.goto("/?view=controls");
  await expect(page.getByText(`${all.length} controls`, { exact: true })).toBeVisible();

  const filter = await revealFilterCombobox(page, "Evidence type");
  await filter.click();
  for (const label of ["Automated test", "Recurring evidence", "Event record", "Policy", "Design evidence", "Not set"]) {
    await expect(page.getByRole("option", { name: label, exact: true })).toBeVisible();
  }
  await page.getByRole("option", { name: "Policy", exact: true }).click();
  await expect(page).toHaveURL(/[?&]evidence=policy(?:&|$)/);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: policy.title })).toBeVisible();
  await expect(page.getByRole("link", { name: record.title })).toHaveCount(0);
  expect(requests.at(-1)).toBe("policy");

  await page.reload();
  await expect(page.getByRole("link", { name: policy.title })).toBeVisible();
  await expect(page.getByRole("link", { name: twoStep.title })).toHaveCount(0);
  expect(requests.at(-1)).toBe("policy");

  await page.goto("/?view=controls&evidence=not_set");
  await expect(page.getByRole("link", { name: handWritten.title })).toBeVisible();
  expect(requests.at(-1)).toBe("not_set");
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  await page.goBack();
  await expect(page.getByRole("link", { name: policy.title })).toBeVisible();
  await revealFilterCombobox(page, "Evidence type");
  await page.getByRole("button", { name: "Clear Evidence type" }).click();
  await expect(page).not.toHaveURL(/evidence=/);
  await expect(page.getByText(`${all.length} controls`, { exact: true })).toBeVisible();
  expect(requests.at(-1)).toBeNull();
});

test("explains a filter that matches nothing and clears it", async ({ page }) => {
  await mockSession(page);
  await mockRegister(page);
  await page.route(controlsPath, (route) => {
    if (new URL(route.request().url()).searchParams.get("evidenceCadence") === "event_driven") {
      return route.fulfill({ json: { access: operator, controls: [], nextBefore: null } });
    }
    return route.fallback();
  });
  await page.goto("/?view=controls&evidence=event_driven");
  await expect(page.getByRole("heading", { name: "No controls match" })).toBeVisible();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("link", { name: twoStep.title })).toBeVisible();
});

test("keeps a filtered register to the controls that match after a revision or a new control", async ({ page }) => {
  await mockSession(page);
  const acceptableUse: Control = { ...base, id: "8", title: "Acceptable use policy", evidenceCadence: "policy" };
  const policies = [policy, acceptableUse];
  let current: Control = policy;
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(controlsPath, (route) => {
    if (route.request().method() === "POST") {
      const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, ...definition } = route.request().postDataJSON() as components["schemas"]["CreateControl"];
      return route.fulfill({ status: 201, json: { access: operator, control: { ...base, ...definition, id: "9" } } });
    }
    return route.fulfill({ json: { access: operator, controls: policies, nextBefore: null } });
  });
  await page.route("**/api/controls/2/revisions*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, expectedRevision, ...definition } = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    current = { ...base, ...definition, id: policy.id, revision: expectedRevision + 1 };
    return route.fulfill({ status: 201, json: { access: operator, control: current } });
  });
  await page.goto("/?view=controls&evidence=policy");
  const table = page.getByRole("table", { name: "Control definitions" });
  await expect(page.getByText("2 controls", { exact: true })).toBeVisible();

  const revise = async (type: RegExp) => {
    await dismissToasts(page);
    await openPeekMenuAction(page, page.getByRole("dialog", { name: policy.title, exact: true }), policy.title, "Edit control");
    const form = page.getByRole("dialog", { name: "Edit control" });
    await form.getByRole("combobox", { name: "Evidence type" }).click();
    await page.getByRole("option", { name: type }).click();
    await form.getByRole("button", { name: "Save changes" }).click();
    await expect(form).toHaveCount(0);
  };
  // Revised to a record, the control leaves the Policy list; its peek stays open.
  await table.getByRole("link", { name: policy.title }).click();
  await revise(/^Event record/);
  await expect(table.getByRole("link", { name: policy.title })).toHaveCount(0);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(page.getByRole("dialog", { name: policy.title, exact: true }).getByText("Event record", { exact: true }).first()).toBeVisible();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);

  // Revised back to a policy, it returns to the list.
  await revise(/^Policy/);
  await expect(table.getByRole("link", { name: policy.title })).toBeVisible();
  await expect(page.getByText("2 controls", { exact: true })).toBeVisible();

  // Close the peek before starting a new control from the page header.
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog", { name: policy.title, exact: true })).toHaveCount(0);

  // A new control without a type is saved and opened in the peek, but is not counted as a policy.
  await page.getByRole("button", { name: "New control" }).click();
  const form = page.getByRole("dialog", { name: "New control" });
  await form.getByLabel("Title").fill(handWritten.title);
  await form.getByLabel("Objective").fill(handWritten.objective);
  await form.getByLabel("Scope").fill(handWritten.scope);
  await expect(chosenPerson(form, "Control owner")).toHaveText("Priya Shah");
  await form.getByLabel("Next review date").fill(handWritten.nextReviewOn);
  await form.getByRole("button", { name: "Save control" }).click();
  await expect(notifications(page).getByText("Control saved.")).toBeVisible();
  await expect(page.getByRole("dialog", { name: handWritten.title, exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: handWritten.title })).toHaveCount(0);
  await expect(page.getByText("2 controls", { exact: true })).toBeVisible();
});

const stale: Control = { ...policy, freshness: { state: "stale", date: "2026-06-30" } };

/** The register as the API serves it: 30 controls a page, cut after the evidence state filter. */
async function mockEvidenceStates(page: Page, controls: () => Control[], requests: (string | null)[] = []) {
  await page.route(controlsPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    const state = params.get("freshness");
    requests.push(state);
    const matching = controls().filter((control) => !state || control.freshness?.state === state);
    const start = (Number(params.get("page") ?? "1") - 1) * 30;
    return route.fulfill({
      json: { access: operator, controls: matching.slice(start, start + 30), nextBefore: null, hasMore: matching.length > start + 30 },
    });
  });
}

test("filters the register by evidence state across every page and keeps the filter in the address", async ({ page }) => {
  await mockSession(page);
  const newer = Array.from({ length: 30 }, (_, index): Control => ({
    ...base, id: String(100 - index), title: `Newer control ${index + 1}`, freshness: { state: "never_provided", date: null },
  }));
  const requests: (string | null)[] = [];
  await mockEvidenceStates(page, () => [...newer, stale], requests);
  // A state no row shows is no filter, so the stale control is on the second page.
  await page.goto("/controls?freshness=not_required&page=2");
  await expect(page.getByRole("link", { name: stale.title })).toBeVisible();
  expect(requests.at(-1)).toBeNull();

  await (await revealFilterCombobox(page, "Evidence state")).click();
  await expect(page.getByRole("option")).toHaveText(["Current", "Due soon", "Stale", "Never provided"]);
  await page.getByRole("option", { name: "Stale", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\?freshness=stale$/);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(page.getByRole("link", { name: stale.title })).toBeVisible();
  expect(requests.at(-1)).toBe("stale");

  await page.reload();
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  expect(requests.at(-1)).toBe("stale");

  // The record page leads back to the filtered register.
  await page.route(`**/api/controls/${stale.id}/revisions*`, (route) => route.fulfill({ json: { access: operator, revisions: [stale], nextBefore: null } }));
  await page.goto(`/controls/${stale.id}?from=${encodeURIComponent("freshness=stale")}`);
  await expect(page.getByRole("navigation", { name: "Control navigation" }).getByRole("link", { name: "Controls", exact: true }))
    .toHaveAttribute("href", "/controls?freshness=stale");

  await page.goto("/controls?freshness=stale");
  await revealFilterCombobox(page, "Evidence state");
  await page.getByRole("button", { name: "Clear Evidence state" }).click();
  await expect(page).toHaveURL(/\/controls$/);
  await expect(page.getByRole("link", { name: newer[0]!.title, exact: true })).toBeVisible();
  expect(requests.at(-1)).toBeNull();
});

test("reads a register filtered by evidence state again after a revision, which only the server can judge", async ({ page }) => {
  await mockSession(page);
  let current = stale;
  await mockEvidenceStates(page, () => [current]);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(`**/api/controls/${stale.id}/revisions*`, (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    current = { ...stale, revision: 2, objective: "Publish the policy again.", freshness: { state: "never_provided", date: null } };
    return route.fulfill({ status: 201, json: { access: operator, control: current } });
  });
  await page.goto("/controls?freshness=stale");
  const row = page.getByRole("table", { name: "Control definitions" }).getByRole("link", { name: stale.title });
  await row.click();
  const peek = page.getByRole("dialog", { name: stale.title, exact: true });
  await openPeekMenuAction(page, peek, stale.title, "Edit control");
  const form = page.getByRole("dialog", { name: "Edit control" });
  await form.getByLabel("Objective").fill("Publish the policy again.");
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  await expect(peek).toBeVisible();
  await expect(page.getByRole("heading", { name: "No controls match" })).toBeVisible();
  await expect(row).toHaveCount(0);
});

/** A register of one hand-written control whose revisions are recorded as the API would. */
async function mockRevisions(page: Page, submissions: components["schemas"]["ReviseControl"][]) {
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [handWritten], nextBefore: null } }));
  await page.route("**/api/controls/1/evidence-periods*", (route) => route.fulfill({
    json: { access: operator, asOf: "2026-12-03T09:15:00Z", revision: 1, evidenceCadence: "periodic_manual", evidenceInterval: "quarterly", periods: [], nextBefore: null },
  }));
  let current: Control = handWritten;
  await page.route("**/api/controls/1/revisions*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, expectedRevision, ...definition } = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    submissions.push(route.request().postDataJSON());
    current = { ...base, ...definition, revision: expectedRevision + 1 };
    return route.fulfill({ status: 200, json: { access: operator, control: current } });
  });
}

test("asks one evidence question whose follow-up fields belong to the chosen type", async ({ page }) => {
  await mockSession(page);
  const submissions: components["schemas"]["ReviseControl"][] = [];
  await mockRevisions(page, submissions);
  await page.goto("/?view=controls");
  await page.getByRole("link", { name: handWritten.title }).click();
  const peek = page.getByRole("dialog", { name: handWritten.title, exact: true });
  await openPeekMenuAction(page, peek, handWritten.title, "Edit control");
  const form = page.getByRole("dialog", { name: "Edit control" });
  const type = form.getByRole("combobox", { name: "Evidence type" });
  await expect(type).toHaveCount(1);
  await expect(form.getByRole("combobox", { name: /Evidence (category|collection)/ })).toHaveCount(0);
  const automatedTest = form.getByRole("combobox", { name: "Automated test" });
  const interval = form.getByRole("combobox", { name: "Collection interval" });
  const grace = form.getByLabel("Grace window");
  const followUps = [automatedTest, interval, grace];
  for (const field of followUps) await expect(field).toHaveCount(0);

  // An automated control may name a test, but need not.
  await type.click();
  await page.getByRole("option", { name: /^Automated test/ }).click();
  await expect(automatedTest).toBeVisible();
  await expect(interval).toHaveCount(0);
  const save = form.getByRole("button", { name: "Save changes" });
  await save.click();
  await expect(form).toHaveCount(0);
  await expect(notifications(page).getByText("Control revision saved.")).toBeVisible();
  expect(submissions[0]).toMatchObject({ expectedRevision: 1, evidenceCadence: "continuous_automated" });
  expect(submissions[0]?.automatedRule).toBeUndefined();
  await expect(peek.getByText("Automated test", { exact: true })).toBeVisible();

  const peekActions = peek.getByRole("button", { name: `Actions for ${handWritten.title}`, exact: true });
  await peekActions.focus();
  await peekActions.press("Enter");
  await page.getByRole("menuitem", { name: "Edit control", exact: true }).click();
  await expectToastsClearedByForm(page);
  await form.getByRole("combobox", { name: "Automated test" }).click();
  await page.getByRole("option", { name: /Super admin 2-Step Verification/ }).click();
  const accessibility = await scanAccessibility(page, (axe) => axe.withTags(["wcag2a", "wcag2aa", "wcag21aa"]));
  expect(accessibility.violations.map(({ id }) => id)).toEqual([]);
  await save.click();
  await expect.poll(() => submissions.length).toBe(2);
  await expect(notifications(page).getByText("Control revision saved.").last()).toBeVisible();
  expect(submissions[1]).toMatchObject({ expectedRevision: 2, evidenceCadence: "continuous_automated", automatedRule: GOOGLE_RULE });

  // Switching to recurring evidence drops the test and asks for the interval.
  await dismissToasts(page);
  await openPeekMenuAction(page, peek, handWritten.title, "Edit control");
  await type.click();
  await page.getByRole("option", { name: /^Recurring evidence/ }).click();
  await expect(automatedTest).toHaveCount(0);
  await expect(interval).toBeVisible();
  await expect(grace).toBeVisible();
  await expect(form.getByRole("combobox", { name: "Evidence assignee" })).toBeVisible();
  await save.click();
  await expect(fieldError(form, "Choose how often evidence is collected.")).toBeVisible();
  await interval.click();
  await page.getByRole("option", { name: "Every quarter", exact: true }).click();
  await grace.fill("10");
  await save.click();
  await expect.poll(() => submissions.length).toBe(3);
  await expect(notifications(page).getByText("Control revision saved.").last()).toBeVisible();
  expect(submissions[2]).toMatchObject({ expectedRevision: 3, evidenceCadence: "periodic_manual", evidenceInterval: "quarterly", evidenceGraceDays: 10 });
  expect(submissions[2]?.automatedRule).toBeUndefined();
  await expect(peek).toContainText("Recurring evidence");
  await expect(peek).toContainText("Every quarter");
  await expect(peek).toContainText("10 days of grace");

  // Switching away clears the schedule, so it does not come back with a later switch.
  await dismissToasts(page);
  await openPeekMenuAction(page, peek, handWritten.title, "Edit control");
  await type.click();
  await page.getByRole("option", { name: /^Policy/ }).click();
  for (const field of followUps) await expect(field).toHaveCount(0);
  await type.click();
  await page.getByRole("option", { name: /^Recurring evidence/ }).click();
  await save.click();
  await expect(fieldError(form, "Choose how often evidence is collected.")).toBeVisible();
  expect(submissions).toHaveLength(3);
  await type.click();
  await page.getByRole("option", { name: /^Policy/ }).click();
  await save.click();
  await expect.poll(() => submissions.length).toBe(4);
  await expect(notifications(page).getByText("Control revision saved.").last()).toBeVisible();
  expect(submissions[3]).toMatchObject({ expectedRevision: 4, evidenceCadence: "policy" });
  for (const key of ["evidenceInterval", "evidenceGraceDays", "evidenceAssigneeMemberId", "automatedRule"] as const) {
    expect(submissions[3]?.[key]).toBeUndefined();
  }
  await expect(peek.getByText("Policy", { exact: true })).toBeVisible();
});

test("names the rule in the message when the release does not know it", async ({ page }) => {
  await mockSession(page);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: memberPage(operator, [[operator.memberId, "Priya Shah"]]) }));
  await page.route(controlsPath, (route) => route.fulfill({ json: { access: operator, controls: [twoStep], nextBefore: null } }));
  await page.route("**/api/controls/5/revisions*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [twoStep], nextBefore: null } });
    return route.fulfill({ status: 400, json: { error: "automated_rule_unknown" } });
  });
  await page.goto("/?view=controls");
  await page.getByRole("link", { name: twoStep.title }).click();
  await openPeekMenuAction(page, page.getByRole("dialog", { name: twoStep.title, exact: true }), twoStep.title, "Edit control");
  const form = page.getByRole("dialog", { name: "Edit control" });
  await form.getByLabel("Objective").fill("Keep two-step verification enforced across the organization.");
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form.getByRole("alert").filter({ hasText: `This release does not run ${GOOGLE_RULE}.` })).toBeVisible();
});

test("keeps the review filter from My work through a revision, an evidence type and an owner it cannot name", async ({ page }) => {
  await mockSession(page);
  const overdue: Control = { ...recurring, nextReviewOn: "2026-11-20" };
  let current: Control = overdue;
  const requests: URLSearchParams[] = [];
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }));
  await page.route(controlsPath, (route) => {
    const params = new URL(route.request().url()).searchParams;
    requests.push(params);
    const owner = params.get("owner");
    // The server refuses an owner that is not a member ID and decides the review state itself.
    if (owner !== null && !/^[a-z0-9_-]{1,64}$/.test(owner)) return route.fulfill({ status: 400, json: { error: "invalid_request" } });
    const review = params.get("review");
    const controls = review === "overdue" ? [current].filter((control) => control.nextReviewOn < "2026-12-01") : all;
    return route.fulfill({ json: { access: operator, controls, nextBefore: null } });
  });
  await page.route("**/api/controls/3/revisions*", (route) => {
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, expectedRevision, ...definition } = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    current = { ...overdue, ...definition, revision: expectedRevision + 1 };
    return route.fulfill({ status: 201, json: { access: operator, control: current } });
  });
  const table = page.getByRole("table", { name: "Control definitions" });

  // An owner the server cannot name is no filter: the register loads instead of failing.
  await page.goto("/controls?owner=Priya%20Shah&review=overdue");
  await expect(page.getByText(`${all.length} controls`, { exact: true })).toBeVisible();
  expect(requests.at(-1)?.has("owner")).toBe(false);

  // Choosing an evidence type keeps the review filter.
  await page.goto("/controls?owner=priya-shah&review=overdue");
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await (await revealFilterCombobox(page, "Evidence type")).click();
  await page.getByRole("option", { name: "Recurring evidence", exact: true }).click();
  await expect(page).toHaveURL(/[?&]evidence=periodic_manual(?:&|$)/);
  await expect(page).toHaveURL(/[?&]owner=priya-shah(?:&|$)/);
  await expect(page).toHaveURL(/[?&]review=overdue(?:&|$)/);
  expect(requests.at(-1)?.get("owner")).toBe("priya-shah");

  // A revision that leaves the review overdue keeps the control in the list.
  await table.getByRole("link", { name: recurring.title }).click();
  const peek = page.getByRole("dialog", { name: recurring.title, exact: true });
  await openPeekMenuAction(page, peek, recurring.title, "Edit control");
  const form = page.getByRole("dialog", { name: "Edit control" });
  await form.getByLabel("Objective").fill("Review production access every quarter, with the access list attached.");
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: recurring.title })).toBeVisible();

  // A revision that completes the review takes the control out of the list; its peek stays open.
  await dismissToasts(page);
  await openPeekMenuAction(page, peek, recurring.title, "Edit control");
  await form.getByLabel("Next review date").fill("2027-03-01");
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  await expect(table.getByRole("link", { name: recurring.title })).toHaveCount(0);
  await expect(page.getByRole("dialog", { name: recurring.title, exact: true })).toBeVisible();
});

type Write = "created" | "replayed" | "outdated" | "missing";

/**
 * The register under the review filter with one overdue control, as the API serves it: the list and the
 * history read the server's current revision, and a save is answered as `write` says. In every case the
 * save leaves the control at its next revision, which a `review` date in the past keeps overdue.
 */
async function routeOverdueControl(page: Page) {
  await mockSession(page);
  const overdue: Control = { ...recurring, nextReviewOn: "2026-11-20" };
  const server = { current: overdue, write: "created" as Write, listFails: false, historyReads: 0 };
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }));
  await page.route(controlsPath, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    if (server.listFails) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    const review = new URL(route.request().url()).searchParams.get("review");
    const controls = review === "overdue" ? [server.current].filter((control) => control.nextReviewOn < "2026-12-01") : all;
    return route.fulfill({ json: { access: operator, controls, nextBefore: null } });
  });
  await page.route("**/api/controls/3/revisions*", (route) => {
    if (route.request().method() === "GET") {
      server.historyReads += 1;
      return route.fulfill({ json: { access: operator, revisions: [server.current], nextBefore: null } });
    }
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, expectedRevision, ...definition } = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    server.current = { ...overdue, ...definition, revision: expectedRevision + 1 };
    const body = { access: operator, control: server.current };
    switch (server.write) {
      case "created": return route.fulfill({ status: 201, json: body });
      case "replayed": return route.fulfill({ status: 200, json: body });
      case "outdated": return route.fulfill({ status: 409, json: { error: "revision_changed" } });
      case "missing": return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
  });
  await page.goto("/controls?owner=priya-shah&review=overdue");
  const table = page.getByRole("table", { name: "Control definitions" });
  await expect(table.getByRole("link", { name: recurring.title })).toBeVisible();
  await table.getByRole("link", { name: recurring.title }).click();
  const peek = page.getByRole("dialog", { name: recurring.title, exact: true });
  await openPeekMenuAction(page, peek, recurring.title, "Edit control");
  const form = page.getByRole("dialog", { name: "Edit control" });
  await form.getByLabel("Objective").fill("Review production access every quarter, with the access list attached.");
  return { server, table, form };
}

test("keeps an overdue control listed when its save is answered again from an earlier try", async ({ page }) => {
  const { server, table, form } = await routeOverdueControl(page);
  server.write = "replayed";
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: recurring.title })).toBeVisible();
});

test("keeps an overdue control listed after its newer revision is loaded over a draft", async ({ page }) => {
  const { server, table, form } = await routeOverdueControl(page);
  server.write = "outdated";
  await form.getByRole("button", { name: "Save changes" }).click();
  await form.getByRole("button", { name: "Load latest revision" }).click();
  await expect.poll(() => server.historyReads).toBeGreaterThan(0);
  await form.getByRole("button", { name: "Cancel" }).click();
  await expect(form).toHaveCount(0);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: recurring.title })).toBeVisible();
});

test("keeps an overdue control listed when a save is refused as missing but its latest revision reads", async ({ page }) => {
  const { server, table, form } = await routeOverdueControl(page);
  server.write = "missing";
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect.poll(() => server.historyReads).toBeGreaterThan(0);
  await form.getByRole("button", { name: "Cancel" }).click();
  // The typed objective was never saved, so the form asks before it closes.
  await page.getByRole("alertdialog", { name: "Discard changes?" }).getByRole("button", { name: "Discard changes" }).click();
  await expect(form).toHaveCount(0);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: recurring.title })).toBeVisible();
});

test("keeps the list under a refresh warning when it cannot be read again after a save, and drops what no longer matches on Retry", async ({ page }) => {
  const { server, table, form } = await routeOverdueControl(page);
  // The save completes the review, so once the list can be read again the control leaves it.
  await form.getByLabel("Next review date").fill("2027-03-01");
  server.listFails = true;
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  const stale = page.getByRole("status").filter({ hasText: "loaded at" });
  await expect(stale).toBeVisible();
  await expect(table.getByRole("link", { name: recurring.title })).toBeVisible();

  await page.keyboard.press("Escape");
  server.listFails = false;
  await stale.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(stale).toHaveCount(0);
  await expect(table.getByRole("link", { name: recurring.title })).toHaveCount(0);
});

const annual: Control = { ...recurring, id: "8", title: "Annual vendor access review", nextReviewOn: "2026-11-25" };

/**
 * The register under the review filter with two overdue controls, as the API serves it. `listAnswer` decides how
 * each read of the list is answered, so a test can fail one read or hold it while another goes through.
 */
async function routeTwoOverdueControls(page: Page) {
  await mockSession(page);
  const quarterly: Control = { ...recurring, nextReviewOn: "2026-11-20" };
  const server = {
    controls: new Map<string, Control>([[quarterly.id, quarterly], [annual.id, annual]]),
    listReads: 0,
    listAnswer: (_read: number): number | Promise<number> => 200,
    onListSettled: (_read: number): void => undefined,
  };
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({ json: { access: operator, memberIds: [operator.memberId], nextAfter: null } }));
  await page.route(controlsPath, async (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    server.listReads += 1;
    const read = server.listReads;
    const status = await server.listAnswer(read);
    try {
      if (status !== 200) {
        await route.fulfill({ status, json: { error: "unavailable" } }).catch(() => undefined);
        return;
      }
      const review = new URL(route.request().url()).searchParams.get("review");
      const controls = review === "overdue" ? [...server.controls.values()].filter((control) => control.nextReviewOn < "2026-12-01") : all;
      await route.fulfill({ json: { access: operator, controls, nextBefore: null } }).catch(() => undefined);
    } finally {
      server.onListSettled(read);
    }
  });
  await page.route("**/api/controls/*/revisions*", (route) => {
    const id = new URL(route.request().url()).pathname.split("/")[3]!;
    const current = server.controls.get(id)!;
    if (route.request().method() === "GET") return route.fulfill({ json: { access: operator, revisions: [current], nextBefore: null } });
    const { requestId: _requestId, workspaceId: _workspaceId, memberId: _memberId, expectedRevision, ...definition } = route.request().postDataJSON() as components["schemas"]["ReviseControl"];
    const next = { ...current, ...definition, revision: expectedRevision + 1 };
    server.controls.set(id, next);
    return route.fulfill({ status: 201, json: { access: operator, control: next } });
  });
  await page.goto("/controls?owner=priya-shah&review=overdue");
  const table = page.getByRole("table", { name: "Control definitions" });
  await expect(page.getByText("2 controls", { exact: true })).toBeVisible();
  const form = page.getByRole("dialog", { name: "Edit control" });
  /** Opens the control's peek and its form, with the objective changed so the form can save. */
  async function edit(control: Control, change?: (dialog: Locator) => Promise<void>) {
    const peek = page.getByRole("dialog", { name: control.title, exact: true });
    if (!(await peek.isVisible())) {
      if (await page.getByRole("dialog").count()) await page.keyboard.press("Escape");
      await table.getByRole("link", { name: control.title }).click();
    }
    await dismissToasts(page);
    await openPeekMenuAction(page, peek, control.title, "Edit control");
    await form.getByLabel("Objective").fill(`Review ${control.title.toLowerCase()} with the access list attached, revision ${server.controls.get(control.id)!.revision + 1}.`);
    await change?.(form);
  }
  return { server, table, form, edit };
}

test("keeps a control whose review is complete out of the list when a later read of the list fails", async ({ page }) => {
  const { server, table, form, edit } = await routeTwoOverdueControls(page);
  await edit(recurring, (open) => open.getByLabel("Next review date").fill("2027-03-01"));
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  // The list is read again and no longer holds the control whose review is complete.
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
  await expect(table.getByRole("link", { name: recurring.title })).toHaveCount(0);

  // Saving the other control, with the list failing, keeps that one and leaves the completed one out.
  server.listAnswer = () => 500;
  await edit(annual);
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  await expect(page.getByRole("status").filter({ hasText: "loaded at" })).toBeVisible();
  await expect(table.getByRole("link", { name: annual.title })).toBeVisible();
  await expect(table.getByRole("link", { name: recurring.title })).toHaveCount(0);
  await expect(page.getByText("1 control", { exact: true })).toBeVisible();
});

test("ignores a slower read of the list that fails after a newer one has succeeded", async ({ page }) => {
  const { server, table, form, edit } = await routeTwoOverdueControls(page);
  let release: (status: number) => void = () => undefined;
  let markStaleSettled!: () => void;
  const staleSettled = new Promise<void>((resolve) => { markStaleSettled = resolve; });
  // The read after the first save is held; the read after the second save is answered at once.
  server.listAnswer = (read) => (read === 2 ? new Promise<number>((resolve) => { release = resolve; }) : 200);
  server.onListSettled = (read) => { if (read === 2) markStaleSettled(); };
  await edit(recurring);
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  await expect.poll(() => server.listReads).toBe(2);
  await edit(recurring);
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(form).toHaveCount(0);
  await expect.poll(() => server.listReads).toBe(3);
  await expect(page.getByText("2 controls", { exact: true })).toBeVisible();

  // The first read gives up after the second has shown the list: the list is still current.
  release(500);
  await staleSettled;
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(page.getByRole("status").filter({ hasText: "loaded at" })).toHaveCount(0);
  await expect(table.getByRole("link", { name: recurring.title })).toBeVisible();
});

test("reads the list once for a Retry pressed twice while it is being read", async ({ page }) => {
  const { server, form, edit } = await routeTwoOverdueControls(page);
  server.listAnswer = (read) => (read === 2 ? 500 : 200);
  await edit(recurring);
  await form.getByRole("button", { name: "Save changes" }).click();
  const stale = page.getByRole("status").filter({ hasText: "loaded at" });
  await expect(stale).toBeVisible();

  await page.keyboard.press("Escape");
  let release: (status: number) => void = () => undefined;
  server.listAnswer = () => new Promise<number>((resolve) => { release = resolve; });
  const readsBefore = server.listReads;
  await stale.getByRole("button", { name: "Retry", exact: true }).dblclick();
  await expect.poll(() => server.listReads).toBeGreaterThan(readsBefore);
  release(200);
  await expect(stale).toHaveCount(0);
  expect(server.listReads - readsBefore).toBe(1);
});

test("withdraws the register when the list can no longer be read after a save because the scope is gone", async ({ page }) => {
  const { server, form, edit } = await routeTwoOverdueControls(page);
  server.listAnswer = (read) => (read === 2 ? 404 : 200);
  await edit(recurring);
  await form.getByRole("button", { name: "Save changes" }).click();
  await expect(page.getByRole("heading", { name: "Controls unavailable" })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: "loaded at" })).toHaveCount(0);
});

test("a control linked to a screenless connector shows standard connection guidance and its setup guide link while people joins keeps HR import guidance and opens its screen", async ({ page }) => {
  const SOPHOS_RULE = "sophos-central-sensor-coverage@1";
  const SNOWFLAKE_RULE = "snowflake.users-mfa-or-sso@1";
  const TENABLE_RULE = "tenable-vm.assets-scanned@1";
  const QUALYS_RULE = "qualys-vmdr.hosts-scanned@1";
  const PEOPLE_JOINS_RULE = "people-joins-background-check-before-start@1";
  const sophosGuideHref = "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#sophos-central-setup";
  const snowflakeGuideHref = "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#snowflake-setup";
  const tenableGuideHref = "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#tenable-vulnerability-management-setup";
  const qualysGuideHref = "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#qualys-vmdr-setup";

  const sophosEntry: Entry = {
    ruleId: "sophos-central-sensor-coverage",
    title: "Sophos Central endpoint protection coverage of managed computers",
    provider: "sophos_central",
    version: SOPHOS_RULE,
    permissions: ["Service Principal Read-Only"],
    resourceScope: "Managed computers matched against one Sophos Central tenant.",
    cadence: { kind: "on_request" },
    requirements: [],
    howToFix: "Install Sophos Central and connect the tenant.",
    versions: [{
      version: SOPHOS_RULE,
      checks: "Lists endpoints and joins against the device roster.",
      passesWhen: "All managed computers have healthy reporting sensors.",
      failsWhen: "A managed computer lacks a healthy reporting sensor.",
      insufficientWhen: "Listing or roster is unreadable.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const snowflakeEntry: Entry = {
    ruleId: "snowflake.users-mfa-or-sso",
    title: "Every active Snowflake user has MFA or single sign-on",
    provider: "snowflake",
    version: SNOWFLAKE_RULE,
    permissions: ["SNOWFLAKE.SECURITY_VIEWER"],
    resourceScope: "Active human users in one Snowflake account.",
    cadence: { kind: "on_request" },
    requirements: [],
    howToFix: "Enforce MFA or SSO for active Snowflake users.",
    versions: [{
      version: SNOWFLAKE_RULE,
      checks: "Lists active human Snowflake users and checks MFA or SSO.",
      passesWhen: "Every active human Snowflake user has MFA or SSO.",
      failsWhen: "An active human Snowflake user lacks MFA or SSO.",
      insufficientWhen: "ACCOUNT_USAGE views are unreadable.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const tenableEntry: Entry = {
    ruleId: "tenable-vm.assets-scanned",
    title: "In-scope assets recently scanned by Tenable VM",
    provider: "tenable_vm",
    version: TENABLE_RULE,
    permissions: ["Basic [16] with Can View on All Assets"],
    resourceScope: "In-scope assets in Tenable VM.",
    cadence: { kind: "on_request" },
    requirements: [],
    howToFix: "Onboard in-scope assets to Tenable VM and configure API credentials.",
    versions: [{
      version: TENABLE_RULE,
      checks: "Checks that every in-scope asset was recently scanned by Tenable VM.",
      passesWhen: "Every in-scope asset was scanned within scan_window_days.",
      failsWhen: "An in-scope asset is missing, never scanned, or stale.",
      insufficientWhen: "Tenable VM cannot be read or scan_window_days is unset.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const qualysEntry: Entry = {
    ruleId: "qualys-vmdr.hosts-scanned",
    title: "In-scope hosts recently scanned by Qualys VMDR",
    provider: "qualys_vmdr",
    version: QUALYS_RULE,
    permissions: ["Reader (API access; never Auditor)"],
    resourceScope: "In-scope hosts in Qualys VMDR.",
    cadence: { kind: "on_request" },
    requirements: [],
    howToFix: "Onboard in-scope hosts to Qualys VMDR and configure Reader API credentials.",
    versions: [{
      version: QUALYS_RULE,
      checks: "Checks that every in-scope host was recently scanned by Qualys VMDR.",
      passesWhen: "Every in-scope host was scanned within scan_window_days.",
      failsWhen: "An in-scope host is missing, never scanned, or stale.",
      insufficientWhen: "Qualys VMDR cannot be read or scan_window_days is unset.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };
  const peopleJoinsEntry: Entry = {
    ruleId: "people-joins-background-check-before-start",
    title: "Pre-employment screening before start",
    provider: "people_joins",
    version: PEOPLE_JOINS_RULE,
    permissions: ["HR people roster"],
    resourceScope: "Recent joiners.",
    cadence: { kind: "on_request" },
    requirements: [],
    howToFix: "Connect HR and upload screening records.",
    versions: [{
      version: PEOPLE_JOINS_RULE,
      checks: "Checks pre-employment screening before start.",
      passesWhen: "All joiners completed screening.",
      failsWhen: "A joiner has a rejected or late screening.",
      insufficientWhen: "HR roster or screening import is missing.",
    }],
    connectorHealth: "not_configured",
    state: "disabled",
    scopes: [],
  };

  const sophosNoChecks: Control = {
    ...base,
    id: "8",
    title: "Endpoint malware protection",
    evidenceCadence: "continuous_automated",
    automatedRule: SOPHOS_RULE,
  };
  const sophosWithChecks: Control = {
    ...base,
    id: "9",
    title: "Endpoint malware protection with history",
    evidenceCadence: "continuous_automated",
    automatedRule: SOPHOS_RULE,
    health: {
      state: "source_disconnected",
      evidenceDate: "2026-12-01",
      latestCheckResult: "passed",
      latestCheckAt: "2026-12-01T10:00:00Z",
      latestFailedCheckAt: null,
      failedChecks: 0,
      insufficientChecks: 0,
      notReportedChecks: 0,
      passedChecks: 1,
      missingRequiredItems: 0,
      totalRequiredItems: 0,
      sourceProvider: "sophos_central",
      sourceDisconnected: true,
      sourceExplicitlyDisconnected: false,
      openRemediationCount: 0,
      openRemediationDueOn: null,
    },
  };
  const peopleJoinsControl: Control = {
    ...base,
    id: "10",
    title: "Pre-employment background screening",
    evidenceCadence: "continuous_automated",
    automatedRule: PEOPLE_JOINS_RULE,
  };
  const snowflakeNoChecks: Control = {
    ...base,
    id: "11",
    title: "Snowflake MFA enforcement",
    evidenceCadence: "continuous_automated",
    automatedRule: SNOWFLAKE_RULE,
  };
  const snowflakeWithChecks: Control = {
    ...base,
    id: "12",
    title: "Snowflake MFA enforcement with history",
    evidenceCadence: "continuous_automated",
    automatedRule: SNOWFLAKE_RULE,
    health: {
      state: "source_disconnected",
      evidenceDate: "2026-12-01",
      latestCheckResult: "passed",
      latestCheckAt: "2026-12-01T10:00:00Z",
      latestFailedCheckAt: null,
      failedChecks: 0,
      insufficientChecks: 0,
      notReportedChecks: 0,
      passedChecks: 1,
      missingRequiredItems: 0,
      totalRequiredItems: 0,
      sourceProvider: "snowflake",
      sourceDisconnected: true,
      sourceExplicitlyDisconnected: false,
      openRemediationCount: 0,
      openRemediationDueOn: null,
    },
  };
  const tenableNoChecks: Control = {
    ...base,
    id: "13",
    title: "Tenable VM vulnerability scanning",
    evidenceCadence: "continuous_automated",
    automatedRule: TENABLE_RULE,
  };
  const tenableWithChecks: Control = {
    ...base,
    id: "14",
    title: "Tenable VM vulnerability scanning with history",
    evidenceCadence: "continuous_automated",
    automatedRule: TENABLE_RULE,
    health: {
      state: "source_disconnected",
      evidenceDate: "2026-12-01",
      latestCheckResult: "passed",
      latestCheckAt: "2026-12-01T10:00:00Z",
      latestFailedCheckAt: null,
      failedChecks: 0,
      insufficientChecks: 0,
      notReportedChecks: 0,
      passedChecks: 1,
      missingRequiredItems: 0,
      totalRequiredItems: 0,
      sourceProvider: "tenable_vm",
      sourceDisconnected: true,
      sourceExplicitlyDisconnected: false,
      openRemediationCount: 0,
      openRemediationDueOn: null,
    },
  };
  const qualysNoChecks: Control = {
    ...base,
    id: "15",
    title: "Qualys VMDR host scanning",
    evidenceCadence: "continuous_automated",
    automatedRule: QUALYS_RULE,
  };
  const qualysWithChecks: Control = {
    ...base,
    id: "16",
    title: "Qualys VMDR host scanning with history",
    evidenceCadence: "continuous_automated",
    automatedRule: QUALYS_RULE,
    health: {
      state: "source_disconnected",
      evidenceDate: "2026-12-01",
      latestCheckResult: "passed",
      latestCheckAt: "2026-12-01T10:00:00Z",
      latestFailedCheckAt: null,
      failedChecks: 0,
      insufficientChecks: 0,
      notReportedChecks: 0,
      passedChecks: 1,
      missingRequiredItems: 0,
      totalRequiredItems: 0,
      sourceProvider: "qualys_vmdr",
      sourceDisconnected: true,
      sourceExplicitlyDisconnected: false,
      openRemediationCount: 0,
      openRemediationDueOn: null,
    },
  };
  const controls = [
    sophosNoChecks, sophosWithChecks, peopleJoinsControl, snowflakeNoChecks, snowflakeWithChecks,
    tenableNoChecks, tenableWithChecks, qualysNoChecks, qualysWithChecks,
  ];

  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/test-catalog", (route) =>
    route.fulfill({ json: { access: operator, entries: [sophosEntry, snowflakeEntry, tenableEntry, qualysEntry, peopleJoinsEntry], unknown: [] } }));
  await page.route("**/api/controls/*/revisions*", (route) => {
    const id = new URL(route.request().url()).pathname.split("/")[3];
    const match = controls.find((control) => control.id === id);
    return match
      ? route.fulfill({ json: { access: operator, revisions: [match], nextBefore: null } })
      : route.fulfill({ status: 404, json: { error: "not_found" } });
  });
  await page.route("**/api/controls/*/reviews", (route) => route.fulfill({
    json: { access: operator, reviews: [], nextBefore: null, schedule: { intervalMonths: null, dueOn: "2027-03-01", state: null, revision: 1, intervalMonthsMax: 12 } },
  }));
  await page.route("**/api/controls/*/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/*/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/*/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/*/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/*/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/*/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));

  // 1. Sophos Central with no linked checks shows standard connection guidance + Sophos setup guide link.
  await page.goto("/controls/8?tab=details");
  const sophosRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(sophosRegion).toContainText("Sophos Central");
  await expect(sophosRegion).toContainText("Not connected");
  await expect(sophosRegion).toContainText("Connect this source to run automated checks.");
  await expect(sophosRegion).not.toContainText("Connect an HR system and import records to run this test.");
  await expect(sophosRegion.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", sophosGuideHref);

  // 2. Sophos Central with prior linked checks shows past-checks-readable guidance + Sophos setup guide link.
  await page.goto("/controls/9?tab=details");
  const sophosHistoryRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(sophosHistoryRegion).toContainText("Past checks stay readable; new checks need a connection.");
  await expect(sophosHistoryRegion).not.toContainText("Connect an HR system and import records to run this test.");
  await expect(sophosHistoryRegion.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", sophosGuideHref);

  // 3. People joins retains its HR roster and imports prompt, and opens its own screen like any connector that has one.
  await page.goto("/controls/10?tab=details");
  const peopleRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(peopleRegion).toContainText("People joins");
  await expect(peopleRegion).toContainText("Not connected");
  await expect(peopleRegion).toContainText("Connect an HR system and import records to run this test.");
  await expect(peopleRegion.getByRole("link", { name: "Open People joins", exact: true })).toHaveAttribute("href", "/people-joins");
  await expect(peopleRegion.getByRole("link", { name: "Open setup guide" })).toHaveCount(0);

  // 4. Snowflake with no linked checks shows standard connection guidance + Snowflake setup guide link.
  await page.goto("/controls/11?tab=details");
  const snowflakeRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(snowflakeRegion).toContainText("Snowflake");
  await expect(snowflakeRegion).toContainText("Not connected");
  await expect(snowflakeRegion).toContainText("Connect this source to run automated checks.");
  await expect(snowflakeRegion).not.toContainText("Connect an HR system and import records to run this test.");
  await expect(snowflakeRegion.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", snowflakeGuideHref);

  // 5. Snowflake with prior linked checks shows past-checks-readable guidance + Snowflake setup guide link.
  await page.goto("/controls/12?tab=details");
  const snowflakeHistoryRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(snowflakeHistoryRegion).toContainText("Past checks stay readable; new checks need a connection.");
  await expect(snowflakeHistoryRegion).not.toContainText("Connect an HR system and import records to run this test.");
  await expect(snowflakeHistoryRegion.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", snowflakeGuideHref);

  // 6. Tenable VM with and without linked checks shows standard connection guidance + Tenable setup guide link.
  await page.goto("/controls/13?tab=details");
  const tenableRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(tenableRegion).toContainText("Tenable VM");
  await expect(tenableRegion).toContainText("Not connected");
  await expect(tenableRegion).toContainText("Connect this source to run automated checks.");
  await expect(tenableRegion).not.toContainText("Connect an HR system and import records to run this test.");
  await expect(tenableRegion.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", tenableGuideHref);

  await page.goto("/controls/14?tab=details");
  const tenableHistoryRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(tenableHistoryRegion).toContainText("Past checks stay readable; new checks need a connection.");
  await expect(tenableHistoryRegion).not.toContainText("Connect an HR system and import records to run this test.");
  await expect(tenableHistoryRegion.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", tenableGuideHref);

  // 7. Qualys VMDR with and without linked checks shows standard connection guidance + Qualys setup guide link.
  await page.goto("/controls/15?tab=details");
  const qualysRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(qualysRegion).toContainText("Qualys VMDR");
  await expect(qualysRegion).toContainText("Not connected");
  await expect(qualysRegion).toContainText("Connect this source to run automated checks.");
  await expect(qualysRegion).not.toContainText("Connect an HR system and import records to run this test.");
  await expect(qualysRegion.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", qualysGuideHref);

  await page.goto("/controls/16?tab=details");
  const qualysHistoryRegion = page.getByRole("region", { name: "Automated test", exact: true });
  await expect(qualysHistoryRegion).toContainText("Past checks stay readable; new checks need a connection.");
  await expect(qualysHistoryRegion).not.toContainText("Connect an HR system and import records to run this test.");
  await expect(qualysHistoryRegion.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", qualysGuideHref);
});
