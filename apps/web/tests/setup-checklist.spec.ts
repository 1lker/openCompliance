import { expect, test, type Page } from "@playwright/test";
import type { Overview, WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import type { MyWork } from "../src/my-work/transport";

type Checklist = components["schemas"]["SetupChecklist"];
type Stage = components["schemas"]["SetupChecklistStage"];
type Step = components["schemas"]["SetupChecklistStep"];
type Count = components["schemas"]["SetupChecklistCount"];

const operator: WorkspaceAccess = { workspaceId: "approval-example", memberId: "example-operator", role: "operator" };
const CHECKLIST = "**/api/workspace/setup-checklist";
const SHIPPED_PACKS = 3;

const soc2 = { origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security" } as const;
const iso = { origin: "shipped", framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001" } as const;
const internal = { origin: "custom", framework: "internal-ops", edition: "2026", name: "Internal operations" } as const;

function count(done: number, total: number, framework?: Count["framework"]): Count {
  return framework ? { framework, done, total } : { done, total };
}

function step(key: Step["key"], counts: Count[], state?: Step["state"]): Step {
  const done = counts.length > 0 && counts.every((entry) => entry.total > 0 && entry.done === entry.total);
  return { key, state: state ?? (done ? "done" : "to_do"), counts };
}

const notAvailable = (key: Step["key"]): Step => ({ key, state: "not_available", counts: [] });

/** The checklist with the counts given per step key; a key left out reads 0 of what the workspace holds. */
function checklist(steps: Partial<Record<Step["key"], Step>>): Checklist {
  const of = (key: Step["key"], fallback: Step) => steps[key] ?? fallback;
  const stages: Stage[] = [
    { key: "frameworks_and_scope", steps: [
      of("frameworks_active", step("frameworks_active", [count(0, SHIPPED_PACKS)], "to_do")),
      of("scope_recorded", step("scope_recorded", [count(0, 3)])),
      of("applicability_recorded", step("applicability_recorded", [count(0, 0)])),
    ] },
    { key: "controls_and_owners", steps: [
      of("requirements_mapped", step("requirements_mapped", [])),
      of("owners_assigned", step("owners_assigned", [count(0, 0)])),
      of("reviews_scheduled", step("reviews_scheduled", [count(0, 0)])),
    ] },
    { key: "policies", steps: [of("policies_in_force", step("policies_in_force", []))] },
    { key: "evidence", steps: [of("evidence_collected", step("evidence_collected", []))] },
    { key: "people", steps: [
      of("policies_acknowledged", step("policies_acknowledged", [count(0, 0)])),
      notAvailable("training_completed"),
    ] },
    { key: "systems", steps: [of("connectors_working", step("connectors_working", [count(0, 0)]))] },
    { key: "vendors", steps: [of("vendors_tiered", step("vendors_tiered", [count(0, 0)]))] },
    { key: "risks", steps: [of("risks_assessed", step("risks_assessed", [count(0, 0)])), notAvailable("risks_approved")] },
    { key: "audit", steps: [
      of("auditor_invited", step("auditor_invited", [count(0, 0)], "to_do")),
      notAvailable("auditor_request_list_ready"),
    ] },
  ];
  const complete = stages.every((stage) => stage.steps.every((entry) => entry.state !== "to_do"));
  return { access: operator, asOf: new Date().toISOString(), complete, stages } satisfies Checklist;
}

const fresh = checklist({});

/** SOC 2 active with its 62 starter controls adopted and owned: frameworks and controls are done, nothing else. */
const adopted = checklist({
  frameworks_active: step("frameworks_active", [count(1, SHIPPED_PACKS)], "done"),
  applicability_recorded: step("applicability_recorded", [count(0, 62)]),
  requirements_mapped: step("requirements_mapped", [count(33, 33, soc2)]),
  owners_assigned: step("owners_assigned", [count(62, 62)]),
  reviews_scheduled: step("reviews_scheduled", [count(62, 62)]),
  policies_in_force: step("policies_in_force", [count(0, 8, soc2)]),
  evidence_collected: step("evidence_collected", [count(0, 34, soc2)]),
});

/** Every step that can be done is done; training and risk approval are not available. */
const complete = checklist({
  frameworks_active: step("frameworks_active", [count(1, SHIPPED_PACKS)], "done"),
  scope_recorded: step("scope_recorded", [count(3, 3)]),
  applicability_recorded: step("applicability_recorded", [count(62, 62)]),
  requirements_mapped: step("requirements_mapped", [count(33, 33, soc2)]),
  owners_assigned: step("owners_assigned", [count(62, 62)]),
  reviews_scheduled: step("reviews_scheduled", [count(62, 62)]),
  policies_in_force: step("policies_in_force", [count(8, 8, soc2)]),
  evidence_collected: step("evidence_collected", [count(34, 34, soc2)]),
  policies_acknowledged: step("policies_acknowledged", [count(8, 8)]),
  connectors_working: step("connectors_working", [count(1, 1)]),
  vendors_tiered: step("vendors_tiered", [count(2, 2)]),
  risks_assessed: step("risks_assessed", [count(3, 3)]),
  auditor_invited: step("auditor_invited", [count(1, 1)], "done"),
});

const overview: Overview = {
  access: operator,
  total: 0,
  passed: 0,
  failed: 0,
  insufficientEvidence: 0,
  tenantCount: 0,
  repositoryCount: 0,
  latestCheckedAt: null,
  recentChecks: [],
} as unknown as Overview;

function emptyWork(access: WorkspaceAccess): MyWork {
  const group = { total: 0, items: [], nextCursor: null };
  return {
    access,
    asOf: new Date().toISOString(),
    dueSoonDays: 7,
    asked: ["control_review", "evidence_request"],
    groups: { overdue: group, dueToday: group, dueSoon: group, upcoming: group, waiting: group, noDate: group },
  } as MyWork;
}

/** Home with every part it reads answered, and the checklist answered as given. */
async function routeHome(page: Page, access: WorkspaceAccess, answer: Checklist | { status: number }) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: { ...overview, access } }));
  await page.route("**/api/my-work*", (route) => route.fulfill({ json: emptyWork(access) }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [] } }));
  await page.route(/\/api\/program\/scope(?:\?|$)/, (route) => route.fulfill({ json: { access, entries: [], nextBefore: null } }));
  const scope = { workspaceId: access.workspaceId, memberId: access.memberId };
  await page.route("**/api/connectors/github/coverage", (route) => route.fulfill({
    json: {
      ...scope, configured: false, repository: null, scopeStatus: "not_configured", lastVerifiedAt: null,
      asOf: "2026-12-03T09:00:00Z", coverage: null, cadence: null, freshness: "unknown",
    },
  }));
  await page.route("**/api/connectors/github/schedule*", (route) => route.fulfill({
    json: { ...scope, configured: false, requiresScopeRefresh: false, schedule: null, runs: [], nextBefore: null },
  }));
  await page.route("**/api/remediations/github*", (route) => route.fulfill({ json: { ...scope, tasks: [], nextBefore: null } }));
  await page.route(CHECKLIST, (route) => ("status" in answer
    ? route.fulfill({ status: answer.status, json: { error: "unavailable" } })
    : route.fulfill({ json: { ...answer, access } })));
}

function region(page: Page) {
  return page.getByRole("region", { name: "Setup checklist", exact: true });
}

function stageRow(page: Page, title: string) {
  return region(page).getByRole("listitem", { name: title, exact: true });
}

async function showAllStages(page: Page) {
  await region(page).getByRole("button", { name: "Show all 9 stages" }).click();
  await expect(region(page).getByRole("button", { expanded: true })).toBeVisible();
}

/** A tab coming back to the foreground, as the browser announces it: Home reads its parts again. */
async function returnToTab(page: Page) {
  await page.evaluate(() => {
    Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
    document.dispatchEvent(new Event("visibilitychange", { bubbles: true }));
  });
}

/** Where each stage's one action lands while its first open step is the one named. */
const freshActions: Array<[stage: string, action: string, href: string]> = [
  ["Frameworks and scope", "Activate a framework", "/frameworks"],
  ["Controls and owners", "Activate a framework", "/frameworks"],
  ["Policies", "Activate a framework", "/frameworks"],
  ["Evidence", "Activate a framework", "/frameworks"],
  ["People", "Assign policies", "/policies"],
  ["Systems", "Connect a source", "/connectors"],
  ["Vendors", "Add vendors", "/vendors"],
  ["Risks", "Assess risks", "/risk-register"],
  ["Audit", "Create an engagement", "/audits/engagements"],
];

test("Home previews the next two unfinished actions and remembers all stages in the URL", async ({ page }) => {
  await routeHome(page, operator, adopted);
  await page.goto("/");
  const rows = region(page).getByRole("listitem");
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0).getByRole("link", { name: "Record program scope" })).toHaveAttribute("href", "/settings/program-scope");
  await expect(rows.nth(1).getByRole("link", { name: "Publish policies" })).toHaveAttribute("href", "/policies");
  const fact = stageRow(page, "Policies").getByText("0 of 8 policies in force");
  await expect(fact).toHaveCount(0);
  const toggle = region(page).getByRole("button");
  await toggle.press("Enter");
  await expect(page).toHaveURL(/#setup-stages$/);
  await expect(toggle).toBeFocused();
  await page.reload();
  await expect(rows).toHaveCount(9);
  await expect(fact).toBeVisible();
  await expect(region(page).getByRole("button", { expanded: true })).toBeVisible();
  await toggle.click();
  await expect(rows).toHaveCount(2);
  await expect(fact).toHaveCount(0);
  await page.goBack();
  await expect(rows).toHaveCount(9);
  await page.goForward();
  await expect(rows).toHaveCount(2);
});

test("Home opens the company profile until its steps are saved, then the row leaves the checklist", async ({ page }) => {
  let profile: unknown = null;
  await routeHome(page, operator, fresh);
  await page.route("**/api/program/profile", (route) => route.fulfill({ json: { access: operator, profile } }));
  await page.goto("/");
  const row = region(page).getByRole("listitem", { name: "Company profile", exact: true });
  await expect(row.getByRole("link", { name: "Start profile", exact: true })).toHaveAttribute("href", "/settings/company");

  const stages = region(page).getByRole("list", { name: "Setup checklist" }).getByRole("listitem");
  await expect(stages).toHaveCount(2);
  await showAllStages(page);
  await expect(stages).toHaveCount(9);
  await expect(row).toBeVisible();

  profile = {
    revision: 1, completedSteps: ["company"], updatedBy: { id: operator.memberId, displayName: "Example Operator" },
    updatedAt: "2026-12-15T18:00:00Z",
    answers: {
      headcount: "up_to_10", workModel: null, markets: [], dataKinds: [], identityProviders: [], cloudProviders: [],
      codeHosts: [], hrSystems: [], deviceManagement: [],
    },
  };
  await page.reload();
  await expect(row.getByRole("link", { name: "Continue profile", exact: true })).toBeVisible();

  profile = { ...(profile as object), revision: 3, completedSteps: ["company", "frameworks", "systems"] };
  await page.reload();
  await expect(region(page)).toBeVisible();
  await expect(row).toHaveCount(0);
});

test("a fresh workspace shows every stage at 0 with each stage's action on Home, after the queue and Coverage", async ({ page }) => {
  await routeHome(page, operator, fresh);
  await page.goto("/");
  await expect(region(page)).toBeVisible();
  const headings = page.getByRole("main").getByRole("heading", { level: 2 });
  await expect(headings.nth(0)).toHaveText("Needs attention");
  await expect(headings.nth(1)).toHaveText("Coverage");
  await expect(headings.nth(2)).toHaveText("Setup checklist");
  await showAllStages(page);
  await expect(region(page).getByRole("listitem")).toHaveCount(freshActions.length);
  await expect(region(page).getByText("0 of 9 stages done", { exact: true })).toBeVisible();
  // With none active, how many could be is still on the row.
  await expect(stageRow(page, "Frameworks and scope")).toContainText(`${SHIPPED_PACKS} available`);
  await expect(stageRow(page, "Frameworks and scope").getByText("0 of 3 scope kinds", { exact: false })).toBeVisible();
  for (const [stage, action, href] of freshActions) {
    const row = stageRow(page, stage);
    await expect(row.getByText("Not started", { exact: true }), stage).toBeVisible();
    await expect(row.getByText(/\b[1-9]\d* of /), stage).toHaveCount(0);
    await expect(row.getByRole("link"), stage).toHaveCount(1);
    await expect(row.getByRole("link", { name: action, exact: true }), stage).toHaveAttribute("href", href);
  }

  // The first step's action opens the page where the work is done.
  await stageRow(page, "Frameworks and scope").getByRole("link", { name: "Activate a framework" }).click();
  await expect(page).toHaveURL(/\/frameworks$/);
  await expect(page.getByRole("heading", { level: 1, name: "Frameworks" })).toBeVisible();
});

test("activating SOC 2 with its starter controls reads those stages done, and the next stage's action opens its page", async ({ page }) => {
  await routeHome(page, operator, adopted);
  await page.goto("/");
  await expect(region(page).getByText("1 of 9 stages done", { exact: true })).toBeVisible();
  // A stage that is done is folded away from the ones still open until it is asked for.
  await expect(stageRow(page, "Controls and owners")).toHaveCount(0);
  await expect(region(page).getByRole("listitem")).toHaveCount(2);
  await showAllStages(page);
  const controls = stageRow(page, "Controls and owners");
  await expect(controls.getByText("Done", { exact: true })).toBeVisible();
  await expect(controls.getByRole("link")).toHaveCount(0);
  await expect(controls.getByText("33 of 33 requirements have a control")).toBeVisible();
  await expect(controls.getByText("62 of 62 controls have an owner")).toBeVisible();

  // Frameworks are active, but scope and applicability are still to do: the stage is under way.
  const frameworks = stageRow(page, "Frameworks and scope");
  await expect(frameworks.getByText("In progress", { exact: true })).toBeVisible();
  await expect(frameworks.getByRole("link", { name: "Record program scope", exact: true })).toHaveAttribute("href", "/settings/program-scope");

  const policies = stageRow(page, "Policies");
  await expect(policies.getByText("0 of 8 policies in force")).toBeVisible();
  await expect(policies.getByRole("link", { name: "Publish policies", exact: true })).toHaveAttribute("href", "/policies");
  const evidence = stageRow(page, "Evidence");
  await expect(evidence.getByText("0 of 34 required evidence documents collected")).toBeVisible();
  await expect(evidence.getByRole("link", { name: "Collect evidence", exact: true }))
    .toHaveAttribute("href", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017&missing=documents");
});

test("an active framework is named on the frameworks stage, with how many more could be activated", async ({ page }) => {
  await routeHome(page, operator, adopted);
  await page.goto("/#setup-stages");
  const frameworks = stageRow(page, "Frameworks and scope");
  await expect(frameworks).toContainText("SOC 2 Security");
  await expect(frameworks).toContainText(`${SHIPPED_PACKS - 1} more`);
  await expect(frameworks.getByText(/\b1 of \d+ frameworks/)).toHaveCount(0);
});

test("a step whose source has not shipped is neither listed nor counted, and never holds the checklist open", async ({ page }) => {
  const peopleAndAuditDone = checklist({
    policies_acknowledged: step("policies_acknowledged", [count(8, 8)]),
    auditor_invited: step("auditor_invited", [count(1, 1)], "done"),
  });
  await routeHome(page, operator, peopleAndAuditDone);
  await page.goto("/");
  await showAllStages(page);
  await expect(region(page).getByText(/not available/i)).toHaveCount(0);
  const people = stageRow(page, "People");
  await expect(people.getByText("Done", { exact: true })).toBeVisible();
  await expect(people.getByText(/training/i)).toHaveCount(0);
  const risks = stageRow(page, "Risks");
  await expect(risks.getByText("Not started", { exact: true })).toBeVisible();
  await expect(risks.getByText(/approval/i)).toHaveCount(0);
  const audit = stageRow(page, "Audit");
  await expect(audit.getByText("Done", { exact: true })).toBeVisible();
  await expect(audit.getByText(/request list/i)).toHaveCount(0);
});

test("a stage with nothing the product can do yet is left out of the list and the count", async ({ page }) => {
  const withUnavailableStage: Checklist = {
    ...fresh,
    stages: fresh.stages.map((stage) => stage.key === "audit"
      ? { key: "audit", steps: [notAvailable("auditor_request_list_ready")] }
      : stage),
  };
  await routeHome(page, operator, withUnavailableStage);
  await page.goto("/#setup-stages");
  await expect(region(page).getByText("0 of 8 stages done", { exact: true })).toBeVisible();
  await expect(region(page).getByRole("listitem")).toHaveCount(freshActions.length - 1);
  await expect(region(page).getByRole("listitem", { name: "Audit", exact: true })).toHaveCount(0);
});

test("once every step that can be done is done, Home goes back to its queue", async ({ page }) => {
  let reads = 0;
  await routeHome(page, operator, complete);
  await page.route(CHECKLIST, (route) => {
    reads += 1;
    return route.fulfill({ json: complete });
  });
  await page.goto("/");
  await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
  await expect.poll(() => reads).toBeGreaterThan(0);
  await expect(page.getByRole("main").getByRole("heading", { level: 2 }).nth(0)).toHaveText("Needs attention");
  await expect(region(page)).toHaveCount(0);
});

test("a member who cannot open Connectors reads who connects sources instead of a link", async ({ page }) => {
  const manager: WorkspaceAccess = { ...operator, presets: ["compliance_manager"], capabilities: [
    { capability: "program_management", reach: "workspace" }, { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ] };
  await routeHome(page, manager, fresh);
  await page.goto("/#setup-stages");
  const systems = stageRow(page, "Systems");
  await expect(systems.getByText("Not started", { exact: true })).toBeVisible();
  await expect(systems.getByRole("link")).toHaveCount(0);
  await expect(systems.getByText(/administrator/i)).toBeVisible();
});

test("reviewers, testers, participants, contributors and members without program management never read the checklist", async ({ page }) => {
  const others: WorkspaceAccess[] = [
    { ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }] },
    { ...operator, presets: ["contributor"], capabilities: [{ capability: "contribution", reach: "assigned_work" }] },
    { ...operator, presets: ["administrator"], capabilities: [{ capability: "workspace_administration", reach: "workspace" }] },
    { ...operator, memberId: "example-reviewer", role: "reviewer" },
    { ...operator, memberId: "example-tester", role: "tester" },
    { ...operator, memberId: "example-participant", role: "participant" },
  ];
  for (const access of others) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    const reads: string[] = [];
    const listener = (request: { url(): string }) => {
      if (new URL(request.url()).pathname === "/api/workspace/setup-checklist") reads.push(request.url());
    };
    page.on("request", listener);
    await routeHome(page, access, fresh);
    await page.goto("/");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    // The role's own screen has loaded and read what it reads before the checklist is looked for.
    const main = page.getByRole("main");
    await expect(main.getByRole("heading", { level: 2 }).or(main.getByRole("status")).first()).toBeVisible();
    await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(region(page), access.presets?.join() ?? access.role).toHaveCount(0);
    expect(reads, access.presets?.join() ?? access.role).toEqual([]);
    page.off("request", listener);
  }
});

test("when the queue and setup checklist both fail to load, Home's banner names the queue first", async ({ page }) => {
  await routeHome(page, operator, fresh);
  await page.route("**/api/my-work*", (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  await page.route(CHECKLIST, (route) => route.fulfill({ status: 500, json: { error: "unavailable" } }));
  await page.goto("/");
  const banner = page.getByRole("alert").filter({ hasText: /the queue and the setup checklist/ });
  await expect(banner).toBeVisible();
});

test("a failed read names the setup checklist in Home's one banner, and Retry reads it again", async ({ page }) => {
  let fail = true;
  await routeHome(page, operator, fresh);
  await page.route(CHECKLIST, (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: fresh })));
  await page.goto("/");
  const banner = page.getByRole("alert").filter({ hasText: "setup checklist" });
  await expect(banner).toBeVisible();
  fail = false;
  // Every other part of Home answered, so the banner's Retry is the only one on the page.
  await expect(page.getByRole("button", { name: "Retry", exact: true })).toHaveCount(1);
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(region(page).getByRole("listitem")).toHaveCount(2);
  await expect(page.getByRole("alert").filter({ hasText: "setup checklist" })).toHaveCount(0);
});

const ISO_HREF = "/frameworks?pack=shipped%2Fiso-iec-27001%2F2022";
const INTERNAL_HREF = "/frameworks?pack=custom%2Finternal-ops%2F2026";

/** SOC 2 active before its starter controls: nothing is mapped, so no evidence document is counted yet. */
const activatedOnly = checklist({
  frameworks_active: step("frameworks_active", [count(1, SHIPPED_PACKS)], "done"),
  requirements_mapped: step("requirements_mapped", [count(0, 33, soc2)]),
  policies_in_force: step("policies_in_force", [count(0, 8, soc2)]),
  evidence_collected: step("evidence_collected", [count(0, 0, soc2)]),
});

/** Custom pack whose requirements are already mapped, with no policy linked and no evidence item defined yet. */
const customMapped = checklist({
  frameworks_active: step("frameworks_active", [count(1, SHIPPED_PACKS + 1)], "done"),
  requirements_mapped: step("requirements_mapped", [count(4, 4, internal)]),
  owners_assigned: step("owners_assigned", [count(4, 4)]),
  reviews_scheduled: step("reviews_scheduled", [count(4, 4)]),
  policies_in_force: step("policies_in_force", [count(0, 0, internal)]),
  evidence_collected: step("evidence_collected", [count(0, 0, internal)]),
});

test("a framework with nothing to count yet is not done, and its stages lead to the work that comes first", async ({ page }) => {
  await routeHome(page, operator, activatedOnly);
  await page.goto("/#setup-stages");
  await expect(region(page).getByText("0 of 9 stages done", { exact: true })).toBeVisible();
  const evidence = stageRow(page, "Evidence");
  await expect(evidence.getByText("Not started", { exact: true })).toBeVisible();
  await expect(evidence.getByText("Done", { exact: true })).toHaveCount(0);
  // No control exists yet, so the evidence stage starts from the starter controls, never from a list without its pack.
  await expect(evidence.getByRole("link", { name: "Add starter controls", exact: true })).toHaveAttribute("href", "/controls?starter=frameworks");
  await expect(region(page).locator('a[href*="missing="]')).toHaveCount(0);

  // With controls in the workspace but none mapped to a custom pack yet, its stages lead to mapping controls on its page.
  const customUnmapped = checklist({
    frameworks_active: step("frameworks_active", [count(1, SHIPPED_PACKS + 1)], "done"),
    requirements_mapped: step("requirements_mapped", [count(0, 4, internal)]),
    owners_assigned: step("owners_assigned", [count(4, 4)]),
    reviews_scheduled: step("reviews_scheduled", [count(4, 4)]),
    policies_in_force: step("policies_in_force", [count(0, 0, internal)]),
    evidence_collected: step("evidence_collected", [count(0, 0, internal)]),
  });
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHome(page, operator, customUnmapped);
  await page.reload();
  for (const stage of ["Policies", "Evidence"]) {
    const row = stageRow(page, stage);
    await expect(row.getByText("Not started", { exact: true }), stage).toBeVisible();
    await expect(row.getByRole("link", { name: "Map controls", exact: true }), stage).toHaveAttribute("href", INTERNAL_HREF);
  }

  // Once controls are mapped but no policy is linked and no evidence item exists, each stage names what is missing
  // and opens where one is added instead of sending the operator back to Map controls.
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHome(page, operator, customMapped);
  await page.reload();
  await expect(region(page).getByText("1 of 9 stages done", { exact: true })).toBeVisible();
  await expect(stageRow(page, "Controls and owners").getByText("Done", { exact: true })).toBeVisible();
  const policiesRow = stageRow(page, "Policies");
  await expect(policiesRow.getByText("Not started", { exact: true })).toBeVisible();
  await expect(policiesRow.getByText(/until controls are mapped/i)).toHaveCount(0);
  await expect(policiesRow.getByText(/no linked policy/i)).toBeVisible();
  await expect(policiesRow.getByRole("link", { name: "Map controls", exact: true })).toHaveCount(0);
  await expect(policiesRow.getByRole("link", { name: "Link a policy", exact: true })).toHaveAttribute("href", "/policies");
  const evidenceRow = stageRow(page, "Evidence");
  await expect(evidenceRow.getByText("Not started", { exact: true })).toBeVisible();
  await expect(evidenceRow.getByText(/until controls are mapped/i)).toHaveCount(0);
  await expect(evidenceRow.getByText(/no evidence item/i)).toBeVisible();
  await expect(evidenceRow.getByRole("link", { name: "Map controls", exact: true })).toHaveCount(0);
  await expect(evidenceRow.getByRole("link", { name: "Add evidence items", exact: true })).toHaveAttribute("href", "/controls");
  await expect(region(page).locator('a[href*="missing="]')).toHaveCount(0);
});

/** Two active frameworks: SOC 2 is mapped and collected, ISO/IEC 27001 is not. */
const twoFrameworks = checklist({
  frameworks_active: step("frameworks_active", [count(2, SHIPPED_PACKS)], "done"),
  requirements_mapped: step("requirements_mapped", [count(33, 33, soc2), count(10, 93, iso)]),
  owners_assigned: step("owners_assigned", [count(70, 70)]),
  reviews_scheduled: step("reviews_scheduled", [count(70, 70)]),
  policies_in_force: step("policies_in_force", [count(8, 8, soc2), count(3, 9, iso)]),
  evidence_collected: step("evidence_collected", [count(34, 34, soc2), count(2, 40, iso)]),
});

test("with several frameworks active, each stage summarizes across frameworks and keeps per-framework detail on the page it opens", async ({ page }) => {
  await routeHome(page, operator, twoFrameworks);
  await page.goto("/#setup-stages");
  const controls = stageRow(page, "Controls and owners");
  const policies = stageRow(page, "Policies");
  const evidence = stageRow(page, "Evidence");
  for (const row of [controls, policies, evidence]) {
    await expect(row).toContainText("1 of 2");
    await expect(row).not.toContainText(soc2.name);
    await expect(row).not.toContainText(iso.name);
    const facts = await row.locator(".oc-fact").count();
    expect(facts).toBeGreaterThan(0);
    expect(facts).toBeLessThanOrEqual(3);
  }
  // When only one active framework still has open work, the stage opens it directly.
  await expect(controls.getByRole("link", { name: "Map controls", exact: true })).toHaveAttribute("href", ISO_HREF);
  await expect(policies.getByRole("link", { name: "Publish policies", exact: true })).toHaveAttribute("href", "/policies");
  await expect(evidence.getByRole("link", { name: "Collect evidence", exact: true }))
    .toHaveAttribute("href", `${ISO_HREF}&missing=documents`);

  // With five active frameworks and several still open, every stage stays within three supporting facts and
  // opens the register where the per-framework detail lives.
  const gdpr = { origin: "shipped", framework: "eu-gdpr", edition: "2016", name: "GDPR" } as const;
  const nis2 = { origin: "shipped", framework: "eu-nis2", edition: "2022", name: "NIS2" } as const;
  const dora = { origin: "shipped", framework: "eu-dora", edition: "2022", name: "DORA" } as const;
  const fiveFrameworks = checklist({
    frameworks_active: step("frameworks_active", [count(5, 9)], "done"),
    requirements_mapped: step("requirements_mapped", [
      count(33, 33, soc2), count(10, 93, iso), count(0, 45, gdpr), count(0, 30, nis2), count(0, 25, dora),
    ]),
    owners_assigned: step("owners_assigned", [count(70, 70)]),
    reviews_scheduled: step("reviews_scheduled", [count(70, 70)]),
    policies_in_force: step("policies_in_force", [
      count(8, 8, soc2), count(3, 9, iso), count(0, 6, gdpr), count(0, 5, nis2), count(0, 4, dora),
    ]),
    evidence_collected: step("evidence_collected", [
      count(34, 34, soc2), count(2, 40, iso), count(0, 20, gdpr), count(0, 15, nis2), count(0, 12, dora),
    ]),
  });
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHome(page, operator, fiveFrameworks);
  await page.reload();
  for (const row of [stageRow(page, "Controls and owners"), stageRow(page, "Policies"), stageRow(page, "Evidence")]) {
    await expect(row).toContainText("1 of 5");
    for (const fw of [soc2, iso, gdpr, nis2, dora]) {
      await expect(row).not.toContainText(fw.name);
    }
  }
  for (const [stage] of freshActions) {
    const facts = await stageRow(page, stage).locator(".oc-fact").count();
    expect(facts, stage).toBeGreaterThan(0);
    expect(facts, stage).toBeLessThanOrEqual(3);
  }
  await expect(stageRow(page, "Controls and owners").getByRole("link", { name: "Map controls", exact: true }))
    .toHaveAttribute("href", "/frameworks");
  await expect(stageRow(page, "Policies").getByRole("link", { name: "Publish policies", exact: true }))
    .toHaveAttribute("href", "/policies");
  await expect(stageRow(page, "Evidence").getByRole("link", { name: "Collect evidence", exact: true }))
    .toHaveAttribute("href", "/frameworks");

  // Two open editions of the same framework name also summarize without expanding the row.
  const editions = checklist({
    frameworks_active: step("frameworks_active", [count(2, SHIPPED_PACKS + 1)], "done"),
    requirements_mapped: step("requirements_mapped", [count(1, 2, internal), count(1, 2, { ...internal, edition: "2027" })]),
    owners_assigned: step("owners_assigned", [count(2, 2)]),
  });
  await page.unrouteAll({ behavior: "ignoreErrors" });
  await routeHome(page, operator, editions);
  await page.reload();
  const row = stageRow(page, "Controls and owners");
  await expect(row).toContainText("0 of 2");
  await expect(row).not.toContainText(internal.name);
  const editionFacts = await row.locator(".oc-fact").count();
  expect(editionFacts).toBeGreaterThan(0);
  expect(editionFacts).toBeLessThanOrEqual(3);
  await expect(row.getByRole("link", { name: "Map controls", exact: true })).toHaveAttribute("href", "/frameworks");
});

/** A workspace with records in every stage but none finished: each stage's action finishes what is there. */
const underWay = checklist({
  frameworks_active: step("frameworks_active", [count(1, SHIPPED_PACKS)], "done"),
  scope_recorded: step("scope_recorded", [count(3, 3)]),
  applicability_recorded: step("applicability_recorded", [count(0, 62)]),
  requirements_mapped: step("requirements_mapped", [count(33, 33, soc2)]),
  owners_assigned: step("owners_assigned", [count(60, 62)]),
  reviews_scheduled: step("reviews_scheduled", [count(62, 62)]),
  policies_in_force: step("policies_in_force", [count(2, 8, soc2)]),
  evidence_collected: step("evidence_collected", [count(5, 34, soc2)]),
  policies_acknowledged: step("policies_acknowledged", [count(1, 4)]),
  connectors_working: step("connectors_working", [count(0, 1)]),
  vendors_tiered: step("vendors_tiered", [count(2, 5)]),
  risks_assessed: step("risks_assessed", [count(1, 3)]),
  auditor_invited: step("auditor_invited", [count(0, 1)], "to_do"),
});

/** Controls are mapped and owned, and some applicable controls have no next review date. */
const reviewsOpen = checklist({
  frameworks_active: step("frameworks_active", [count(1, SHIPPED_PACKS)], "done"),
  requirements_mapped: step("requirements_mapped", [count(33, 33, soc2)]),
  owners_assigned: step("owners_assigned", [count(62, 62)]),
  reviews_scheduled: step("reviews_scheduled", [count(50, 62)]),
});

/**
 * Every action the checklist can offer: the answer that offers it, its stage, its label, where it lands and that page's
 * title (a framework's own page is titled by the framework, so only its address is compared).
 */
const destinations: Array<[answer: Checklist, stage: string, action: string, url: RegExp, title: string | null]> = [
  [fresh, "Frameworks and scope", "Activate a framework", /\/frameworks$/, "Frameworks"],
  [adopted, "Frameworks and scope", "Record program scope", /\/settings\/program-scope$/, "Program scope"],
  [underWay, "Frameworks and scope", "Record applicability", /\/frameworks\?tab=applicability$/, "Frameworks"],
  [activatedOnly, "Controls and owners", "Add starter controls", /\/controls\b/, "Controls"],
  [twoFrameworks, "Controls and owners", "Map controls", /\/frameworks\?pack=shipped%2Fiso-iec-27001%2F2022/, null],
  [underWay, "Controls and owners", "Assign owners", /\/controls$/, "Controls"],
  [reviewsOpen, "Controls and owners", "Schedule reviews", /\/controls$/, "Controls"],
  [underWay, "Policies", "Publish policies", /\/policies$/, "Policies"],
  [customMapped, "Policies", "Link a policy", /\/policies$/, "Policies"],
  [underWay, "Evidence", "Collect evidence", /\/frameworks\?pack=shipped%2Faicpa-soc2-security%2F2017&missing=documents/, null],
  [customMapped, "Evidence", "Add evidence items", /\/controls$/, "Controls"],
  [fresh, "People", "Assign policies", /\/policies$/, "Policies"],
  [underWay, "People", "Review acknowledgements", /\/policies$/, "Policies"],
  [fresh, "Systems", "Connect a source", /\/connectors$/, "Connectors"],
  [underWay, "Systems", "Check connectors", /\/connectors$/, "Connectors"],
  [fresh, "Vendors", "Add vendors", /\/vendors$/, "Vendors"],
  [underWay, "Vendors", "Tier vendors", /\/vendors$/, "Vendors"],
  [underWay, "Risks", "Assess risks", /\/risk-register$/, "Risks"],
  [fresh, "Audit", "Create an engagement", /\/audits\/engagements$/, "Audits"],
  [underWay, "Audit", "Invite an auditor", /\/audits\/engagements$/, "Audits"],
];

test("every action the checklist offers opens the page where its work is done", async ({ page }) => {
  let currentAnswer: Checklist = fresh;
  await routeHome(page, operator, fresh);
  await page.route(CHECKLIST, (route) => route.fulfill({ json: { ...currentAnswer, access: operator } }));
  for (const [answer, stage, action, url, title] of destinations) {
    currentAnswer = answer;
    await page.goto("/#setup-stages");
    await stageRow(page, stage).getByRole("link", { name: action, exact: true }).click();
    await expect(page, action).toHaveURL(url);
    const heading = title === null ? page.getByRole("heading", { level: 1 }) : page.getByRole("heading", { level: 1, name: title, exact: true });
    await expect(heading, action).toBeVisible();
  }
});

test("on a phone the Program scope action opens that section of Settings, not the Settings list", { tag: "@narrow" }, async ({ page }) => {
  test.skip((page.viewportSize()?.width ?? 0) >= 640, "The Settings sheet applies below 640 px.");
  await routeHome(page, operator, adopted);
  await page.goto("/");
  await stageRow(page, "Frameworks and scope").getByRole("link", { name: "Record program scope", exact: true }).click();
  await expect(page).toHaveURL(/\/settings\/program-scope$/);
  await expect(page.getByRole("heading", { level: 1, name: "Program scope", exact: true })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "Settings sections", exact: true })).toHaveCount(0);
});

test("a step whose records exist names the work left on them, not the work of adding more", async ({ page }) => {
  await routeHome(page, operator, underWay);
  await page.goto("/#setup-stages");
  await expect(stageRow(page, "Audit").getByText("0 of 1 engagement has an auditor")).toBeVisible();
  await expect(stageRow(page, "Systems").getByText("0 of 1 connector working")).toBeVisible();
  for (const [stage, gone] of [
    ["Vendors", "Add vendors"], ["Audit", "Create an engagement"], ["Systems", "Connect a source"], ["People", "Assign policies"],
  ] as const) {
    await expect(stageRow(page, stage).getByRole("link", { name: gone, exact: true }), stage).toHaveCount(0);
  }
});

test("asks the session again when the checklist is refused with 401", async ({ page }) => {
  for (const [status, heading] of [
    [401, "Sign in to Open Compliance"],
    [403, "View unavailable"],
  ] as const) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await routeHome(page, operator, { status });
    await page.goto("/");
    await expect(page.getByRole("heading", { name: heading })).toBeVisible();
  }
});

test("a checklist this server does not offer, or an answer that is not a checklist, leaves the rest of Home alone", async ({ page }) => {
  await page.clock.install();
  const malformed = checklist({ owners_assigned: step("owners_assigned", [count(5, 3)]) });
  for (const answer of [{ status: 404 }, malformed]) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    const sessions: string[] = [];
    const listener = (request: { url(): string }) => {
      if (new URL(request.url()).pathname === "/api/session") sessions.push(request.url());
    };
    page.on("request", listener);
    await routeHome(page, operator, answer);
    const checklistRead = page.waitForResponse("**/api/workspace/setup-checklist");
    await page.goto("/");
    await checklistRead;
    await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
    await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
    await page.clock.fastForward(500);
    await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
    await expect(region(page)).toHaveCount(0);
    await expect(page.getByRole("alert").filter({ hasText: /setup checklist/i })).toHaveCount(0);
    await expect(page.getByRole("status").filter({ hasText: /setup checklist/i })).toHaveCount(0);
    // A loop that discards the session would read it again.
    expect(sessions).toHaveLength(1);
    page.off("request", listener);
  }
});

test("a failed refresh keeps the earlier checklist under Home's warning with its load time, and Retry reads it again", async ({ page }) => {
  let fail = false;
  await routeHome(page, operator, adopted);
  await page.route(CHECKLIST, (route) => (fail
    ? route.fulfill({ status: 500, json: { error: "unavailable" } })
    : route.fulfill({ json: adopted })));
  await page.goto("/");
  await expect(region(page).getByText("1 of 9 stages done", { exact: true })).toBeVisible();
  await showAllStages(page);

  fail = true;
  await returnToTab(page);
  // The read is tried again before it counts as failed, so the warning comes after a few seconds.
  const stale = page.getByRole("status").filter({ hasText: /setup checklist could not be refreshed/i });
  await expect(stale).toBeVisible({ timeout: 15_000 });
  await expect(region(page).getByRole("listitem")).toHaveCount(9);
  await expect(region(page).locator(".oc-region-title-row")).toContainText(/Loaded .*20\d\d/);

  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(stale).toHaveCount(0);
  await expect(region(page).getByText("1 of 9 stages done", { exact: true })).toBeVisible();
});

test("a completed workspace whose refresh fails shows no warning about a checklist it does not show", async ({ page }) => {
  let fail = false;
  let checklistFailed: () => void = () => {};
  const checklistFailure = new Promise<void>((resolve) => { checklistFailed = resolve; });
  await routeHome(page, operator, complete);
  await page.route(CHECKLIST, async (route) => {
    if (!fail) return route.fulfill({ json: complete });
    await route.fulfill({ status: 500, json: { error: "unavailable" } });
    checklistFailed();
  });
  // The queue's refresh fails after the checklist's, so Home's one banner has taken both by the time it names the queue.
  await page.route("**/api/my-work*", async (route) => {
    if (!fail) return route.fulfill({ json: emptyWork(operator) });
    await checklistFailure;
    await route.fulfill({ status: 500, json: { error: "unavailable" } });
  });
  await page.goto("/");
  await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
  // Home shows no checklist once its first read says the workspace is complete; a return to the tab before then joins that read.
  await expect(region(page)).toHaveCount(0);
  fail = true;
  await returnToTab(page);
  const banner = page.getByRole("status").filter({ hasText: /could not be refreshed/ });
  await expect(banner).toContainText("The queue could not be refreshed");
  await expect(region(page)).toHaveCount(0);
});

test("while it loads, the checklist holds its framed rows, and a workspace that was complete shows nothing", async ({ page }) => {
  const waiting: Array<() => void> = [];
  let answer: Checklist = fresh;
  await routeHome(page, operator, fresh);
  await page.route(CHECKLIST, async (route) => {
    await new Promise<void>((resolve) => waiting.push(resolve));
    await route.fulfill({ json: answer }).catch(() => {});
  });
  const answerOne = async () => {
    await expect.poll(() => waiting.length).toBeGreaterThan(0);
    waiting.shift()?.();
  };
  await page.goto("/");
  const pending = region(page).getByRole("list", { name: "Loading the setup checklist" });
  await expect(pending).toBeVisible();
  await expect(pending.getByRole("listitem")).toHaveCount(2);
  await answerOne();
  await expect(region(page).getByRole("list", { name: "Setup checklist" }).getByRole("listitem")).toHaveCount(2);
  await expect(pending).toHaveCount(0);

  // The workspace reads complete on the next visit; the visit after it shows no checklist while the read is out.
  answer = complete;
  await page.reload();
  await answerOne();
  await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
  await expect(region(page)).toHaveCount(0);
  await page.reload();
  await expect(page.getByRole("region", { name: "Needs attention", exact: true })).toBeVisible();
  await expect.poll(() => waiting.length).toBeGreaterThan(0);
  await expect(region(page)).toHaveCount(0);
  await answerOne();
  await expect(region(page)).toHaveCount(0);
});

test("the demo workspace never reads the checklist", async ({ page }) => {
  const demo: WorkspaceAccess = { ...operator, workspaceId: "demo" };
  const reads: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/workspace/setup-checklist") reads.push(request.url());
  });
  await routeHome(page, demo, fresh);
  await page.goto("/");
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  await expect(page.getByRole("main").getByRole("heading", { level: 2 }).first()).toBeVisible();
  await expect(page.locator('[aria-busy="true"]').filter({ visible: true })).toHaveCount(0);
  await page.evaluate(() => new Promise<void>((resolve) => requestAnimationFrame(() => requestAnimationFrame(() => resolve()))));
  await expect(region(page)).toHaveCount(0);
  expect(reads).toEqual([]);
});
