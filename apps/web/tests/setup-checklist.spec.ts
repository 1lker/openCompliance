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
    { key: "audit", steps: [of("auditor_invited", step("auditor_invited", [count(0, 0)], "to_do"))] },
  ];
  const complete = stages.every((stage) => stage.steps.every((entry) => entry.state !== "to_do"));
  return { access: operator, asOf: new Date().toISOString(), complete, stages } as Checklist;
}

const fresh = checklist({});

/** SOC 2 active with its 62 starter controls adopted and owned: frameworks and controls are done, nothing else. */
const adopted = checklist({
  frameworks_active: step("frameworks_active", [count(1, SHIPPED_PACKS)], "done"),
  applicability_recorded: step("applicability_recorded", [count(0, 62)]),
  requirements_mapped: step("requirements_mapped", [count(33, 33, soc2)]),
  owners_assigned: step("owners_assigned", [count(62, 62)]),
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
    groups: { overdue: group, dueSoon: group, upcoming: group, waiting: group, noDate: group },
  } as MyWork;
}

async function routeHome(page: Page, access: WorkspaceAccess, answer: Checklist | { status: number }) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/overview", (route) => route.fulfill({ json: { ...overview, access } }));
  await page.route("**/api/my-work", (route) => route.fulfill({ json: emptyWork(access) }));
  await page.route("**/api/framework-packs", (route) => route.fulfill({ json: { access, packs: [] } }));
  await page.route(CHECKLIST, (route) => ("status" in answer
    ? route.fulfill({ status: answer.status, json: { error: "unavailable" } })
    : route.fulfill({ json: { ...answer, access } })));
}

async function expectNoHorizontalOverflow(page: Page) {
  const { scrollWidth, clientWidth } = await page.evaluate(() => ({
    scrollWidth: document.documentElement.scrollWidth,
    clientWidth: document.documentElement.clientWidth,
  }));
  expect(scrollWidth).toBeLessThanOrEqual(clientWidth);
}

function region(page: Page) {
  return page.getByRole("region", { name: "Setup checklist", exact: true });
}

function stageRow(page: Page, title: string) {
  return region(page).getByRole("listitem", { name: title, exact: true });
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
  ["Audit", "Create an engagement", "/audit-engagements"],
];

test("a fresh workspace shows every stage at 0 with each stage's action on Home, before the queue", { tag: "@matrix" }, async ({ page }) => {
  await routeHome(page, operator, fresh);
  await page.goto("/");
  await expect(region(page)).toBeVisible();
  await expect(page.getByRole("main").getByRole("heading", { level: 2 }).first()).toHaveText("Setup checklist");
  await expect(region(page).getByRole("listitem")).toHaveCount(freshActions.length);
  await expect(region(page).getByText("0 of 9 stages done", { exact: true })).toBeVisible();
  await expect(stageRow(page, "Frameworks and scope").getByText(`0 of ${SHIPPED_PACKS} frameworks active`)).toBeVisible();
  await expect(stageRow(page, "Frameworks and scope").getByText("0 of 3 scope kinds", { exact: false })).toBeVisible();
  for (const [stage, action, href] of freshActions) {
    const row = stageRow(page, stage);
    await expect(row.getByText("Not started", { exact: true }), stage).toBeVisible();
    await expect(row.getByText(/\b[1-9]\d* of /), stage).toHaveCount(0);
    await expect(row.getByRole("link"), stage).toHaveCount(1);
    await expect(row.getByRole("link", { name: action, exact: true }), stage).toHaveAttribute("href", href);
  }
  await expect(region(page).getByRole("link", { name: "View readiness" })).toHaveCount(0);
  await expectNoHorizontalOverflow(page);

  // The first step's action opens the page where the work is done.
  await stageRow(page, "Frameworks and scope").getByRole("link", { name: "Activate a framework" }).click();
  await expect(page).toHaveURL(/\/frameworks$/);
  await expect(page.getByRole("heading", { level: 1, name: "Frameworks" })).toBeVisible();
});

test("activating SOC 2 with its starter controls reads those stages done, and the next stage's action opens its page", async ({ page }) => {
  await routeHome(page, operator, adopted);
  await page.goto("/");
  await expect(region(page).getByText("1 of 9 stages done", { exact: true })).toBeVisible();
  const controls = stageRow(page, "Controls and owners");
  await expect(controls.getByText("Done", { exact: true })).toBeVisible();
  await expect(controls.getByRole("link")).toHaveCount(0);
  await expect(controls.getByText("33 of 33 requirements have a control")).toBeVisible();
  await expect(controls.getByText("62 of 62 controls have an owner")).toBeVisible();

  // Frameworks are active, but scope and applicability are still to do: the stage is under way.
  const frameworks = stageRow(page, "Frameworks and scope");
  await expect(frameworks.getByText("In progress", { exact: true })).toBeVisible();
  await expect(frameworks.getByRole("link", { name: "Record program scope", exact: true })).toHaveAttribute("href", "/program-scope");

  const policies = stageRow(page, "Policies");
  await expect(policies.getByText("0 of 8 required policies in force")).toBeVisible();
  await expect(policies.getByRole("link", { name: "Publish policies", exact: true })).toHaveAttribute("href", "/policies");
  const evidence = stageRow(page, "Evidence");
  await expect(evidence.getByText("0 of 34 required evidence documents collected")).toBeVisible();
  await expect(evidence.getByRole("link", { name: "Collect evidence", exact: true }))
    .toHaveAttribute("href", "/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017&missing=documents");
  // The readiness figure is linked, not rebuilt here.
  await expect(region(page).getByRole("link", { name: "View readiness", exact: true })).toHaveAttribute("href", "/frameworks");
});

test("a step whose source has not shipped reads not available yet and never holds the checklist open", async ({ page }) => {
  const peopleDone = checklist({ policies_acknowledged: step("policies_acknowledged", [count(8, 8)]) });
  await routeHome(page, operator, peopleDone);
  await page.goto("/");
  const people = stageRow(page, "People");
  await expect(people.getByText("Training: not available yet")).toBeVisible();
  await expect(people.getByText("Done", { exact: true })).toBeVisible();
  const risks = stageRow(page, "Risks");
  await expect(risks.getByText("Risk approval: not available yet")).toBeVisible();
  await expect(risks.getByText("Not started", { exact: true })).toBeVisible();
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
  await expect(page.getByRole("main").getByRole("heading", { level: 2 }).first()).toHaveText("Needs attention");
  await expect(region(page)).toHaveCount(0);
});

test("a member who cannot open Connectors reads who connects sources instead of a link", async ({ page }) => {
  const manager: WorkspaceAccess = { ...operator, presets: ["compliance_manager"], capabilities: [
    { capability: "program_management", reach: "workspace" }, { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ] };
  await routeHome(page, manager, fresh);
  await page.goto("/");
  const systems = stageRow(page, "Systems");
  await expect(systems.getByText("Not started", { exact: true })).toBeVisible();
  await expect(systems.getByRole("link")).toHaveCount(0);
  await expect(systems.getByText(/administrator/i)).toBeVisible();
});

test("reviewers, testers, participants and members without program management never read the checklist", async ({ page }) => {
  const others: WorkspaceAccess[] = [
    { ...operator, presets: ["control_owner"], capabilities: [{ capability: "contribution", reach: "own_controls" }] },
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
    await expect(region(page), access.presets?.join() ?? access.role).toHaveCount(0);
    expect(reads, access.presets?.join() ?? access.role).toEqual([]);
    page.off("request", listener);
  }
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
  // Home's one banner sits above every section, so its Retry is the first on the page.
  await page.getByRole("button", { name: "Retry", exact: true }).first().click();
  await expect(region(page).getByRole("listitem")).toHaveCount(9);
  await expect(page.getByRole("alert").filter({ hasText: "setup checklist" })).toHaveCount(0);
});
