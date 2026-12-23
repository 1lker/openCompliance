import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { memberPage } from "./support/personPicker";

type Schemas = components["schemas"];
type Row = Schemas["RegisterRequest"];
const operator = { workspaceId: "register-fixture", memberId: "fixture-operator", role: "operator" } satisfies WorkspaceAccess;
const priya = person("priya-shah", "Priya Shah");
const marco = person("marco-alvarez", "Marco Alvarez", false);

function row(id: string, fields: Partial<Row>): Row {
  return {
    id, controlId: "41", controlRevision: 1, controlTitle: "Access reviews", prompt: `Provide access review export ${id}`,
    assigneeMemberId: operator.memberId, assigneeActive: true, assignee: person(operator.memberId, "Dana Lee"),
    dueOn: "2026-12-20", state: "never_provided", awaitingSubmission: true,
    requirements: [{ packId: "7", framework: "SOC 2", slug: "aicpa-soc2-security", origin: "shipped", identifier: "CC6.1" }], lastSubmittedAt: null, lastDecision: null,
    ...fields,
  };
}

const rows: Row[] = [
  row("1", { state: "overdue", dueOn: "2026-12-01", assigneeMemberId: marco.id, assigneeActive: false, assignee: marco }),
  row("2", { state: "overdue", dueOn: "2026-12-02" }),
  row("3", { state: "stale", controlId: "42", controlTitle: "Backups", dueOn: "2026-12-12" }),
  row("4", { state: "never_provided", dueOn: "2026-12-20" }),
  row("5", { state: "collected", awaitingSubmission: false, lastSubmittedAt: "2026-12-04T10:00:00Z", lastDecision: "accepted", dueOn: "2026-12-24" }),
];

function counts(list: Row[]) {
  const of = (state: Row["state"]) => list.filter((entry) => entry.state === state).length;
  return {
    collected: of("collected"), dueSoon: of("due_soon"), overdue: of("overdue"), stale: of("stale"),
    notAccepted: of("not_accepted"), neverProvided: of("never_provided"), total: list.length,
  };
}

/** Answers the register the way the API filters it, and records every query it was asked. */
async function mockRegister(page: Page, list: () => Row[] = () => rows, options: {
  access?: WorkspaceAccess;
  owners?: Schemas["PersonRef"][];
  nextAfter?: Schemas["RegisterCursor"] | null;
  matching?: number;
} = {}) {
  const queries: URLSearchParams[] = [];
  await page.route("**/api/session", (route) => route.fulfill({ json: options.access ?? operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/workspace\/evidence-requests(\?|$)/, (route) => {
    const query = new URL(route.request().url()).searchParams;
    queries.push(query);
    const states = query.get("state")?.split(",");
    const owners = query.get("owner")?.split(",");
    const search = query.get("q")?.trim().toLowerCase() ?? "";
    const byFacet = list().filter((entry) => {
      const ownerOk = !owners || owners.includes(entry.assigneeMemberId) || (owners.includes("none") && !entry.assigneeActive);
      const searchOk = !search
        || entry.prompt.toLowerCase().includes(search)
        || entry.controlTitle.toLowerCase().includes(search)
        || entry.requirements.some((req) =>
          req.identifier.toLowerCase().includes(search) || req.framework.toLowerCase().includes(search));
      return ownerOk && searchOk;
    });
    const matching = byFacet.filter((entry) => !states || states.includes(entry.state));
    return route.fulfill({ json: {
      access: operator, asOf: "2026-12-06", counts: counts(byFacet), matching: options.matching ?? matching.length,
      requests: matching, nextAfter: options.nextAfter ?? null,
      owners: options.owners ?? [person(operator.memberId, "Dana Lee"), priya],
      controls: [{ id: "41", title: "Access reviews" }, { id: "42", title: "Backups" }],
      frameworks: [{ id: "7", name: "SOC 2", slug: "aicpa-soc2-security", origin: "shipped" }],
    } });
  });
  return queries;
}

function table(page: Page) {
  return page.getByRole("table", { name: "Evidence requests", exact: true });
}

test("creates a request directly from Evidence › Requests and filters operator assignees by contribution:assigned_work", async ({ page }) => {
  const jonas = person("jonas-weber", "Jonas Weber");
  const adminOnly = person("admin-only", "Alex AdminOnly");
  const existing = row("11", {
    controlId: "41",
    controlTitle: "Access reviews",
    prompt: "Export Okta production admin roster",
    dueOn: "2026-12-10",
  });
  let currentRows = [existing];
  let createdDetail: Record<string, unknown> | undefined;
  await mockRegister(page, () => currentRows);
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      controls: [{
        id: "41",
        title: "Access reviews",
        objective: "Review admin access quarterly.",
        scope: "Production",
        ownerMemberId: operator.memberId,
        ownerActive: true,
        applicability: "applicable",
        applicabilityRationale: null,
        nextReviewOn: "2027-06-01",
        createdByMemberId: operator.memberId,
        createdAt: "2026-12-01T00:00:00Z",
        revision: 2,
        revisedByMemberId: operator.memberId,
        revisedAt: "2026-12-01T00:00:00Z",
      }],
      nextBefore: null,
      hasMore: false,
      owners: [],
    },
  }));
  // The language settings answer while the Assignee's people load, which must not drop that read.
  let askPeople!: () => void;
  const peopleAsked = new Promise<void>((resolve) => { askPeople = resolve; });
  await page.route("**/api/language-settings", async (route) => {
    await peopleAsked;
    await route.fulfill({ json: { access: operator, language: "auto", nameManagedByDirectory: false, workspaceDefault: "en" } });
  });
  const settingsApplied = page.waitForResponse("**/api/language-settings")
    .then((response) => response.finished())
    .then(() => page.evaluate(() => new Promise((resolve) => { requestAnimationFrame(() => requestAnimationFrame(resolve)); })));
  const memberQueries: Array<{ role: string | null; capability: string | null; reach: string | null }> = [];
  await page.route("**/api/workspace/members?*", async (route) => {
    askPeople();
    await settingsApplied;
    const params = new URL(route.request().url()).searchParams;
    const role = params.get("role");
    const capability = params.get("capability");
    const reach = params.get("reach");
    memberQueries.push({ role, capability, reach });
    if (role === "participant") {
      return route.fulfill({ json: memberPage(operator, [[jonas.id, jonas.displayName]]) });
    }
    // Simulate server filtering: only return contribution:assigned_work operators when filtered.
    const people: Array<[string, string]> = capability === "contribution" && reach === "assigned_work"
      ? [[priya.id, priya.displayName]]
      : [[priya.id, priya.displayName], [adminOnly.id, adminOnly.displayName]];
    return route.fulfill({ json: memberPage(operator, people) });
  });
  const createdPayloads: Array<Record<string, unknown>> = [];
  await page.route("**/api/controls/41/evidence-requests", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    createdPayloads.push(body);
    const createdRow = row("55", {
      controlId: "41",
      controlRevision: 2,
      controlTitle: "Access reviews",
      prompt: String(body.prompt),
      assigneeMemberId: String(body.assigneeMemberId),
      assignee: jonas,
      dueOn: String(body.dueOn),
    });
    currentRows = [existing, createdRow];
    createdDetail = {
      id: "55",
      controlId: "41",
      controlRevision: 2,
      controlTitle: "Access reviews",
      prompt: String(body.prompt),
      assigneeMemberId: jonas.id,
      assigneeActive: true,
      assignee: jonas,
      dueOn: String(body.dueOn),
      requestedAt: "2026-12-12T10:00:00Z",
      requestedByMemberId: operator.memberId,
      requestedBy: person(operator.memberId, "Dana Lee"),
      status: "open",
      overdue: false,
      submission: null,
    };
    return route.fulfill({ status: 201, json: { access: operator, request: createdDetail } });
  });
  await page.route("**/api/controls/41/evidence-requests/55", (route) =>
    route.fulfill({ json: { access: operator, request: createdDetail } }));

  await page.goto("/evidence?section=requests");
  await page.locator("header").getByRole("button", { name: "Request evidence", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Request evidence", exact: true });
  await expect(drawer).toBeVisible();
  await drawer.getByRole("combobox", { name: /^Control\b/ }).click();
  await page.getByRole("option", { name: /^Access reviews/ }).click();
  await drawer.getByRole("combobox", { name: /^Assignee\b/ }).click();
  await expect(page.getByRole("option", { name: /^Priya Shah/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Jonas Weber/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /^Alex AdminOnly/ })).toHaveCount(0);
  await page.getByRole("option", { name: /^Jonas Weber/ }).click();
  await drawer.getByLabel(/^Evidence requested/i).fill("Provide Q4 production access attestation.");
  await drawer.getByLabel(/^Due date \(UTC\)/i).fill("2027-01-31");
  await drawer.getByRole("button", { name: "Send request", exact: true }).click();

  await expect(drawer).toHaveCount(0);
  expect(createdPayloads).toHaveLength(1);
  expect(createdPayloads[0]).toMatchObject({
    expectedRevision: 2,
    assigneeMemberId: jonas.id,
    prompt: "Provide Q4 production access attestation.",
    dueOn: "2027-01-31",
  });
  expect(memberQueries).toContainEqual({ role: "operator", capability: "contribution", reach: "assigned_work" });
  expect(memberQueries).toContainEqual({ role: "participant", capability: null, reach: null });
  await expect(page.getByRole("dialog", { name: "Provide Q4 production access attestation.", exact: true })).toBeVisible();
  await expect(table(page).getByRole("row")).toHaveCount(3);
});
