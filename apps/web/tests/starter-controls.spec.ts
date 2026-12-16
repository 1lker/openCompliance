import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { availableFrameworks } from "./support/frameworkCatalogue";
import { memberPage } from "./support/personPicker";
import { mockReadiness } from "./support/readiness";
import { expectBlockedWithDescribedReason } from "./support/submitReason";
import { widePanelCap } from "./support/widePanelCap";

type Pack = components["schemas"]["PackSummary"];
type Library = components["schemas"]["StarterLibrary"];
type Entry = components["schemas"]["OfferedEntry"];
type Adoption = components["schemas"]["Adoption"];
type MappingUpdate = components["schemas"]["MappingUpdate"];

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";
const soc2: Pack = {
  origin: "shipped", framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 33, mappedRequirementCount: 20, active: true,
  activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
  recorded: { recordedByMemberId: operator.memberId, recordedAt },
};
const iso: Pack = { ...soc2, framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001", requirementCount: 100 };
const gdpr: Pack = { ...soc2, framework: "eu-gdpr", edition: "2016-679", name: "GDPR", requirementCount: 43, active: false, activation: null, recorded: null };

/** How the API says a control adopted from an entry of each type is evidenced. */
function adoptedEvidence({ evidenceType, reviewInterval, automatedRule }: Omit<Entry, "evidence">): Entry["evidence"] {
  switch (evidenceType) {
    case "automated_rule": return { evidenceCadence: "continuous_automated", automatedRule };
    case "recurring_manual_evidence": return { evidenceCadence: "periodic_manual", evidenceInterval: reviewInterval };
    case "policy": return { evidenceCadence: "policy" };
    case "record": return { evidenceCadence: "event_driven" };
  }
}

function entry(id: string, title: string, objective: string, soc2Codes: string[], isoCodes: string[], extra: Partial<Entry> = {}): Entry {
  const mappings = [
    ...(soc2Codes.length ? [{ framework: soc2.framework, edition: soc2.edition, requirements: soc2Codes }] : []),
    ...(isoCodes.length ? [{ framework: iso.framework, edition: iso.edition, requirements: isoCodes }] : []),
  ];
  const offered: Omit<Entry, "evidence"> = {
    id, title, objective, scope: "Every system in program scope.", evidenceType: "record", reviewInterval: "yearly",
    mappings, status: "available", controlId: null, ...extra,
  };
  return { ...offered, evidence: adoptedEvidence(offered) };
}

const entries: Entry[] = [
  entry("change-approval", "Independent approval of production changes",
    "Every change merged to a production branch is approved by someone other than its author before release.",
    ["CC5.2", "CC8.1"], ["A.8.32"], { evidenceType: "automated_rule", reviewInterval: "monthly", automatedRule: "github.change-approval@1" }),
  entry("access-review", "Periodic access review", "System owners review who has access on a schedule and remove what is no longer needed.",
    ["CC6.2", "CC6.3"], ["A.5.18", "A.8.2"], { evidenceType: "recurring_manual_evidence", reviewInterval: "quarterly" }),
  entry("roles-and-responsibilities", "Security roles and responsibilities",
    "Each security and privacy responsibility has a named owner with the authority and time to carry it out.",
    ["CC1.3", "CC1.5"], ["5", "A.5.2"], { evidenceType: "policy" }),
  entry("backups", "Backups and restore tests", "Production data is backed up on a schedule and restores are tested and recorded.",
    ["CC7.5"], ["A.8.13"], { evidenceType: "recurring_manual_evidence", reviewInterval: "quarterly" }),
  entry("physical-access", "Physical access to sites", "Sites have defined perimeters, entry is controlled and logged.",
    ["CC6.4"], ["A.7.1", "A.7.2"]),
  entry("supplier-security", "Supplier security review", "Suppliers are assessed before they are engaged and reviewed on a schedule.",
    ["CC9.2"], ["A.5.19", "A.5.20"], { status: "adopted", controlId: "41" }),
];

const isoUpdates: MappingUpdate[] = [
  { controlId: "41", entryId: "supplier-security", title: "Supplier security review", currentRevision: 1,
    requirements: [{ framework: iso.framework, edition: iso.edition, identifier: "A.5.19" }, { framework: iso.framework, edition: iso.edition, identifier: "A.5.20" }] },
  { controlId: "42", entryId: "incident-response", title: "Incident response", currentRevision: 3,
    requirements: [{ framework: iso.framework, edition: iso.edition, identifier: "A.5.24" }] },
];

function library(mappingUpdates: MappingUpdate[] = []): Library {
  return {
    access: operator, version: 1, name: "Open Compliance starter controls", note: "Written by the Open Compliance project.",
    packs: [
      { framework: soc2.framework, edition: soc2.edition, name: soc2.name, active: true },
      { framework: iso.framework, edition: iso.edition, name: iso.name, active: true },
      { framework: gdpr.framework, edition: gdpr.edition, name: gdpr.name, active: false },
    ],
    entries,
    mappingUpdates,
  };
}

async function mockWorkspace(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [iso, soc2, gdpr], nextBefore: null },
  }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: library() }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: {
      access: operator, memberIds: ["priya-shah", "daniel-okafor"], nextAfter: null,
      members: [{ memberId: "priya-shah", displayName: "Priya Shah" }, { memberId: "daniel-okafor", displayName: "Daniel Okafor" }],
    },
  }));
}

function adoption(entryIds: string[]): Adoption {
  return {
    id: "3", libraryVersion: 1, ownerMemberId: operator.memberId, recordedByMemberId: operator.memberId, recordedAt,
    created: entryIds.map((id, index) => ({ entryId: id, controlId: String(50 + index), title: entries.find((item) => item.id === id)!.title })),
    notAdopted: [{ entryId: "roles-and-responsibilities", title: "Security roles and responsibilities" }],
  };
}

const pageHeader = (page: Page) => page.locator("header").filter({ has: page.getByRole("heading", { level: 1 }) });

test("adopts the previewed starter set for the active frameworks with one owner", async ({ page }) => {
  await mockWorkspace(page);
  const writes: Record<string, unknown>[] = [];
  await page.route("**/api/starter-controls/adoptions", (route) => {
    const body = route.request().postDataJSON() as { entryIds: string[] };
    writes.push(body);
    return route.fulfill({ status: 201, json: { access: operator, adoption: adoption(body.entryIds) } });
  });

  await page.goto("/?view=frameworks");
  const header = pageHeader(page);
  await expect(header.getByRole("button", { name: "Import custom pack" })).toBeVisible();
  // Wait past WorkspacePending's skeleton so FrameworksScreen (and useStarterFlow) is mounted before clicking.
  await expect(availableFrameworks(page)).toBeVisible();
  const opener = header.getByRole("button", { name: "Add starter controls" });
  await opener.click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(drawer).toBeVisible();

  const frameworks = drawer.getByRole("group", { name: "Frameworks" });
  // Exact accessible names ensure framework marks stay decorative and never pollute the checkbox label.
  await expect(frameworks.getByRole("checkbox", { name: "SOC 2 · Security", exact: true })).toBeChecked();
  await expect(frameworks.getByRole("checkbox", { name: "ISO/IEC 27001", exact: true })).toBeChecked();
  await expect(frameworks.getByRole("checkbox", { name: "GDPR", exact: true })).not.toBeChecked();
  await expect(frameworks.getByRole("checkbox", { name: "GDPR", exact: true })).toBeEnabled();
  await drawer.getByRole("button", { name: "Continue" }).click();

  await expect(drawer.getByText("5 of 5 selected")).toBeVisible();
  const option = (name: string) => drawer.getByRole("listitem").filter({ has: page.getByRole("checkbox", { name, exact: true }) });
  await expect(option("Periodic access review")).toContainText("Quarterly review");
  await expect(option("Periodic access review")).toContainText("Recurring evidence");
  await expect(option("Independent approval of production changes")).toContainText("Automated test");
  await expect(option("Security roles and responsibilities")).toContainText("Policy");
  await expect(option("Physical access to sites")).toContainText("Event record");
  await drawer.getByRole("checkbox", { name: "Security roles and responsibilities" }).uncheck();
  await expect(drawer.getByText("4 of 5 selected")).toBeVisible();
  await drawer.getByRole("button", { name: "Continue" }).click();

  await expect(drawer.getByText(/Creates 4 controls mapped to SOC 2 Security and ISO\/IEC 27001\./)).toBeVisible();
  await drawer.getByRole("button", { name: "Create 4 controls" }).click();

  await expect(drawer.getByText("4 controls created")).toBeVisible();
  await expect(drawer.getByText("Priya Shah")).toBeVisible();
  await expect(drawer.getByText("20 of 33 have a control")).toBeVisible();
  await expect(drawer.getByText("20 of 100 have a control")).toBeVisible();
  await drawer.getByRole("button", { name: "Open controls" }).click();
  await expect(drawer).toBeHidden();
  await expect(page).toHaveURL(/\/controls$/);
  expect(writes).toHaveLength(1);
  expect(writes[0]).toMatchObject({
    workspaceId: operator.workspaceId, memberId: operator.memberId, libraryVersion: 1, ownerMemberId: operator.memberId,
    packs: [{ framework: "aicpa-soc2-security", edition: "2017" }, { framework: "iso-iec-27001", edition: "2022" }],
    entryIds: ["change-approval", "access-review", "backups", "physical-access"],
  });
});

test("controls added from a framework's page read its readiness again", async ({ page }) => {
  await mockWorkspace(page);
  await page.route("**/api/starter-controls/adoptions", (route) => {
    const body = route.request().postDataJSON() as { entryIds: string[] };
    return route.fulfill({ status: 201, json: { access: operator, adoption: adoption(body.entryIds) } });
  });
  await page.route("**/api/framework-packs/shipped/aicpa-soc2-security/2017/requirements", (route) => route.fulfill({
    json: {
      access: operator, pack: soc2, counts: { noControl: 1, mapped: 0 }, unmappedCitations: [],
      requirements: [{ identifier: "CC6.1", title: "Logical access", parent: null, description: null, state: "no_control", controls: [], notAdopted: [], policies: [] }],
    },
  }));
  const reads = await mockReadiness(page, operator);
  await page.goto("/?view=frameworks&pack=shipped%2Faicpa-soc2-security%2F2017");
  await expect(page.getByRole("region", { name: "Readiness", exact: true })).toBeVisible();
  await expect.poll(() => reads.length).toBe(1);

  await page.getByRole("main").getByRole("button", { name: "Add starter controls" }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: /^Create \d+ controls?$/ }).click();
  // The review step's own Close, not the drawer's close icon.
  await drawer.getByRole("button", { name: "Close" }).filter({ hasText: "Close" }).click();
  await expect(drawer).toBeHidden();
  await expect.poll(() => reads.length).toBe(2);
});

test("names the owner as an unknown member, never by ID, when no member list names them", async ({ page }) => {
  await mockWorkspace(page);
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: {
      access: operator, memberIds: ["daniel-okafor"], nextAfter: null,
      members: [{ memberId: "daniel-okafor", displayName: "Daniel Okafor" }],
    },
  }));
  await page.route("**/api/starter-controls/adoptions", (route) => {
    const body = route.request().postDataJSON() as { entryIds: string[] };
    return route.fulfill({ status: 201, json: { access: operator, adoption: adoption(body.entryIds) } });
  });
  await page.goto("/?view=frameworks");
  await expect(availableFrameworks(page)).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Add starter controls" }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 5 controls" }).click();

  await expect(drawer.getByText("5 controls created")).toBeVisible();
  await expect(drawer.getByText("Unknown member")).toBeVisible();
  await expect(drawer).not.toContainText(operator.memberId);
});

test("keeps the same request ID when creation is retried after a failure", async ({ page }) => {
  await mockWorkspace(page);
  const requestIds: string[] = [];
  await page.route("**/api/starter-controls/adoptions", (route) => {
    const body = route.request().postDataJSON() as { requestId: string; entryIds: string[] };
    requestIds.push(body.requestId);
    if (requestIds.length === 1) return route.fulfill({ status: 503, json: { error: "unavailable" } });
    return route.fulfill({ status: 200, json: { access: operator, adoption: adoption(body.entryIds) } });
  });
  await page.goto("/?view=frameworks");
  await expect(availableFrameworks(page)).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Add starter controls" }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 5 controls" }).click();
  await expect(drawer.getByRole("alert")).toContainText("Nothing was created");
  await drawer.getByRole("button", { name: "Create 5 controls" }).click();
  await expect(drawer.getByText("5 controls created")).toBeVisible();
  expect(requestIds).toHaveLength(2);
  expect(requestIds[1]).toBe(requestIds[0]);
});

test("Back waits while a refused create holds the drawer, and a retry that saves goes on", async ({ page }) => {
  await mockWorkspace(page);
  let refused = true;
  await page.route("**/api/starter-controls/adoptions", (route) => {
    const body = route.request().postDataJSON() as { entryIds: string[] };
    if (refused) return route.fulfill({ status: 403, json: { error: "role_not_allowed" } });
    return route.fulfill({ status: 200, json: { access: operator, adoption: adoption(body.entryIds) } });
  });
  await page.goto("/?view=frameworks");
  await expect(availableFrameworks(page)).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Add starter controls" }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 5 controls" }).click();

  await expect(drawer.getByRole("alert").filter({ hasText: "permission" })).toBeVisible();
  await expectBlockedWithDescribedReason(drawer.getByRole("button", { name: "Back", exact: true }));
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);

  refused = false;
  await drawer.getByRole("button", { name: "Create 5 controls" }).click();
  await expect(drawer.getByText("5 controls created")).toBeVisible();
  await expect(page.getByRole("heading", { name: "View unavailable", exact: true })).toHaveCount(0);
});

test("imports a control list and lists row problems when it is malformed", async ({ page }) => {
  await mockWorkspace(page);
  await page.route("**/api/starter-controls/imports", (route) => route.fulfill({
    status: 422,
    json: { error: "invalid_control_list", problems: [
      { code: "invalid_review_interval", line: 3, identifier: "fortnightly" },
      { code: "unknown_requirement", line: 4, identifier: "CC99.1" },
    ] },
  }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [], nextBefore: null, hasMore: false, totalCount: 0, owners: [], frameworks: [] } }));
  await page.goto("/controls");
  await pageHeader(page).getByRole("button", { name: /control register actions/i }).click();
  await page.getByRole("menuitem", { name: "Import controls", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import controls" });
  await expect(drawer.getByText("Choose a file to import.")).toBeVisible();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "controls.csv", mimeType: "text/csv",
    buffer: Buffer.from("title,objective,scope,review_interval,requirements\nBackups,Back up data,Production,quarterly,CC7.5\n"),
  });
  await drawer.getByRole("button", { name: "Import controls" }).click();
  const problems = drawer.getByRole("list", { name: "Problems" });
  await expect(problems.getByText("Line 3 · fortnightly")).toBeVisible();
  await expect(problems.getByText("Line 4 · CC99.1")).toBeVisible();
  await expect(drawer.getByRole("alert")).toContainText("Nothing was imported");
});

test("offers the mappings of a framework activated after adoption as a new revision of each adopted control", async ({ page }) => {
  await mockWorkspace(page);
  let reads = 0;
  await page.route("**/api/starter-controls", (route) => {
    reads += 1;
    return route.fulfill({ json: library(reads === 1 ? isoUpdates : []) });
  });
  const writes: { url: string; body: Record<string, unknown> }[] = [];
  await page.route("**/api/starter-controls/controls/*/library-update", (route) => {
    const body = route.request().postDataJSON() as Record<string, unknown>;
    writes.push({ url: route.request().url(), body });
    const controlId = route.request().url().split("/").at(-2);
    return route.fulfill({ status: 201, json: { access: operator, controlId, revision: Number(body.expectedRevision) + 1, libraryVersion: 1 } });
  });
  await page.goto("/?view=frameworks");
  await expect(availableFrameworks(page)).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Add starter controls" }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(drawer.getByText("2 controls already in this workspace can be mapped to ISO/IEC 27001.")).toBeVisible();
  await drawer.getByRole("button", { name: "Review mappings" }).click();
  await expect(drawer.getByText("2 of 2 selected")).toBeVisible();
  await expect(drawer.getByText("ISO/IEC 27001: A.5.19, A.5.20")).toBeVisible();
  await drawer.getByRole("button", { name: "Add mappings" }).click();

  await expect(page.getByText("Mappings added to 2 controls.").first()).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Review mappings" })).toBeHidden();
  await expect(drawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
  expect(reads).toBe(2);
  expect(writes.map((write) => write.url.replace(/^.*\/controls\//, ""))).toEqual(["41/library-update", "42/library-update"]);
  expect(writes.map((write) => write.body)).toMatchObject([
    {
      workspaceId: operator.workspaceId, memberId: operator.memberId, expectedRevision: 1, libraryVersion: 1, fields: [],
      requirements: isoUpdates[0]!.requirements,
    },
    { expectedRevision: 3, fields: [], requirements: isoUpdates[1]!.requirements },
  ]);
});

test("reloads the starter set and starts a new request when the selection is out of date", async ({ page }) => {
  await mockWorkspace(page);
  let reads = 0;
  await page.route("**/api/starter-controls", (route) => {
    reads += 1;
    return route.fulfill({ json: library() });
  });
  const requestIds: string[] = [];
  await page.route("**/api/starter-controls/adoptions", (route) => {
    const body = route.request().postDataJSON() as { requestId: string; entryIds: string[] };
    requestIds.push(body.requestId);
    if (requestIds.length === 1) return route.fulfill({ status: 409, json: { error: "library_changed" } });
    return route.fulfill({ status: 201, json: { access: operator, adoption: adoption(body.entryIds) } });
  });
  await page.goto("/?view=frameworks");
  await expect(availableFrameworks(page)).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Add starter controls" }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 5 controls" }).click();
  await expect(drawer.getByRole("alert")).toContainText("Nothing was created");
  await expect(drawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
  await expect.poll(() => reads).toBe(2);
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Continue" }).click();
  await drawer.getByRole("button", { name: "Create 5 controls" }).click();
  await expect(drawer.getByText("5 controls created")).toBeVisible();
  expect(requestIds).toHaveLength(2);
  expect(requestIds[1]).not.toBe(requestIds[0]);
});

function adoptedSoc2Library(overrideEntries?: Entry[], allActive = false): Library {
  const allAdopted = overrideEntries ?? entries.map((item) => ({ ...item, status: "adopted" as const, controlId: item.controlId ?? "41" }));
  return {
    access: operator,
    version: 1,
    name: "Open Compliance starter controls",
    note: "Written by the Open Compliance project.",
    packs: [
      { framework: soc2.framework, edition: soc2.edition, name: soc2.name, active: true },
      { framework: iso.framework, edition: iso.edition, name: iso.name, active: allActive },
    ],
    entries: allAdopted,
    mappingUpdates: [],
  };
}

test("Step 2 with no remaining starter controls hides selection controls, never enables Create 0 controls, and offers Choose frameworks or Close", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
  let allActive = false;
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: adoptedSoc2Library(undefined, allActive) }));
  const writes: unknown[] = [];
  await page.route("**/api/starter-controls/adoptions", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ status: 400, json: { error: "empty_selection" } });
  });

  // Unchosen frameworks remain: ?starter=owner redirects to Step 2 with Choose frameworks as the main action.
  await page.goto("/controls?starter=owner");
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  const closeButton = drawer.getByRole("button", { name: "Close", exact: true }).filter({ hasText: "Close" });
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("heading", { name: "Nothing left to add" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: /^Create 0 controls/ })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Select all", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Clear", exact: true })).toHaveCount(0);
  await expect(drawer.getByText(/\d+ of \d+ selected/)).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Continue", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Back", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Cancel", exact: true })).toHaveCount(0);
  await expect(closeButton).toBeEnabled();
  await expect(drawer.getByRole("button", { name: "Choose frameworks", exact: true })).toBeEnabled();
  expect(writes).toHaveLength(0);

  await drawer.getByRole("button", { name: "Choose frameworks", exact: true }).click();
  await expect(drawer.getByRole("group", { name: "Frameworks" })).toBeVisible();

  // Every framework is already chosen: ?starter=controls shows Close as the only footer action.
  allActive = true;
  await page.goto("/controls?starter=controls");
  await expect(drawer).toBeVisible();
  await expect(drawer.getByRole("heading", { name: "Nothing left to add" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Select all", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Clear", exact: true })).toHaveCount(0);
  await expect(drawer.getByText(/\d+ of \d+ selected/)).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Continue", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Choose frameworks", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Back", exact: true })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Cancel", exact: true })).toHaveCount(0);
  await closeButton.click();
  await expect(drawer).toBeHidden();
  await expect(page.getByRole("alertdialog", { name: "Discard changes?" })).toHaveCount(0);
  expect(writes).toHaveLength(0);
});

test("opening ?starter=owner when offered controls are all previously not adopted lands on Controls and stays there while selecting", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
  const skippedEntries = entries.slice(0, 2).map((item) => ({ ...item, status: "not_adopted" as const, controlId: null }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: adoptedSoc2Library(skippedEntries) }));

  await page.goto("/controls?starter=owner");
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(drawer.getByText("0 of 2 selected")).toBeVisible();
  await expect(drawer.getByRole("button", { name: /^Create 0 controls/ })).toHaveCount(0);
  await expect(drawer.getByRole("button", { name: "Select all", exact: true })).toBeEnabled();
  await expect(drawer.getByRole("button", { name: "Clear", exact: true })).toBeDisabled();
  await expect(drawer.getByRole("button", { name: "Continue", exact: true })).toBeDisabled();

  await drawer.getByRole("checkbox", { name: "Independent approval of production changes" }).check();
  await expect(drawer.getByText("1 of 2 selected")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Clear", exact: true })).toBeEnabled();
  await expect(drawer.getByRole("button", { name: "Continue", exact: true })).toBeEnabled();

  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(drawer.getByRole("button", { name: "Create 1 control", exact: true })).toBeEnabled();
});

test("refreshing a stale library on ?starter=owner to only not-adopted controls persists Step 2 so checking a control does not jump ahead", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
  const availableEntries = entries.slice(0, 2).map((item) => ({ ...item, status: "available" as const, controlId: null }));
  const skippedEntries = entries.slice(0, 2).map((item) => ({ ...item, status: "not_adopted" as const, controlId: null }));
  let reads = 0;
  await page.route("**/api/starter-controls", (route) => {
    reads += 1;
    return route.fulfill({ json: adoptedSoc2Library(reads === 1 ? availableEntries : skippedEntries) });
  });

  await page.goto("/controls?starter=owner");
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(drawer.getByRole("button", { name: "Create 2 controls", exact: true })).toBeEnabled();
  expect(reads).toBe(1);

  await page.evaluate(() => window.dispatchEvent(new Event("visibilitychange")));
  await expect.poll(() => reads).toBe(2);
  await expect(drawer.getByText("0 of 2 selected")).toBeVisible();
  await expect(drawer.getByRole("button", { name: "Continue", exact: true })).toBeDisabled();

  await drawer.getByRole("checkbox", { name: "Independent approval of production changes" }).check();
  await expect(drawer.getByText("1 of 2 selected")).toBeVisible();
  await expect(drawer.getByRole("checkbox", { name: "Periodic access review" })).not.toBeChecked();
  await expect(drawer.getByRole("button", { name: "Continue", exact: true })).toBeEnabled();
  await expect(drawer.getByRole("button", { name: /^Create / })).toHaveCount(0);

  await drawer.getByRole("button", { name: "Continue", exact: true }).click();
  await expect(drawer.getByRole("button", { name: "Create 1 control", exact: true })).toBeEnabled();
});

test("control list import reports 1 problem in singular form and clears the attached file when switching CSV and JSON formats", async ({ page }) => {
  await mockWorkspace(page);
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [], nextBefore: null } }));
  const imports: Record<string, unknown>[] = [];
  await page.route("**/api/starter-controls/imports", (route) => {
    imports.push(route.request().postDataJSON() as Record<string, unknown>);
    return route.fulfill({
      status: 422,
      json: {
        error: "invalid_control_list",
        problems: [{ code: "invalid_review_interval", line: 2, identifier: "fortnightly" }],
      },
    });
  });

  await page.goto("/controls");
  await pageHeader(page).getByRole("button", { name: /control register actions/i }).click();
  await page.getByRole("menuitem", { name: "Import controls", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Import controls" });

  await drawer.locator('input[type="file"]').setInputFiles({
    name: "bad-controls.csv",
    mimeType: "text/csv",
    buffer: Buffer.from("title,objective,scope,review_interval,requirements\nBackups,Back up data,Production,fortnightly,CC7.5\n"),
  });
  await expect(drawer.getByRole("button", { name: "Import controls", exact: true })).toBeEnabled();
  await drawer.getByRole("button", { name: "Import controls", exact: true }).click();

  const alert = drawer.getByRole("alert");
  await expect(alert).toContainText(/\b1 problem\b/);
  await expect(alert).not.toContainText(/\b1 problems\b/);
  const problems = drawer.getByRole("list", { name: "Problems" });
  await expect(problems.getByRole("listitem")).toHaveCount(1);
  await expect(problems.getByText("Line 2 · fortnightly")).toBeVisible();
  expect(imports).toHaveLength(1);

  await drawer.getByRole("radio", { name: "JSON", exact: true }).click();
  await expect(drawer.getByRole("alert")).toHaveCount(0);
  await expect(drawer.getByText("bad-controls.csv")).toHaveCount(0);
  expect(await drawer.locator('input[type="file"]').evaluate((input: HTMLInputElement) => input.files?.length ?? 0)).toBe(0);
  await expect(drawer.getByRole("button", { name: "Import controls", exact: true })).toBeDisabled();

  await drawer.locator('input[type="file"]').setInputFiles({
    name: "controls.json",
    mimeType: "application/json",
    buffer: Buffer.from('{"formatVersion":1,"controls":[]}'),
  });
  await expect(drawer.getByRole("button", { name: "Import controls", exact: true })).toBeEnabled();

  await drawer.getByRole("radio", { name: "CSV", exact: true }).click();
  await expect(drawer.getByText("controls.json")).toHaveCount(0);
  expect(await drawer.locator('input[type="file"]').evaluate((input: HTMLInputElement) => input.files?.length ?? 0)).toBe(0);
  await expect(drawer.getByRole("button", { name: "Import controls", exact: true })).toBeDisabled();
  expect(imports).toHaveLength(1);
});

const complianceManager: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["compliance_manager"],
  capabilities: [
    { capability: "program_management", reach: "workspace" },
    { capability: "contribution", reach: "workspace" },
    { capability: "approval", reach: "workspace" },
  ],
};

const controlOwnerOnly: WorkspaceAccess = {
  workspaceId: "northwind",
  memberId: "priya-shah",
  role: "operator",
  presets: ["control_owner"],
  capabilities: [{ capability: "contribution", reach: "own_controls" }],
};

const priya = person("priya-shah", "Priya Shah");

const existingControl: Control = {
  id: "12",
  title: "Incident response logging",
  objective: "Security incidents are logged and tracked through closure.",
  scope: "Production services",
  ownerMemberId: priya.id,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-03-09",
  reviewDueOn: "2027-03-09",
  reviewState: "upcoming",
  freshness: { state: "never_provided", date: null },
  evidenceCadence: "event_driven",
  createdByMemberId: priya.id,
  createdAt: "2026-06-01T09:00:00Z",
  revision: 1,
  revisedByMemberId: priya.id,
  revisedBy: priya,
  revisedAt: "2026-11-01T09:00:00Z",
};

const importedControl: Control = {
  ...existingControl,
  id: "99",
  title: "Backups and restore tests",
  objective: "Production data is backed up and restores are tested.",
  scope: "Production",
  evidenceCadence: "periodic_manual",
};

const jsonControlList = JSON.stringify({
  formatVersion: 1,
  controls: [
    {
      title: importedControl.title,
      objective: importedControl.objective,
      scope: importedControl.scope,
      reviewInterval: "quarterly",
      requirements: ["CC7.5"],
    },
  ],
});

async function mockControlsRegisterSession(
  page: Page,
  access: WorkspaceAccess,
  controls: Control[],
  onStarterRead: () => { status: number; json: unknown },
) {
  await page.route("**/api/session", (route) => route.fulfill({ json: access }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/workspace/members?*", (route) =>
    route.fulfill({ json: memberPage(access, [[priya.id, priya.displayName]]) }));
  await page.route("**/api/starter-controls", (route) => route.fulfill(onStarterRead()));
  await page.route(/\/api\/controls(?:\?|$)/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    return route.fulfill({ json: { access, controls, nextBefore: null, hasMore: false, owners: [priya] } });
  });
}

test("imports a JSON control list from a populated Controls register without reading the starter library and gates starter actions on program management", async ({ page }) => {
  const controls = [existingControl];
  const postedImports: Record<string, unknown>[] = [];
  let starterReads = 0;

  await mockControlsRegisterSession(page, complianceManager, controls, () => {
    starterReads += 1;
    return { status: 200, json: { ...library(), access: complianceManager } };
  });
  await page.route("**/api/starter-controls/imports", (route) => {
    postedImports.push(route.request().postDataJSON() as Record<string, unknown>);
    controls.push(importedControl);
    return route.fulfill({
      status: 201,
      json: {
        access: complianceManager,
        adoption: {
          id: "9",
          libraryVersion: 1,
          ownerMemberId: priya.id,
          recordedByMemberId: priya.id,
          recordedAt,
          created: [{ entryId: "imported-1", controlId: importedControl.id, title: importedControl.title }],
          notAdopted: [],
        },
      },
    });
  });

  await page.goto("/controls");
  await expect(page.getByRole("link", { name: existingControl.title })).toBeVisible();

  const header = pageHeader(page);
  const menuButton = header.getByRole("button", { name: /control register actions/i });
  const drawer = page.getByRole("dialog", { name: "Import controls" });

  // Opening and cancelling Import controls must never fetch /api/starter-controls, even while exiting.
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Import controls", exact: true }).click();
  await expect(drawer).toBeVisible();
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(drawer).toBeHidden();
  expect(starterReads).toBe(0);

  // Import a JSON list directly from the populated Controls register without fetching /api/starter-controls.
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Import controls", exact: true }).click();
  await expect(drawer).toBeVisible();

  await drawer.getByRole("radio", { name: "JSON", exact: true }).click();
  await drawer.locator('input[type="file"]').setInputFiles({
    name: "controls.json",
    mimeType: "application/json",
    buffer: Buffer.from(jsonControlList),
  });
  await drawer.getByRole("button", { name: "Import controls", exact: true }).click();

  await expect(drawer).toBeHidden();
  await expect.poll(() => postedImports.length).toBe(1);
  expect(postedImports[0]).toMatchObject({ format: "json", content: jsonControlList, ownerMemberId: priya.id });
  await expect(page.getByRole("link", { name: importedControl.title })).toBeVisible();
  expect(starterReads).toBe(0);

  // Starter set remains reachable from the populated Controls header menu too.
  const starterDrawer = page.getByRole("dialog", { name: "Add starter controls" });
  await menuButton.click();
  await page.getByRole("menuitem", { name: "Add starter controls", exact: true }).click();
  await expect(starterDrawer).toBeVisible();
  await expect(starterDrawer.getByRole("group", { name: "Frameworks" })).toBeVisible();
  expect(starterReads).toBe(1);
  await starterDrawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(starterDrawer).toBeHidden();

  // Security boundary: an operator without program management sees no starter/import menu and ?starter= opens no drawer and fetches nothing.
  await page.unrouteAll();
  let controlOwnerStarterReads = 0;
  await mockControlsRegisterSession(page, controlOwnerOnly, controls, () => {
    controlOwnerStarterReads += 1;
    return { status: 403, json: { error: "forbidden" } };
  });
  await page.goto("/controls?starter=frameworks");
  await expect(page.getByRole("link", { name: existingControl.title })).toBeVisible();
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  await expect(header.getByRole("button", { name: /control register actions/i })).toHaveCount(0);
  await expect(starterDrawer).toHaveCount(0);
  await expect(drawer).toHaveCount(0);
  expect(controlOwnerStarterReads).toBe(0);
});

test("the wide starter drawer stops growing with the window at the wide-panel cap", async ({ page }) => {
  await mockWorkspace(page);
  await page.setViewportSize({ width: 2560, height: 1000 });
  await page.goto("/?view=frameworks");
  await expect(availableFrameworks(page)).toBeVisible();
  await pageHeader(page).getByRole("button", { name: "Add starter controls" }).click();
  const drawer = page.getByRole("dialog", { name: "Add starter controls" });
  await expect(drawer).toBeVisible();
  expect((await drawer.boundingBox())?.width).toBeCloseTo(await widePanelCap(page), 0);
});
