import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import type { Control } from "../src/controls/transport";
import type { components } from "../src/generated/schema";
import { person } from "./support/people";
import { emptyReadiness, mockReadiness } from "./support/readiness";
import { notifications } from "./support/toast";

type ControlRequirement = components["schemas"]["ControlRequirement"];
type PackSummary = components["schemas"]["PackSummary"];
type Requirement = components["schemas"]["Requirement"];
type PolicySummary = components["schemas"]["PolicySummary"];
type PolicyControlLink = components["schemas"]["PolicyControlLink"];

const operator: WorkspaceAccess = {
  workspaceId: "mappings-fixture",
  memberId: "priya-shah",
  role: "operator",
};
const priya = person(operator.memberId, "Priya Shah");

const control: Control = {
  id: "12",
  title: "Independent approval of production changes",
  objective: "Every production change is approved by someone other than its author.",
  scope: "Production repositories",
  ownerMemberId: operator.memberId,
  ownerActive: true,
  owner: priya,
  applicability: "applicable",
  applicabilityRationale: null,
  nextReviewOn: "2027-02-01",
  createdAt: "2026-12-01T09:00:00Z",
  createdByMemberId: operator.memberId,
  revision: 2,
  revisedAt: "2026-12-01T12:00:00Z",
  revisedByMemberId: operator.memberId,
};

function makePack(fields: Partial<PackSummary> & Pick<PackSummary, "framework" | "edition" | "name" | "active">): PackSummary {
  return {
    origin: "shipped",
    sourceNote: "Official requirement identifiers.",
    licenceNote: "Titles paraphrased.",
    requirementCount: 2,
    mappedRequirementCount: 0,
    activation: fields.active
      ? { active: true, recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T09:00:00Z" }
      : null,
    recorded: fields.active
      ? { recordedByMemberId: operator.memberId, recordedAt: "2026-12-01T09:00:00Z" }
      : null,
    ...fields,
  };
}

function makeRequirement(
  identifier: string,
  title: string,
  mapped: boolean,
  parent: string | null = "CC",
): Requirement {
  return {
    identifier,
    title,
    parent,
    description: null,
    state: mapped ? "mapped" : "no_control",
    readiness: mapped ? "met" : "not_met",
    controls: mapped
      ? [{
        controlId: control.id,
        title: control.title,
        ownerMemberId: operator.memberId,
        applicability: "applicable",
        controlRevision: control.revision,
        mappedByMemberId: operator.memberId,
        mappedAt: "2026-12-02T10:00:00Z",
        owner: priya,
      }]
      : [],
    notAdopted: [],
    policies: [],
  };
}

function makeSection(identifier: string, title: string): Requirement {
  return {
    identifier,
    title,
    parent: null,
    description: null,
    state: "section",
    controls: [],
    notAdopted: [],
    policies: [],
  };
}

async function mockControlShell(page: Page) {
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/members*", (route) =>
    route.fulfill({ json: { access: operator, members: [], nextBefore: null } }));
  await page.route(/\/api\/controls(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, controls: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) =>
    route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-items*", (route) =>
    route.fulfill({ json: { access: operator, items: [], nextAfter: null } }));
  await page.route("**/api/controls/12/evidence-items/library-changes*", (route) =>
    route.fulfill({ json: { access: operator, version: 1, changes: [] } }));
  await page.route("**/api/controls/12/evidence-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/evidence-requests*", (route) =>
    route.fulfill({ json: { access: operator, requests: [], nextBefore: null } }));
  await page.route("**/api/controls/12/manual-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], nextBefore: null } }));
  await page.route("**/api/controls/12/document-pins*", (route) =>
    route.fulfill({ json: { access: operator, pins: [], nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-evidence*", (route) =>
    route.fulfill({ json: { access: operator, evidence: [], configuredAccountId: null, nextBefore: null } }));
  await page.route("**/api/controls/12/prowler-findings*", (route) =>
    route.fulfill({
      json: {
        access: operator,
        controlId: control.id,
        catalogRuleIds: [],
        summary: {
          passingCount: 0, failingCount: 0, exceptedCount: 0,
          insufficientEvidenceCount: 0, notAssessedCount: 0, hasPassingEvidence: false,
        },
        scopeAssessments: [],
        findings: [],
        nextAfter: null,
      },
    }));
  await page.route("**/api/controls/12/framework-references*", (route) =>
    route.fulfill({ json: { access: operator, references: [], nextBefore: null } }));
  await page.route("**/api/framework-packs/controls/12/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements: [], nextBefore: null } }));
  await page.route("**/api/controls/12/policies*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/12/scope-links*", (route) =>
    route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
}

test("maps and unmaps active framework requirements from the Mappings tab and readiness follows", async ({ page }) => {
  await mockControlShell(page);

  const mappedIds = new Set<string>(["CC8.1"]);
  const mapCalls: Array<Record<string, unknown>> = [];
  const unmapCalls: string[] = [];

  const soc2Readiness = (): ReturnType<typeof emptyReadiness> => {
    const met = mappedIds.size;
    return {
      ...emptyReadiness(),
      figure: {
        met,
        applicable: 2,
        percent: Math.round((met / 2) * 100),
        dueSoon: 0,
        notMet: 2 - met,
        notApplicable: 0,
      },
      requirements: [
        { identifier: "CC8.1", title: "Authorising and testing changes", state: mappedIds.has("CC8.1") ? "met" : "not_met" },
        { identifier: "CC6.1", title: "Logical access security", state: mappedIds.has("CC6.1") ? "met" : "not_met" },
      ],
    };
  };

  const soc2Pack = (): PackSummary => makePack({
    framework: "aicpa-soc2-security",
    edition: "2017",
    name: "SOC 2 Security (Common Criteria)",
    active: true,
    mappedRequirementCount: mappedIds.size,
    readiness: soc2Readiness().figure,
  });
  const inactivePack = makePack({
    framework: "eu-gdpr",
    edition: "2016-679",
    name: "GDPR",
    active: false,
  });

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Pack(), inactivePack], nextBefore: null } }));

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/requirements(?:\?|$)/, (route) => {
    const requirements: Requirement[] = [
      makeSection("CC", "Common Criteria"),
      makeRequirement("CC8.1", "Authorising and testing changes", mappedIds.has("CC8.1")),
      makeRequirement("CC6.1", "Logical access security", mappedIds.has("CC6.1")),
    ];
    return route.fulfill({
      json: {
        access: operator,
        pack: soc2Pack(),
        counts: { mapped: mappedIds.size, noControl: 2 - mappedIds.size },
        requirements,
        unmappedCitations: [],
      },
    });
  });

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/requirements\/[^/]+\/control-tests(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, tests: [] } }));
  await page.route(/\/api\/connector-coverage(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, providers: [] } }));

  const readinessReads = await mockReadiness(page, operator, () => soc2Readiness());

  await page.route(/\/api\/framework-packs\/controls\/12\/requirements(?:\?|$)/, (route) => {
    const rows: ControlRequirement[] = [];
    if (mappedIds.has("CC8.1")) {
      rows.push({
        origin: "shipped",
        framework: "aicpa-soc2-security",
        edition: "2017",
        packName: "SOC 2 Security (Common Criteria)",
        packActive: true,
        legacyFramework: "soc2",
        requirementIdentifier: "CC8.1",
        requirementTitle: "Authorising and testing changes",
        controlRevision: control.revision,
        mappedByMemberId: operator.memberId,
        mappedAt: "2026-12-02T10:00:00Z",
      });
    }
    if (mappedIds.has("CC6.1")) {
      rows.push({
        origin: "shipped",
        framework: "aicpa-soc2-security",
        edition: "2017",
        packName: "SOC 2 Security (Common Criteria)",
        packActive: true,
        legacyFramework: "soc2",
        requirementIdentifier: "CC6.1",
        requirementTitle: "Logical access security",
        controlRevision: control.revision,
        mappedByMemberId: operator.memberId,
        mappedAt: "2026-12-03T10:00:00Z",
      });
    }
    return route.fulfill({ json: { access: operator, requirements: rows, nextBefore: null } });
  });

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/mappings$/, (route) => {
    const body = route.request().postDataJSON() as { requirementIdentifier: string; controlId: string };
    mapCalls.push(body);
    mappedIds.add(body.requirementIdentifier);
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        mapping: {
          id: "70",
          requirementIdentifier: body.requirementIdentifier,
          controlId: body.controlId,
          controlRevision: control.revision,
          mappedByMemberId: operator.memberId,
          mappedAt: "2026-12-03T10:00:00Z",
        },
      },
    });
  });

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/mappings\/[^/]+\/12$/, (route) => {
    expect(route.request().method()).toBe("DELETE");
    const identifier = decodeURIComponent(
      new URL(route.request().url()).pathname.split("/").at(-2) ?? "",
    );
    unmapCalls.push(identifier);
    mappedIds.delete(identifier);
    return route.fulfill({
      status: 200,
      json: {
        access: operator,
        mapping: {
          id: "70",
          requirementIdentifier: identifier,
          controlId: control.id,
          controlRevision: control.revision,
          mappedByMemberId: operator.memberId,
          mappedAt: "2026-12-03T10:00:00Z",
        },
      },
    });
  });

  // Start on Frameworks to prime the in-memory QueryClient readiness cache at 50%, then navigate
  // in-app so every subsequent readiness check exercises cache invalidation in the same QueryClient.
  await page.goto("/frameworks?pack=shipped%2Faicpa-soc2-security%2F2017&requirement=CC8.1");
  await expect(page.getByText("50%")).toBeVisible();
  const initialReadinessReads = readinessReads.length;

  await page.getByRole("link", { name: control.title, exact: true }).click();
  await page.getByRole("dialog", { name: control.title, exact: true })
    .getByRole("link", { name: "Open full record", exact: true })
    .click();
  await page.getByRole("tab", { name: "Mappings", exact: true }).click();

  const section = page.getByRole("region", { name: "Framework requirements", exact: true });
  const mappedList = section.getByRole("group", { name: "Mapped framework requirements", exact: true });
  await expect(mappedList.getByRole("listitem")).toHaveCount(1);
  await expect(mappedList).toContainText("CC8.1");

  // Open the requirement picker drawer; only active frameworks are offered, not inactive GDPR.
  await section.getByRole("button", { name: "Add mapping", exact: true }).click();
  await page.getByRole("menuitem", { name: "Map requirement", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Map requirement", exact: true });
  await drawer.getByRole("combobox", { name: /^Framework/ }).click();
  await expect(page.getByRole("option", { name: /SOC 2/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /GDPR/ })).toHaveCount(0);
  await page.keyboard.press("Escape");

  // Sections and already-mapped requirements are excluded; unmapped CC6.1 can be chosen.
  const picker = drawer.getByRole("table", { name: "Requirements", exact: true });
  await expect(picker.getByRole("checkbox", { name: /CC8\.1/ })).toHaveCount(0);
  await picker.getByRole("checkbox", { name: /CC6\.1/ }).check();
  await drawer.getByRole("button", { name: "Map requirement", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  expect(mapCalls).toHaveLength(1);
  expect(mapCalls[0]).toMatchObject({ requirementIdentifier: "CC6.1", controlId: "12" });
  await expect(mappedList.getByRole("listitem")).toHaveCount(2);
  await expect(mappedList).toContainText("CC6.1");

  // Navigate in-app back to Frameworks via the requirement peek: cached readiness refreshes to 100%.
  await mappedList.getByRole("link", { name: /CC6\.1/ }).click();
  await page.getByRole("dialog", { name: "CC6.1", exact: true }).getByRole("link", { name: "Open in framework", exact: true }).click();
  await expect(page.getByText("100%")).toBeVisible();
  expect(readinessReads.length).toBeGreaterThan(initialReadinessReads);

  // Return in-app to the control, unmap CC6.1, and click Undo in the toast to restore it cleanly.
  await page.getByRole("link", { name: control.title, exact: true }).click();
  await page.getByRole("dialog", { name: control.title, exact: true })
    .getByRole("link", { name: "Open full record", exact: true })
    .click();
  await page.getByRole("tab", { name: "Mappings", exact: true }).click();
  const cc61Row = mappedList.getByRole("listitem").filter({ hasText: "CC6.1" });
  await cc61Row.getByRole("button", { name: "Unmap CC6.1", exact: true }).click();
  await expect(mappedList.getByRole("listitem")).toHaveCount(1);
  expect(unmapCalls).toEqual(["CC6.1"]);

  await notifications(page).getByRole("button", { name: "Undo", exact: true }).click();
  await expect(mappedList.getByRole("listitem")).toHaveCount(2);
  await expect(mappedList).toContainText("CC6.1");
  expect(mapCalls).toHaveLength(2);
  expect(mapCalls[1]).toMatchObject({ requirementIdentifier: "CC6.1", controlId: "12" });

  // Readiness stays 100% in-app after Undo.
  await mappedList.getByRole("link", { name: /CC6\.1/ }).click();
  await page.getByRole("dialog", { name: "CC6.1", exact: true }).getByRole("link", { name: "Open in framework", exact: true }).click();
  await expect(page.getByText("100%")).toBeVisible();

  // Unmap CC6.1 again without Undo and follow CC8.1 in-app to confirm readiness drops back to 50%.
  await page.getByRole("link", { name: control.title, exact: true }).click();
  await page.getByRole("dialog", { name: control.title, exact: true })
    .getByRole("link", { name: "Open full record", exact: true })
    .click();
  await page.getByRole("tab", { name: "Mappings", exact: true }).click();
  await mappedList.getByRole("listitem").filter({ hasText: "CC6.1" })
    .getByRole("button", { name: "Unmap CC6.1", exact: true }).click();
  await expect(mappedList.getByRole("listitem")).toHaveCount(1);
  expect(unmapCalls).toEqual(["CC6.1", "CC6.1"]);

  await mappedList.getByRole("link", { name: /CC8\.1/ }).click();
  await page.getByRole("dialog", { name: "CC8.1", exact: true }).getByRole("link", { name: "Open in framework", exact: true }).click();
  await expect(page.getByText("50%")).toBeVisible();
});

test("reconciles 404 on unmap, syncs partial multi-mapping failures, and hides already-mapped rows while loading", async ({ page }) => {
  await mockControlShell(page);

  const mappedIds = new Set<string>(["CC8.1"]);
  let releaseInitialMappings!: () => void;
  const holdInitialMappings = new Promise<void>((resolve) => { releaseInitialMappings = resolve; });
  let mappingReadCount = 0;

  const soc2Pack = (): PackSummary => makePack({
    framework: "aicpa-soc2-security",
    edition: "2017",
    name: "SOC 2 Security (Common Criteria)",
    active: true,
    requirementCount: 3,
    mappedRequirementCount: mappedIds.size,
  });

  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs: [soc2Pack()], nextBefore: null } }));

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/requirements(?:\?|$)/, (route) =>
    route.fulfill({
      json: {
        access: operator,
        pack: soc2Pack(),
        counts: { mapped: mappedIds.size, noControl: 3 - mappedIds.size },
        requirements: [
          makeSection("CC", "Common Criteria"),
          makeRequirement("CC8.1", "Authorising and testing changes", mappedIds.has("CC8.1")),
          makeRequirement("CC6.1", "Logical access security", mappedIds.has("CC6.1")),
          makeRequirement("CC6.2", "New user registration", mappedIds.has("CC6.2")),
        ],
        unmappedCitations: [],
      },
    }));

  await mockReadiness(page, operator);

  await page.route(/\/api\/framework-packs\/controls\/12\/requirements(?:\?|$)/, async (route) => {
    mappingReadCount += 1;
    if (mappingReadCount === 1) await holdInitialMappings;
    const rows: ControlRequirement[] = [...mappedIds].map((identifier) => ({
      origin: "shipped",
      framework: "aicpa-soc2-security",
      edition: "2017",
      packName: "SOC 2 Security (Common Criteria)",
      packActive: true,
      legacyFramework: "soc2",
      requirementIdentifier: identifier,
      requirementTitle: identifier === "CC8.1"
        ? "Authorising and testing changes"
        : identifier === "CC6.1"
          ? "Logical access security"
          : "New user registration",
      controlRevision: control.revision,
      mappedByMemberId: operator.memberId,
      mappedAt: "2026-12-02T10:00:00Z",
    }));
    return route.fulfill({ json: { access: operator, requirements: rows, nextBefore: null } });
  });

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/mappings$/, (route) => {
    const body = route.request().postDataJSON() as { requirementIdentifier: string; controlId: string };
    if (body.requirementIdentifier === "CC6.2") {
      return route.fulfill({ status: 500, json: { error: "unavailable" } });
    }
    mappedIds.add(body.requirementIdentifier);
    return route.fulfill({
      status: 201,
      json: {
        access: operator,
        mapping: {
          id: "71",
          requirementIdentifier: body.requirementIdentifier,
          controlId: body.controlId,
          controlRevision: control.revision,
          mappedByMemberId: operator.memberId,
          mappedAt: "2026-12-03T10:00:00Z",
        },
      },
    });
  });

  await page.route(/\/api\/framework-packs\/shipped\/aicpa-soc2-security\/2017\/mappings\/[^/]+\/12$/, (route) => {
    const identifier = decodeURIComponent(
      new URL(route.request().url()).pathname.split("/").at(-2) ?? "",
    );
    // Simulate a mapping that was already removed concurrently before this DELETE arrived.
    mappedIds.delete(identifier);
    return route.fulfill({ status: 404, json: { error: "not_found" } });
  });

  await page.goto("/controls/12?tab=mappings");

  const section = page.getByRole("region", { name: "Framework requirements", exact: true });

  // Open the picker before controls/12/requirements has finished loading: CC8.1 is still excluded.
  await section.getByRole("button", { name: "Add mapping", exact: true }).click();
  await page.getByRole("menuitem", { name: "Map requirement", exact: true }).click();
  const drawer = page.getByRole("dialog", { name: "Map requirement", exact: true });
  const picker = drawer.getByRole("table", { name: "Requirements", exact: true });
  await expect(picker.getByRole("checkbox", { name: /CC6\.1/ })).toBeVisible();
  await expect(picker.getByRole("checkbox", { name: /CC8\.1/ })).toHaveCount(0);

  releaseInitialMappings();

  // Select two requirements; CC6.1 succeeds and CC6.2 fails.
  await picker.getByRole("checkbox", { name: /CC6\.1/ }).check();
  await picker.getByRole("checkbox", { name: /CC6\.2/ }).check();
  await drawer.getByRole("button", { name: "Map 2 requirements", exact: true }).click();

  await expect(drawer.getByRole("alert").filter({ hasText: /1.*mapped.*1.*remain/i })).toBeVisible();
  await expect(picker.getByRole("checkbox", { name: /CC6\.1/ })).toHaveCount(0);
  await expect(picker.getByRole("checkbox", { name: /CC6\.2/ })).toBeChecked();

  // Closing the drawer after a partial failure still shows CC6.1 synced on the Mappings tab.
  await drawer.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Discard changes", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  const mappedList = section.getByRole("group", { name: "Mapped framework requirements", exact: true });
  await expect(mappedList.getByRole("listitem")).toHaveCount(2);
  await expect(mappedList).toContainText("CC6.1");

  // Unmapping CC6.1 when the server returns 404 reconciles the list without unloading the control.
  await mappedList.getByRole("listitem").filter({ hasText: "CC6.1" })
    .getByRole("button", { name: "Unmap CC6.1", exact: true }).click();
  await expect(page.getByRole("heading", { level: 1, name: control.title, exact: true })).toBeVisible();
  await expect(mappedList.getByRole("listitem")).toHaveCount(1);
  await expect(mappedList).toContainText("CC8.1");
});

test("links and unlinks a policy in place through a drawer without leaving the control", async ({ page }) => {
  await mockControlShell(page);

  const activePolicy: PolicySummary = {
    id: "41",
    title: "Change management policy",
    currentRevision: 2,
    currentState: "in_force",
    latestPublishedRevision: 2,
    lastPublishedAt: "2026-11-15T09:00:00Z",
    createdAt: "2026-10-01T09:00:00Z",
    createdByMemberId: operator.memberId,
    createdBy: priya,
    ownerMemberId: operator.memberId,
    owner: priya,
    reviewIntervalMonths: 12,
    inForceRevision: 2,
    effectiveFrom: "2026-11-15",
    nextReviewOn: "2027-11-15",
    reviewDue: false,
    retiredAt: null,
  };
  const retiredPolicy: PolicySummary = {
    ...activePolicy,
    id: "42",
    title: "Retired deployment policy",
    currentState: "retired",
    retiredAt: "2026-11-20T09:00:00Z",
  };

  let links: PolicyControlLink[] = [];
  const linkWrites: Array<{ policyId: string; controlIds: string[] }> = [];
  const unlinkCalls: string[] = [];

  await page.route(/\/api\/controls\/12\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, links, nextBefore: null } }));

  await page.route(/\/api\/program\/policies(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, policies: [retiredPolicy, activePolicy], nextBefore: null } }));

  await page.route(/\/api\/program\/policies\/41\/controls$/, (route) => {
    const body = route.request().postDataJSON() as { controlIds: string[] };
    linkWrites.push({ policyId: "41", controlIds: body.controlIds });
    const created: PolicyControlLink = {
      id: "88",
      policy: {
        policyId: activePolicy.id,
        title: activePolicy.title,
        state: activePolicy.currentState,
        currentRevision: activePolicy.currentRevision,
        inForceRevision: activePolicy.inForceRevision,
        nextReviewOn: activePolicy.nextReviewOn,
        reviewDue: activePolicy.reviewDue,
      },
      controlId: control.id,
      controlTitle: control.title,
      policyRevision: 2,
      controlRevision: control.revision,
      linkedAt: "2026-12-03T10:00:00Z",
      linkedByMemberId: operator.memberId,
      linkedBy: priya,
      unlinkedAt: null,
      unlinkedByMemberId: null,
      unlinkedBy: null,
      requirements: [],
      current: true,
    };
    links = [created];
    return route.fulfill({ status: 201, json: { access: operator, links: [created] } });
  });

  await page.route(/\/api\/program\/policies\/41\/controls\/88\/unlink$/, (route) => {
    unlinkCalls.push("88");
    const ended: PolicyControlLink = {
      ...links[0]!,
      unlinkedAt: "2026-12-03T10:05:00Z",
      unlinkedByMemberId: operator.memberId,
      unlinkedBy: priya,
      current: false,
    };
    links = [ended];
    return route.fulfill({ status: 200, json: { access: operator, link: ended } });
  });

  await page.goto("/controls/12?tab=mappings");

  const section = page.getByRole("region", { name: "Policies", exact: true });

  await section.getByRole("button", { name: "Link policy", exact: true }).click();
  await expect(page).toHaveURL(/\/controls\/12\?tab=mappings$/);

  const drawer = page.getByRole("dialog", { name: "Link policy", exact: true });
  const table = drawer.getByRole("table", { name: "Policies", exact: true });
  await expect(table.getByRole("checkbox", { name: retiredPolicy.title })).toHaveCount(0);

  // A search that matches nothing puts one more announced line in place of the rows; clearing it brings the rows back.
  const announced = drawer.getByRole("status").filter({ hasText: /\S/ });
  const announcedWithRows = await announced.count();
  const search = drawer.getByRole("searchbox", { name: "Search policies" });
  await search.fill("zzqqxx");
  await search.press("Enter");
  await expect(table).toHaveCount(0);
  await expect(announced).toHaveCount(announcedWithRows + 1);
  await search.fill("");
  await search.press("Enter");
  await expect(table.getByRole("checkbox", { name: activePolicy.title })).toBeVisible();
  await expect(announced).toHaveCount(announcedWithRows);

  await table.getByRole("checkbox", { name: activePolicy.title }).check();
  await drawer.getByRole("button", { name: "Link policy", exact: true }).click();
  await expect(drawer).toHaveCount(0);

  // Remained on the control page; policy is linked and clickable.
  await expect(page).toHaveURL(/\/controls\/12\?tab=mappings$/);
  expect(linkWrites).toEqual([{ policyId: "41", controlIds: ["12"] }]);
  const linkedLink = section.getByRole("link", { name: activePolicy.title, exact: true });
  await expect(linkedLink).toBeVisible();
  await expect(linkedLink).toHaveAttribute("href", "/policies/41");

  // Unlink removes it cleanly without leaving the control.
  await section.getByRole("button", { name: `Unlink ${activePolicy.title}`, exact: true }).click();
  expect(unlinkCalls).toEqual(["88"]);
  await expect(section.getByRole("link", { name: activePolicy.title, exact: true })).toHaveCount(0);
});

test("historical mappings remain visible but only the current edition can be changed", async ({ page }) => {
  await mockControlShell(page);
  const packs = ["v1", "v2"].map((edition) => makePack({
    origin: "custom", framework: "sample", name: "Sample " + edition, edition, active: true, superseded: edition === "v1",
  }));
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) =>
    route.fulfill({ json: { access: operator, packs, nextBefore: null } }));
  const requirements = packs.map((pack) => ({
    origin: pack.origin, framework: pack.framework, edition: pack.edition, packName: pack.name, packActive: true,
    superseded: pack.superseded, legacyFramework: null, requirementIdentifier: "A." + pack.edition,
    requirementTitle: "Review " + pack.edition, controlRevision: control.revision,
    mappedByMemberId: operator.memberId, mappedAt: "2026-12-03T10:00:00Z",
  }));
  await page.route("**/api/framework-packs/controls/12/requirements*", (route) =>
    route.fulfill({ json: { access: operator, requirements, nextBefore: null } }));
  await page.goto("/controls/12?tab=mappings");
  await expect(page.getByText("Review v1", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Unmap A.v1" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Unmap A.v2" })).toBeVisible();
  await page.getByRole("button", { name: "Add mapping", exact: true }).click();
  await page.getByRole("menuitem", { name: "Map requirement", exact: true }).click();
  await page.getByRole("dialog").getByRole("combobox", { name: /^Framework/ }).click();
  await expect(page.getByRole("option", { name: /Sample v2/ })).toBeVisible();
  await expect(page.getByRole("option", { name: /Sample v1/ })).toHaveCount(0);
});
