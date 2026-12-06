import type { Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type { Control } from "../../src/controls/transport";
import type { components } from "../../src/generated/schema";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];
type Library = components["schemas"]["StarterLibrary"];
type Entry = components["schemas"]["OfferedEntry"];
type Adoption = components["schemas"]["Adoption"];
type ControlRequirement = components["schemas"]["ControlRequirement"];

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";

/** A session, and a plain failure for any call a view makes that the case does not mock. */
export async function mockSession(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 503, json: { error: "not_mocked" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
}

const iso: Pack = {
  origin: "shipped", framework: "iso-iec-27001", edition: "2022", name: "ISO/IEC 27001",
  sourceNote: "Identifiers only.", licenceNote: "Titles are paraphrased.", requirementCount: 100, mappedRequirementCount: 20, active: true,
  activation: { active: true, recordedByMemberId: operator.memberId, recordedAt },
  recorded: { recordedByMemberId: operator.memberId, recordedAt },
};
export const soc2: Pack = { ...iso, framework: "aicpa-soc2-security", edition: "2017", name: "SOC 2 Security", requirementCount: 33 };
const gdpr: Pack = { ...iso, framework: "eu-gdpr", edition: "2016-679", name: "GDPR", requirementCount: 43, active: false, activation: null, recorded: null };
export const custom: Pack = {
  ...iso, origin: "custom", framework: "northwind-vendor-security", edition: "2026", name: "Northwind vendor security standard",
  requirementCount: 12, mappedRequirementCount: 4,
};

/** The packs the workspace lists: three shipped ones, two of them active, and one custom pack. */
export async function mockPacks(page: Page, packs: Pack[] = [soc2, iso, gdpr, custom]) {
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, packs, nextBefore: null } }));
}

function requirement(identifier: string, title: string, parent: string | null, state: Requirement["state"]): Requirement {
  return { identifier, title, parent, description: null, state, controls: [], notAdopted: [], policies: [] };
}

/** ISO/IEC 27001's requirements, with `A.8.32` (change management) the one GitHub's change approval tests. */
export async function mockRequirements(page: Page, name = iso.name) {
  const requirements = [
    requirement("A.8", "Technological controls", null, "section"),
    requirement("A.8.5", "Secure authentication", "A.8", "no_control"),
    requirement("A.8.32", "Change management", "A.8", "no_control"),
  ];
  const view: Gaps = {
    access: operator, pack: { ...iso, name }, counts: { noControl: 2, mapped: 0 }, requirements, unmappedCitations: [],
  };
  await page.route("**/api/framework-packs/shipped/iso-iec-27001/2022/requirements", (route) => route.fulfill({ json: view }));
}

/** The starter library with the three shipped packs and two controls, and the adoption that creating them records. */
export async function mockStarterLibrary(page: Page) {
  const offered = (id: string, title: string): Entry => ({
    id, title, objective: `${title}.`, scope: "Every system in program scope.", evidenceType: "record", reviewInterval: "yearly",
    mappings: [{ framework: soc2.framework, edition: soc2.edition, requirements: ["CC6.2"] }], status: "available", controlId: null,
    evidence: { evidenceCadence: "event_driven" },
  });
  const entries = [offered("access-review", "Periodic access review"), offered("backups", "Backups and restore tests")];
  const library: Library = {
    access: operator, version: 1, name: "Open Compliance starter controls", note: "Written by the Open Compliance project.",
    packs: [soc2, iso, gdpr].map(({ framework, edition, name, active }) => ({ framework, edition, name, active })),
    entries, mappingUpdates: [],
  };
  const adoption: Adoption = {
    id: "3", libraryVersion: 1, ownerMemberId: operator.memberId, recordedByMemberId: operator.memberId, recordedAt,
    created: entries.map((entry, index) => ({ entryId: entry.id, controlId: String(50 + index), title: entry.title })), notAdopted: [],
  };
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, packs: [soc2, iso, gdpr], nextBefore: null },
  }));
  await page.route("**/api/starter-controls", (route) => route.fulfill({ json: library }));
  await page.route("**/api/starter-controls/adoptions", (route) => route.fulfill({ status: 201, json: { access: operator, adoption } }));
  await page.route("**/api/workspace/members?*", (route) => route.fulfill({
    json: { access: operator, memberIds: [operator.memberId], nextAfter: null, members: [{ memberId: operator.memberId, displayName: "Priya Shah" }] },
  }));
}

const control: Control = {
  id: "12", title: "Review production changes", objective: "Review changes before release.", scope: "Production",
  ownerMemberId: operator.memberId, ownerActive: true, applicability: "applicable", applicabilityRationale: null,
  nextReviewOn: "2027-02-01", createdAt: "2026-12-01T09:00:00Z", createdByMemberId: operator.memberId,
  revision: 2, revisedAt: "2026-12-01T12:00:00Z", revisedByMemberId: operator.memberId,
};
export const approvalControl: Control = {
  ...control, id: "4", title: "Independent approval of production changes",
  evidenceCadence: "continuous_automated", automatedRule: "github.change-approval@1",
};
export const mappedControl = control;

function mapping(framework: string, packName: string, edition: string, identifier: string, title: string): ControlRequirement {
  return {
    origin: framework === custom.framework ? "custom" : "shipped", framework, packName, edition, packActive: true, legacyFramework: null,
    requirementIdentifier: identifier, requirementTitle: title, controlRevision: 1, mappedByMemberId: "prior-operator", mappedAt: "2026-12-03T20:23:13Z",
  };
}

/** One control, mapped to a requirement of a shipped pack and of a custom one. */
export async function mockControlMappings(page: Page) {
  await page.route(/\/api\/controls(?:\?|$)/, (route) => route.fulfill({ json: { access: operator, controls: [control, approvalControl], nextBefore: null } }));
  await page.route("**/api/controls/12/revisions*", (route) => route.fulfill({ json: { access: operator, revisions: [control], nextBefore: null } }));
  await page.route("**/api/controls/4/revisions*", (route) => route.fulfill({ json: { access: operator, revisions: [approvalControl], nextBefore: null } }));
  await page.route("**/api/controls/*/policies*", (route) => route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/scope-links*", (route) => route.fulfill({ json: { access: operator, links: [], nextBefore: null } }));
  await page.route("**/api/controls/*/reviews*", (route) => route.fulfill({ json: {
    access: operator, reviews: [], nextBefore: null,
    schedule: { intervalMonths: 12, dueOn: "2027-02-01", state: null, revision: 2, intervalMonthsMax: 95_676 },
  } }));
  await page.route("**/api/remediations?*", (route) => route.fulfill({ json: { tasks: [] } }));
  await page.route(/\/api\/framework-packs\/controls\/12\/requirements(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator, nextBefore: null,
      requirements: [
        mapping(soc2.framework, "SOC 2 Security (Common Criteria)", soc2.edition, "CC6.1", "Logical access security"),
        mapping(custom.framework, custom.name, custom.edition, "VS-1", "Vendor security review"),
      ],
    },
  }));
  await page.route(/\/api\/controls\/12\/framework-references(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, references: [], nextBefore: null },
  }));
}
