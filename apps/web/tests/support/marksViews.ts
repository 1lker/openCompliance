import type { Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type { components } from "../../src/generated/schema";

type Pack = components["schemas"]["PackSummary"];
type Gaps = components["schemas"]["GapView"];
type Requirement = components["schemas"]["Requirement"];

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;
const recordedAt = "2026-12-03T10:00:00Z";

/** A session, and a plain failure for any call a view makes that the case does not mock. */
export async function mockSession(page: Page) {
  await page.route("**/api/**", (route) => route.fulfill({ status: 503, json: { error: "not_mocked" } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access: operator, identity: { mode: "production", collectionPaused: false } },
  }));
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
