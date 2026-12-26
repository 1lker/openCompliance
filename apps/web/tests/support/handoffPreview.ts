import type { Page, Route } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type { components } from "../../src/generated/schema";

export type HandoffPreviewResponse = components["schemas"]["HandoffPreview"];
export type HandoffPreviewSections = components["schemas"]["HandoffPreviewSections"];
export type HandoffPreviewOmitted = components["schemas"]["HandoffPreviewOmitted"];
export type HandoffPreviewBlocking = components["schemas"]["HandoffPreviewBlocking"];

export type HandoffPreviewOverrides = {
  restrictedExportClasses?: HandoffPreviewResponse["restrictedExportClasses"];
  sections?: Partial<HandoffPreviewSections>;
  redacted?: number;
  omitted?: Partial<HandoffPreviewOmitted>;
  blocking?: Partial<HandoffPreviewBlocking>;
  notIncluded?: HandoffPreviewResponse["notIncluded"];
};

export type HandoffPreviewRouteInput =
  | HandoffPreviewResponse
  | (() => HandoffPreviewResponse | Promise<HandoffPreviewResponse>)
  | ((route: Route) => void | Promise<void>);

const EMPTY_SECTIONS: HandoffPreviewSections = {
  checks: 0,
  reports: 0,
  documentVersions: 0,
  controls: 0,
  manualEvidence: 0,
  prowlerEvidence: 0,
  policies: 0,
  policyRosters: 0,
  risks: 0,
  riskSnapshots: 0,
  iso27001Soa: 0,
  applicabilityStatement: 0,
  requirementsNotApplicable: 0,
  githubWindowSample: 0,
  githubRepositories: 0,
  governanceRecords: 0,
  internalAudits: 0,
  managementReviews: 0,
  nonconformities: 0,
  scopeEntries: 0,
  feedback: 0,
  auditTeam: 0,
  populations: 0,
  populationSamples: 0,
  requests: 0,
  vendors: 0,
  incidents: 0,
  changes: 0,
  vulnerabilities: 0,
};

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Build a schema-complete `GET /api/audit-engagements/{id}/export-preview` response with zero defaults. */
export function makeHandoffPreview(
  access: WorkspaceAccess,
  overrides: HandoffPreviewOverrides = {},
): HandoffPreviewResponse {
  return {
    access,
    restrictedExportClasses: overrides.restrictedExportClasses ?? [],
    sections: { ...EMPTY_SECTIONS, ...overrides.sections },
    redacted: overrides.redacted ?? 0,
    omitted: { withdrawn: 0, tombstoned: 0, ...overrides.omitted },
    blocking: { awaitingRedaction: 0, ...overrides.blocking },
    notIncluded: overrides.notIncluded ?? [],
  };
}

/** Route `GET /api/audit-engagements/{engagementId}/export-preview` with a static payload, lazy factory, or custom handler. */
export async function routeHandoffPreview(
  page: Page,
  engagementId: string,
  responseOrHandler: HandoffPreviewRouteInput,
): Promise<void> {
  const pattern = new RegExp(`/api/audit-engagements/${escapeRegExp(engagementId)}/export-preview(?:\\?|$)`);
  await page.route(pattern, async (route) => {
    if (typeof responseOrHandler !== "function") {
      await route.fulfill({ json: responseOrHandler });
      return;
    }
    const result = await (responseOrHandler as (route: Route) => unknown)(route);
    if (result && typeof result === "object" && "sections" in result) {
      await route.fulfill({ json: result });
    }
  });
}
