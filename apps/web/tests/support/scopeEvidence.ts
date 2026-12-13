import type { Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";

/**
 * Answers a scope entry's control evidence read with a scope that has no controls linked, for specs that open
 * an entry's peek for another reason and need its evidence block to settle without a failure.
 */
export async function mockEmptyScopeEvidence(page: Page, access: WorkspaceAccess) {
  await page.route(/\/api\/workspace\/readiness\/control-evidence(?:\?|$)/, (route) => {
    const scopeEntryId = new URL(route.request().url()).searchParams.get("scopeEntryId") ?? "";
    return route.fulfill({
      json: {
        access,
        scopeEntry: { id: scopeEntryId, kind: "system", name: "Scope entry" },
        asOf: "2026-12-03T09:00:00Z",
        counts: { currentEvidence: 0, earlierEvidenceOnly: 0, noEvidence: 0, earlierScopeOnly: 0 },
        controls: [],
        nextBefore: null,
      },
    });
  });
}
