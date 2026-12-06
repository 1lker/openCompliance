import type { Page } from "@playwright/test";
import type { WorkspaceAccess } from "../../src/api";
import type { components } from "../../src/generated/schema";

type PackSummary = components["schemas"]["PackSummary"];
export type FrameworkReadiness = components["schemas"]["FrameworkReadiness"];
type PackKey = Pick<PackSummary, "origin" | "framework" | "edition">;

/** A readiness answer with nothing missing and nothing counted, for screens that only need the read to succeed. */
export function emptyReadiness(): FrameworkReadiness {
  return {
    asOf: "2026-12-03T10:00:00Z",
    judgedOn: "2026-12-03",
    figure: { met: 0, applicable: 0, percent: null, dueSoon: 0, notMet: 0, notApplicable: 0 },
    controls: { met: 0, total: 0, missing: [] },
    checks: { met: 0, total: 0, missing: [] },
    policies: { met: 0, total: 0, missing: [] },
    evidenceDocuments: { met: 0, total: 0, missing: [] },
    requirements: [],
  };
}

/** The rest of a readiness answer for today's figure: no audit period read, none closed, no schedule periods. */
export const TODAY_READING = { period: null, periods: [], evidencePeriods: [] } as const;

/** Answers every framework's readiness read with `readiness` and counts the reads. */
export async function mockReadiness(page: Page, access: WorkspaceAccess, readiness: (pack: PackKey) => FrameworkReadiness = emptyReadiness) {
  const reads: string[] = [];
  await page.route(/\/api\/framework-packs\/[^/]+\/[^/]+\/[^?]+\/readiness(?:\?|$)/, (route) => {
    const [origin, framework, edition] = new URL(route.request().url()).pathname
      .replace(/^\/api\/framework-packs\//, "").replace(/\/readiness$/, "").split("/").map(decodeURIComponent);
    const key = { origin, framework, edition } as PackKey;
    reads.push(`${origin}/${framework}/${edition}`);
    return route.fulfill({ json: { access, pack: key, readiness: readiness(key), ...TODAY_READING } });
  });
  return reads;
}
