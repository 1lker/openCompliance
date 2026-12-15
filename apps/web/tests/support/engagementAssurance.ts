import type { Page } from "@playwright/test";

type Access = { workspaceId: string; memberId: string; role: string };

/**
 * The collection continuity of every engagement: the checks given, by default none. GitHub reads
 * as connected when there are checks, unless `coverage` says otherwise.
 */
export async function routeContinuity(
  page: Page,
  access: Access,
  checks: unknown[] = [],
  coverage: { githubConnected?: boolean; uncheckedConnectors?: string[] } = {},
) {
  await page.route("**/api/audit-engagements/*/continuity", (route) => route.fulfill({
    json: {
      access, from: "2026-01-01T00:00:00Z", until: "2026-07-01T00:00:00Z",
      githubConnected: coverage.githubConnected ?? checks.length > 0,
      uncheckedConnectors: coverage.uncheckedConnectors ?? [],
      checks,
    },
  }));
}

export const socPack = {
  origin: "custom", framework: "soc2", edition: "2017", name: "SOC 2 Trust Services Criteria",
  sourceNote: "Northwind import", licenceNote: "Internal use", requirementCount: 33, mappedRequirementCount: 20, active: true,
  activation: null, recorded: { recordedByMemberId: "ilker-yoru", recordedAt: "2026-11-24T09:30:00Z" },
};

export const changePolicy = {
  id: "7", title: "Change management", currentRevision: 2, currentState: "in_force", latestPublishedRevision: 2,
  lastPublishedAt: "2026-02-20T09:00:00Z", createdAt: "2025-12-01T09:00:00Z", createdByMemberId: "ilker-yoru",
  ownerMemberId: "ilker-yoru", reviewIntervalMonths: null, inForceRevision: 2, effectiveFrom: "2026-03-01",
  nextReviewOn: null, reviewDue: false, retiredAt: null,
};

/** A program scope register entry in scope from `inScopeFrom`, by default since November 2025. */
export function scopeRegisterEntry(entry: { id: string; name: string; description: string; inScopeFrom?: string }) {
  return {
    kind: "system", createdAt: "2025-11-01T09:00:00Z", createdByMemberId: "ilker-yoru", revision: 1,
    revisedAt: "2025-11-01T09:00:00Z", revisedByMemberId: "ilker-yoru", status: "active", latestPeriodId: entry.id,
    inScopeFrom: "2025-11-01", retiredOn: null, linkedControls: 0, linkedRisks: 0, ...entry,
  };
}

/** The framework packs, program scope and policies an operator can name on a new engagement. */
export async function routeAssuranceChoices(page: Page, access: Access) {
  const scopeEntries = [
    scopeRegisterEntry({ id: "13", name: "Data warehouse", description: "Reporting store", inScopeFrom: "2026-11-15" }),
    scopeRegisterEntry({ id: "12", name: "Payments API", description: "Customer payments" }),
    scopeRegisterEntry({ id: "11", name: "Ledger", description: "General ledger" }),
  ];
  await page.route(/\/api\/framework-packs(?:\?|$)/, (route) => route.fulfill({
    json: { access, packs: [socPack], nextBefore: null },
  }));
  await page.route("**/api/program/scope*", (route) => {
    const params = new URL(route.request().url()).searchParams;
    const search = params.get("search")?.trim().toLowerCase() ?? "";
    const kinds = params.get("kind")?.split(",").filter(Boolean);
    const matching = scopeEntries.filter((entry) => {
      if (kinds && kinds.length > 0 && !kinds.includes(entry.kind)) return false;
      if (search && !entry.name.toLowerCase().includes(search) && !entry.description.toLowerCase().includes(search)) {
        return false;
      }
      return true;
    });
    return route.fulfill({ json: { access, nextBefore: null, entries: matching } });
  });
  await page.route("**/api/program/policies", (route) => route.fulfill({
    json: { access, policies: [changePolicy], nextBefore: null },
  }));
}

/** Chooses the audit type on the open create form; a period type keeps the period fields. */
export async function chooseAuditType(page: Page, label = "SOC 2 Type 2") {
  await page.getByRole("combobox", { name: /^Audit type/ }).click();
  await page.getByRole("option", { name: new RegExp(`^${label}`) }).click();
}
