import type { components } from "../generated/schema";

export type EvidenceCategory = components["schemas"]["EvidenceCategory"];
export type CategoryFilter = EvidenceCategory | "no_category";

export const evidenceCategoryLabels: Record<EvidenceCategory, string> = {
  automated_rule: "Automated test",
  recurring_manual_evidence: "Recurring evidence",
  policy: "Policy",
  record: "Record",
};

export const NO_CATEGORY_LABEL = "No category";

const categoryOrder = Object.keys(evidenceCategoryLabels) as EvidenceCategory[];

export const categoryOptions = categoryOrder.map((value) => ({ value, label: evidenceCategoryLabels[value] }));

/** The filter choices of the register: every category, then the controls without one. */
export const categoryFilterOptions = [...categoryOptions, { value: "no_category", label: NO_CATEGORY_LABEL }];

export const CATEGORY_PARAM = "category";

export function isEvidenceCategory(value: unknown): value is EvidenceCategory {
  return typeof value === "string" && categoryOrder.includes(value as EvidenceCategory);
}

export function isCategoryFilter(value: unknown): value is CategoryFilter {
  return value === "no_category" || isEvidenceCategory(value);
}

export function categoryLabel(category: EvidenceCategory | null | undefined) {
  return category ? evidenceCategoryLabels[category] : NO_CATEGORY_LABEL;
}

/** The register filter in the URL; an unknown value is treated as no filter. */
export function parseCategoryFilter(search: string): CategoryFilter | undefined {
  const value = new URLSearchParams(search).get(CATEGORY_PARAM);
  return isCategoryFilter(value) ? value : undefined;
}

/** The controls register URL for a filter, without the leading `?`. */
export function controlsSearch(filter: CategoryFilter | undefined) {
  const params = new URLSearchParams({ view: "controls" });
  if (filter) params.set(CATEGORY_PARAM, filter);
  return params.toString();
}
