import type { Control } from "./transport";

const definitionFields = [
  ["title", "Title"],
  ["objective", "Objective"],
  ["scope", "Scope"],
  ["ownerMemberId", "Owner"],
  ["applicability", "Applicability"],
  ["applicabilityRationale", "Applicability rationale"],
  ["nextReviewOn", "Next review"],
] as const satisfies ReadonlyArray<readonly [keyof Control, string]>;

export type ControlFieldChange = { field: (typeof definitionFields)[number][0]; label: string; before: string | null; after: string | null };

export function changedFields(revision: Control, previous: Control): ControlFieldChange[] {
  return definitionFields
    .filter(([key]) => (revision[key] ?? null) !== (previous[key] ?? null))
    .map(([field, label]) => ({ field, label, before: previous[field] ?? null, after: revision[field] ?? null }));
}
