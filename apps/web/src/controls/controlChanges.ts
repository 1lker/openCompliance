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

export function changedFields(revision: Control, previous: Control): string[] {
  return definitionFields
    .filter(([key]) => (revision[key] ?? null) !== (previous[key] ?? null))
    .map(([, label]) => label);
}
