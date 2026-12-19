import type { CoverageReason, TestScopeState } from "../test-catalog/transport";

export type RunCoverageState = "complete" | "partial" | "unknown";

/**
 * Whether a connector run read its provider and roster in full, ignoring non-connection-gap
 * `setting_not_set` and `overlapping_settings` coverage reasons.
 */
export function hasCompleteCollection(assessment: {
  coverage: RunCoverageState;
  coverageReasons: readonly CoverageReason[];
}): boolean {
  return assessment.coverage === "complete"
    || (assessment.coverage === "partial"
      && assessment.coverageReasons.length > 0
      && assessment.coverageReasons.every((reason) =>
        reason === "setting_not_set" || reason === "overlapping_settings"));
}

/**
 * Resolves the human-readable unset-setting labels for a run-backed connector test row.
 * Prefers the matching catalog scope's recorded `unsetSettings`, falling back to formatting
 * `missingParameters` when the catalog has not caught up or failed to load.
 */
export function resolveRunUnsetSettings(
  coverageReasons: readonly CoverageReason[],
  scope: TestScopeState | undefined,
  scopeMatchesRun: boolean,
  missingParameters: readonly string[],
  labelForParameter: (name: string) => string,
): readonly string[] | undefined {
  if (!coverageReasons.includes("setting_not_set")) return undefined;
  if (scopeMatchesRun && scope?.unsetSettings && scope.unsetSettings.length > 0) {
    return scope.unsetSettings;
  }
  if (missingParameters.length > 0) {
    return missingParameters.map(labelForParameter);
  }
  return undefined;
}

/**
 * Resolves the human-readable overlapping-setting labels for a run-backed connector test row.
 * Prefers the matching catalog scope's recorded `overlappingSettings`, falling back to formatting
 * `overlappingParameters` when the catalog has not caught up or failed to load.
 */
export function resolveRunOverlappingSettings(
  coverageReasons: readonly CoverageReason[],
  scope: TestScopeState | undefined,
  scopeMatchesRun: boolean,
  overlappingParameters: readonly string[],
  labelForParameter: (name: string) => string,
): readonly string[] | undefined {
  if (!coverageReasons.includes("overlapping_settings")) return undefined;
  if (scopeMatchesRun && scope?.overlappingSettings && scope.overlappingSettings.length > 0) {
    return scope.overlappingSettings;
  }
  if (overlappingParameters.length > 0) {
    return overlappingParameters.map(labelForParameter);
  }
  return undefined;
}

/** A test that never ran contributes no reason. Preserve a refusal or any other collection failure. */
export function settingsBlockRun(rows: readonly { coverageReasons: readonly CoverageReason[]; checkedAt: string | null }[]) {
  const recorded = rows.filter((row) => row.checkedAt);
  return recorded.length > 0 && recorded.every((row) => row.coverageReasons.includes("setting_not_set"));
}
