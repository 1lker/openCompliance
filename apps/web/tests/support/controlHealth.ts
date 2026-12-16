import type { ControlHealth, ControlHealthState } from "../../src/controls/transport";

/**
 * A control's `health` as the list endpoint sends it for a current revision: every counter present, no check and no
 * evidence date until the test names them. The register groups a control by this state alone.
 */
export function controlHealth(state: ControlHealthState, overrides: Partial<ControlHealth> = {}): ControlHealth {
  return {
    state,
    evidenceDate: null,
    latestCheckResult: null,
    latestCheckAt: null,
    failedChecks: state === "check_failed" ? 1 : 0,
    insufficientChecks: 0,
    notReportedChecks: 0,
    passedChecks: 0,
    missingRequiredItems: state === "required_items_missing" ? 1 : 0,
    totalRequiredItems: state === "required_items_missing" ? 1 : 0,
    sourceProvider: null,
    sourceDisconnected: false,
    sourceExplicitlyDisconnected: false,
    openRemediationCount: 0,
    openRemediationDueOn: null,
    ...overrides,
  };
}
