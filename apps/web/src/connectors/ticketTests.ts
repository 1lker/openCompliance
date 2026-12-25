import { connectorText, daysText } from "./connectorText";

/** The emergency rule a change test applies, or null when neither of its two settings is set. */
export function emergencyPolicyText(emergencyLabel: string | null, retrospectiveApprovalDays: number | null): string | null {
  if (emergencyLabel === null && retrospectiveApprovalDays === null) return null;
  if (emergencyLabel !== null && retrospectiveApprovalDays !== null) {
    return connectorText("providers.common.emergencyChangesLabeledMayBeApprovedWithinAfter", { v0: emergencyLabel, v1: daysText(retrospectiveApprovalDays) });
  }
  if (emergencyLabel !== null) {
    return connectorText("providers.common.emergencyChangeLabelIsSetSetARetrospective", { v0: emergencyLabel });
  }
  return connectorText("providers.common.retrospectiveApprovalWindowIsSetAnEmergencyChange", { v0: daysText(retrospectiveApprovalDays) });
}

type TicketsRead = {
  coverage: "complete" | "partial" | "unknown";
  coverageReasons: readonly string[];
};

/**
 * Why a ticket test lists nothing. The page's notice names the cause of an incomplete read and what to do about it, so
 * this line only says how far the reading got.
 */
export function ticketsEmptyReason({ hasRun, disconnected, failed, assessment, refused, noneMatched }: {
  hasRun: boolean;
  disconnected: boolean;
  /** The latest run read nothing at all. */
  failed: boolean;
  /** Null when the latest run came before this test existed. */
  assessment: TicketsRead | null;
  /** The service refused the credentials or a permission. */
  refused: boolean;
  noneMatched: string;
}): string {
  if (!hasRun) return connectorText(disconnected ? "providers.common.noRunYet" : "providers.common.noRunYetSetTheTestUp");
  if (!assessment) return connectorText("providers.common.theLatestRunPredatesSeparateAccessRequestChecks");
  if (failed) return connectorText("providers.common.theLatestRunReadNothing");
  if (assessment.coverageReasons.includes("setting_not_set")) return connectorText("providers.common.someTestSettingsAreNotSet");
  if (assessment.coverageReasons.includes("overlapping_settings")) return connectorText("connectors.testSettingsOverlap");
  if (refused || assessment.coverage !== "complete") return connectorText("providers.common.notEverythingWasRead");
  return noneMatched;
}
