import type { CoverageReason } from "./transport";

const gapSteps: Record<CoverageReason, string> = {
  rate_limit: "tests.gapWait",
  missing_permission: "tests.gapGrant",
  source_unavailable: "tests.gapRetry",
  credential_refused: "tests.gapReconnect",
  pagination_gap: "tests.gapPages",
  setting_not_set: "tests.gapSetting",
  overlapping_settings: "tests.gapOverlap",
  unconfirmed_roster: "tests.gapConfirm",
  no_people_roster: "tests.gapRoster",
  not_stated: "tests.gapNotStated",
  not_in_use: "tests.gapNotInUse",
  too_early: "tests.gapTooEarly",
  contradictory: "tests.gapContradictory",
  everything_left_out: "tests.gapEverythingLeftOut",
  out_of_licence: "tests.gapLicense",
};

/**
 * What an unused feature is called where rules read one thing, so the reason can name it, by how the IDs of the rules
 * and of their checks start.
 */
const NOT_IN_USE: readonly { ids: readonly string[]; reason: string; step: string; needsNoRepair?: true }[] = [
  { ids: ["cloudflare"], reason: "tests.noActiveDomain", step: "tests.gapNoActiveDomain" },
  { ids: ["aws-backup-"], reason: "tests.noAwsBackup", step: "tests.gapNoAwsBackup", needsNoRepair: true },
  { ids: ["google-cloud.backupdr-", "gcp-backupdr-"], reason: "tests.noGoogleBackup", step: "tests.gapNoGoogleBackup", needsNoRepair: true },
];

/** A check rarely sends its rule, so its own ID or its provider stands in. */
function notInUse(id?: string | null) {
  return NOT_IN_USE.find(({ ids }) => ids.some((start) => id?.startsWith(start)));
}

/** Whether the only gap is a feature the source does not use whose connection has nothing to repair. */
export function needsNoRepair(reasons: readonly CoverageReason[], id?: string | null): boolean {
  return reasons.length > 0 && reasons.every((reason) => reason === "not_in_use") && notInUse(id)?.needsNoRepair === true;
}

/** The words for a feature the source does not use, where they can say which one it is. */
export function notInUseReason(id?: string | null): string | undefined {
  return notInUse(id)?.reason;
}

/** What would settle a gap. Only offer an action for a gap identified by the collector. */
export function gapStep(reason: CoverageReason, id?: string): string {
  return (reason === "not_in_use" ? notInUse(id)?.step : undefined) ?? gapSteps[reason];
}

/** Gaps where the source answered, so the connection itself has nothing to repair. */
export const answeredGaps: ReadonlySet<CoverageReason> = new Set(["not_stated", "not_in_use", "too_early", "contradictory", "everything_left_out"]);
