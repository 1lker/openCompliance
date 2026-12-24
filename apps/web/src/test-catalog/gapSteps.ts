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
  out_of_licence: "tests.gapLicense",
};

/** What an unused feature is called where rules read one thing, by how their rule IDs start, so the reason can name it. */
const NOT_IN_USE: readonly { rules: string; reason: string; step: string }[] = [
  { rules: "cloudflare", reason: "tests.noActiveDomain", step: "tests.gapNoActiveDomain" },
  { rules: "aws-backup-", reason: "tests.noAwsBackup", step: "tests.gapNoAwsBackup" },
  { rules: "google-cloud.backupdr-", reason: "tests.noGoogleBackup", step: "tests.gapNoGoogleBackup" },
];

/** A rule ID starts with its provider; a check that does not send its rule sends the provider. */
function notInUse(ruleOrProvider?: string | null) {
  return NOT_IN_USE.find(({ rules }) => ruleOrProvider?.startsWith(rules));
}

/** The words for a feature the source does not use, where they can say which one it is. */
export function notInUseReason(ruleOrProvider?: string | null): string | undefined {
  return notInUse(ruleOrProvider)?.reason;
}

/** What would settle a gap. Only offer an action for a gap identified by the collector. */
export function gapStep(reason: CoverageReason, ruleOrProvider?: string): string {
  return (reason === "not_in_use" ? notInUse(ruleOrProvider)?.step : undefined) ?? gapSteps[reason];
}

/** Gaps where the source answered, so the connection itself has nothing to repair. */
export const answeredGaps: ReadonlySet<CoverageReason> = new Set(["not_stated", "not_in_use", "too_early", "contradictory"]);
