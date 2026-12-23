import type { CoverageReason } from "./transport";

/** Only offer an action for a gap identified by the collector. */
export const gapSteps: Record<CoverageReason, string> = {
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

/** Gaps where the source answered, so the connection itself has nothing to repair. */
export const answeredGaps: ReadonlySet<CoverageReason> = new Set(["not_stated", "not_in_use", "too_early", "contradictory"]);
