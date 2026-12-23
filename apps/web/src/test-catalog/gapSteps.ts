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

/** What an unused feature is called where one rule reads one thing, so the reason can name it. */
const NO_ACTIVE_DOMAIN = { reason: "tests.noActiveDomain", step: "tests.gapNoActiveDomain" };
const NOT_IN_USE_BY_RULE: ReadonlyMap<string, { reason: string; step: string }> = new Map([
  ["cloudflare-ssl-mode-full-strict", NO_ACTIVE_DOMAIN],
  ["cloudflare-always-use-https", NO_ACTIVE_DOMAIN],
  ["cloudflare-min-tls-version", NO_ACTIVE_DOMAIN],
  ["cloudflare-waf-managed-rules-enabled", NO_ACTIVE_DOMAIN],
]);

/** The words for a feature the source does not use, where the rule can say which one it is. */
export function notInUseReason(ruleId?: string): string | undefined {
  return ruleId ? NOT_IN_USE_BY_RULE.get(ruleId)?.reason : undefined;
}

/** What would settle a gap. Only offer an action for a gap identified by the collector. */
export function gapStep(reason: CoverageReason, ruleId?: string): string {
  const own = reason === "not_in_use" && ruleId ? NOT_IN_USE_BY_RULE.get(ruleId)?.step : undefined;
  return own ?? gapSteps[reason];
}

/** Gaps where the source answered, so the connection itself has nothing to repair. */
export const answeredGaps: ReadonlySet<CoverageReason> = new Set(["not_stated", "not_in_use", "too_early", "contradictory"]);
