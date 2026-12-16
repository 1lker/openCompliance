import { connectorCount, connectorText } from "../connectors/connectorText";
import type { components } from "../generated/schema";
import { isNonNegativeSafeInteger, isNullableString, isRecord } from "../shared/decoders";
import { parseInstant } from "../ui/format";

export type CoverageLag = components["schemas"]["CoverageLag"];

const MS_PER_HOUR = 3_600_000;
const HOURS_PER_DAY = 24;

/** Why a scheduled run stopped short, in the operator's words. */
const runReasons = new Map([
  ["checkpoint_ahead", "connectors.runReasons.checkpoint_ahead"],
  ["checkpoint_changed", "connectors.runReasons.checkpoint_changed"],
  ["evidence_unavailable", "connectors.runReasons.evidence_unavailable"],
  ["no_changes", "connectors.runReasons.no_changes"],
  ["run_budget_reached", "connectors.runReasons.run_budget_reached"],
  ["source_rate_limited", "connectors.runReasons.source_rate_limited"],
  ["source_unavailable", "connectors.runReasons.source_unavailable"],
  ["source_timeout", "connectors.runReasons.source_timeout"],
  ["source_window_limit", "connectors.runReasons.source_window_limit"],
  ["source_page_limit", "connectors.runReasons.source_page_limit"],
  ["source_scope_unavailable", "connectors.runReasons.source_scope_unavailable"],
  ["source_scope_changed", "connectors.runReasons.source_scope_changed"],
  ["source_authentication_failed", "connectors.runReasons.source_authentication_failed"],
  ["source_coverage_incomplete", "connectors.runReasons.source_coverage_incomplete"],
]);
export const RUN_REASONS = {
  get(reason: string) {
    const key = runReasons.get(reason);
    return key ? connectorText(key) : undefined;
  },
};

/**
 * How far coverage trails the server's clock: "5 days behind", "3 hours behind".
 * The server decides whether coverage is behind; this only words the distance and
 * always follows the date it is measured from.
 */
export function formatBehind(sinceValue: string, asOfValue: string): string {
  const since = parseInstant(sinceValue);
  const asOf = parseInstant(asOfValue);
  if (!since || !asOf) return "";
  const hours = Math.floor((asOf.getTime() - since.getTime()) / MS_PER_HOUR);
  const days = Math.floor(hours / HOURS_PER_DAY);
  if (days >= 1) return connectorText("connectors.daysBehind", { count: days, number: connectorCount(days) });
  if (hours >= 1) return connectorText("connectors.hoursBehind", { count: hours, number: connectorCount(hours) });
  return connectorText("connectors.lessThanHourBehind");
}

export function isCoverageLag(value: unknown): value is CoverageLag {
  if (!isRecord(value)) return false;
  const instant = (input: unknown) => typeof input === "string" && parseInstant(input) !== null;
  return (
    (value.state === "not_started" || value.state === "current" || value.state === "behind") &&
    (value.coveredThrough === null || instant(value.coveredThrough)) &&
    instant(value.behindSince) &&
    instant(value.asOf) &&
    isNonNegativeSafeInteger(value.incompleteRuns) &&
    isNullableString(value.lastIncompleteReason)
  );
}
