import type { components } from "../generated/schema";
import { parseInstant } from "../ui/format";

export type CoverageLag = components["schemas"]["CoverageLag"];

const MS_PER_HOUR = 3_600_000;
const HOURS_PER_DAY = 24;

/** Why a scheduled run stopped short, in the operator's words. */
export const RUN_REASONS = new Map([
  ["checkpoint_ahead", "The collection checkpoint already reached this cutoff."],
  ["checkpoint_changed", "Another collection advanced the checkpoint."],
  ["evidence_unavailable", "Some captured evidence could not be read."],
  ["no_changes", "No pull requests merged during this window."],
  ["run_budget_reached", "Collection reached its time limit and continues in the next run."],
  ["source_rate_limited", "GitHub rate limited collection."],
  ["source_unavailable", "GitHub was unavailable during collection."],
  ["source_timeout", "GitHub collection timed out."],
  ["source_window_limit", "The window exceeded the pull request limit."],
  ["source_page_limit", "GitHub comparison pagination reached its limit."],
  ["source_scope_unavailable", "GitHub denied a permission needed for collection."],
  ["source_scope_changed", "The connected repository changed. Update the schedule to use it."],
  ["source_authentication_failed", "GitHub App authentication failed."],
  ["source_coverage_incomplete", "GitHub returned incomplete source data."],
]);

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
  if (days >= 1) return days === 1 ? "1 day behind" : `${days} days behind`;
  if (hours >= 1) return hours === 1 ? "1 hour behind" : `${hours} hours behind`;
  return "less than an hour behind";
}

export function isCoverageLag(value: unknown): value is CoverageLag {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const coverage = value as Record<string, unknown>;
  const instant = (input: unknown) => typeof input === "string" && parseInstant(input) !== null;
  return (
    (coverage.state === "not_started" || coverage.state === "current" || coverage.state === "behind") &&
    (coverage.coveredThrough === null || instant(coverage.coveredThrough)) &&
    instant(coverage.behindSince) &&
    instant(coverage.asOf) &&
    typeof coverage.incompleteRuns === "number" &&
    Number.isInteger(coverage.incompleteRuns) &&
    coverage.incompleteRuns >= 0 &&
    (coverage.lastIncompleteReason === null || typeof coverage.lastIncompleteReason === "string")
  );
}
