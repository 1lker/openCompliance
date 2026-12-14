/**
 * PREVIEW FIXTURE: sample history for the Home stat cards and the Ready-to-audit trend.
 *
 * The API keeps no history of check counts or of setup stages yet, so these series are made up here: each one ends at
 * today's real value (passed in from the live read) and walks back to plausible earlier readings. Replace with a
 * history endpoint before this leaves preview.
 */
import type { TrendPoint } from "../ui/charts";

export type TrendPeriod = "30d" | "90d" | "12m";

export const TREND_PERIODS: readonly { value: TrendPeriod; label: string; since: string }[] = [
  { value: "30d", label: "30 days", since: "vs 30 days ago" },
  { value: "90d", label: "90 days", since: "vs 90 days ago" },
  { value: "12m", label: "12 months", since: "vs 12 months ago" },
];

const day = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", timeZone: "UTC" });
const month = new Intl.DateTimeFormat("en-GB", { month: "short", timeZone: "UTC" });

/** Share of today's value reached at each step, oldest first; a slow start, then steady progress. */
const SHAPES: Record<TrendPeriod, readonly number[]> = {
  "30d": [0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
  "90d": [0.5, 0.5, 0.5, 0.5, 0.75, 0.75, 0.75, 0.75, 0.75, 0.75, 1, 1, 1],
  "12m": [0, 0, 0, 0.25, 0.25, 0.25, 0.5, 0.5, 0.5, 0.75, 0.75, 1],
};

/** Sample stages-done history ending at `done` today (fixture). */
export function readyToAuditHistory(done: number, period: TrendPeriod, today = new Date()): TrendPoint[] {
  const shape = SHAPES[period];
  return shape.map((share, index) => {
    const back = shape.length - 1 - index;
    const at = new Date(today);
    if (period === "30d") at.setUTCDate(at.getUTCDate() - back);
    else if (period === "90d") at.setUTCDate(at.getUTCDate() - back * 7);
    else at.setUTCMonth(at.getUTCMonth() - back);
    return {
      label: period === "12m" ? month.format(at) : day.format(at),
      value: index === shape.length - 1 ? done : Math.floor(done * share),
    };
  });
}

/** Sample weekly counts for one check result over the last 8 weeks, ending at today's real `count` (fixture). */
export function checkResultHistory(result: "failed" | "insufficient_evidence" | "passed" | "not_applicable", count: number): number[] {
  const earlier: Record<typeof result, readonly number[]> = {
    failed: [0, 0, 1, 2, 2, 2, 2],
    insufficient_evidence: [2, 2, 1, 1, 0, 0, 0],
    passed: [0, 0, 0, 0, 0, 1, 0],
    not_applicable: [0, 0, 0, 0, 0, 0, 0],
  };
  return [...earlier[result], count];
}
