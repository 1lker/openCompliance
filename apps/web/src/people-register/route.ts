import { workspaceHref } from "../routes/paths";
import { TITLE_MAX } from "../shared/limits";
import { parsePageParam } from "../shared/pageParam";
import type { PeopleQuery, PeopleStatus } from "./transport";

export type PeopleTab = "people" | "org-chart" | "trainings" | "leavers";

/** Which leavers the Leavers tab lists, by end date. */
export type LeaverPeriod = "all" | "90d" | "12m" | "year" | "last_year";
/** Which leavers the Leavers tab lists, by where their access removal stands. */
export type LeaverStateFilter = "all" | "unresolved" | "overdue" | "late" | "open" | "on_time";

const PERIODS: readonly LeaverPeriod[] = ["all", "90d", "12m", "year", "last_year"];
const LEAVER_STATES: readonly LeaverStateFilter[] = ["all", "unresolved", "overdue", "late", "open", "on_time"];

export function isLeaverPeriod(value: string | null): value is LeaverPeriod {
  return PERIODS.includes(value as LeaverPeriod);
}

export function isLeaverState(value: string | null): value is LeaverStateFilter {
  return LEAVER_STATES.includes(value as LeaverStateFilter);
}

/**
 * The People page's URL state: the tab, the people filters and page, and the record open in the peek
 * (`?peek=<person id>` on People, `?peek=<training id>` on Trainings, `?peek=<departure id>` on Leavers), and the
 * Leavers tab's period and state.
 */
export type PeopleRoute = PeopleQuery & {
  tab: PeopleTab;
  peek: string | null;
  period: LeaverPeriod;
  leaverState: LeaverStateFilter;
};

const ID = /^[1-9][0-9]{0,18}$/;

export function parsePeopleRoute(search: string): PeopleRoute {
  const params = new URLSearchParams(search);
  const status = params.get("status");
  const group = params.get("group");
  const peek = params.get("peek");
  const tab = params.get("tab");
  const period = params.get("period");
  const leaverState = params.get("state");
  return {
    tab: tab === "org-chart" || tab === "trainings" || tab === "leavers" ? tab : "people",
    period: isLeaverPeriod(period) ? period : "all",
    leaverState: isLeaverState(leaverState) ? leaverState : "all",
    q: (params.get("q") ?? "").slice(0, TITLE_MAX),
    status: status === "left" || status === "all" ? status : "active",
    overdue: params.get("overdue") === "true",
    group: group && ID.test(group) ? group : null,
    page: parsePageParam(params.get("page")),
    peek: peek && ID.test(peek) ? peek : null,
  };
}

function params(next: Partial<PeopleRoute>): Record<string, string> {
  const result: Record<string, string> = {};
  if (next.tab === "org-chart" || next.tab === "trainings" || next.tab === "leavers") result.tab = next.tab;
  if (next.tab === "leavers" && next.period && next.period !== "all") result.period = next.period;
  if (next.tab === "leavers" && next.leaverState && next.leaverState !== "all") result.state = next.leaverState;
  if (next.q?.trim()) result.q = next.q.trim();
  if (next.status && next.status !== "active") result.status = next.status;
  if (next.overdue) result.overdue = "true";
  if (next.group) result.group = next.group;
  if (next.page && next.page > 1) result.page = String(next.page);
  if (next.peek) result.peek = next.peek;
  return result;
}

/** A `?view=people` search for in-place navigation. */
export function peopleSearch(next: Partial<PeopleRoute>): string {
  return `?${new URLSearchParams({ view: "people", ...params(next) })}`;
}

/** A linkable `/people` path for `<a href>`. */
export function peopleHref(next: Partial<PeopleRoute> = {}): string {
  return workspaceHref("people", params(next));
}

export function isPeopleStatus(value: string): value is PeopleStatus {
  return value === "active" || value === "left" || value === "all";
}
