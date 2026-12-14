import { workspaceHref } from "../routes/paths";
import { parsePageParam } from "../shared/pageParam";
import type { PeopleQuery, PeopleStatus } from "./transport";

export type PeopleTab = "people" | "trainings";

/**
 * The People page's URL state: the tab, the people filters and page, and the record open in the peek
 * (`?peek=<person id>` on People, `?peek=<training id>` on Trainings).
 */
export type PeopleRoute = PeopleQuery & { tab: PeopleTab; peek: string | null };

const ID = /^[1-9][0-9]{0,18}$/;

export function parsePeopleRoute(search: string): PeopleRoute {
  const params = new URLSearchParams(search);
  const status = params.get("status");
  const group = params.get("group");
  const peek = params.get("peek");
  return {
    tab: params.get("tab") === "trainings" ? "trainings" : "people",
    q: (params.get("q") ?? "").slice(0, 120),
    status: status === "left" || status === "all" ? status : "active",
    overdue: params.get("overdue") === "true",
    group: group && ID.test(group) ? group : null,
    page: parsePageParam(params.get("page")),
    peek: peek && ID.test(peek) ? peek : null,
  };
}

function params(next: Partial<PeopleRoute>): Record<string, string> {
  const result: Record<string, string> = {};
  if (next.tab === "trainings") result.tab = "trainings";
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
