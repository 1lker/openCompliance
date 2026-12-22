import { workspaceHref } from "../routes/paths";
import { isControlDate } from "../controls/transport";

/** What the breakdown of the tests is by. */
export type TrendsBreakdown = "connector" | "framework";

/** `from` and `to` are the period's first and last UTC day; without them the server covers the last 90 days. */
export type TrendsRoute = { from?: string; to?: string; by: TrendsBreakdown };

export function parseTrendsRoute(search: string): TrendsRoute {
  const params = new URLSearchParams(search);
  const from = params.get("from");
  const to = params.get("to");
  const by = params.get("by") === "framework" ? "framework" : "connector";
  // Half a period, or one that is not two days, reads as none rather than as an error page.
  return isControlDate(from) && isControlDate(to) && from <= to ? { from, to, by } : { by };
}

function params({ from, to, by }: TrendsRoute): Record<string, string> {
  return { ...(from && to ? { from, to } : {}), ...(by === "framework" ? { by } : {}) };
}

/** A `?view=trends` search for in-place navigation. */
export function trendsSearch(route: TrendsRoute): string {
  return `?${new URLSearchParams({ view: "trends", ...params(route) })}`;
}

export function trendsHref(route: TrendsRoute = { by: "connector" }): string {
  return workspaceHref("trends", params(route));
}
