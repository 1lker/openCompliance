import { SCOPE_DESCRIPTION_MAX } from "../shared/limits";
import { hrefForViewSearch } from "../routes/paths";
import { isProgramRecordId, type ScopeFilter } from "./transport";

/** The register filter and the selected entry, as kept in the URL. */
export type ScopeRoute = { filter: ScopeFilter; query?: string; entryId: string | null };

export function parseScopeRoute(search: string): ScopeRoute {
  const params = new URLSearchParams(search);
  const entryId = params.get("entry");
  return {
    query: params.get("q")?.replace(/\0/g, "").slice(0, SCOPE_DESCRIPTION_MAX).trim() ?? "",
    filter: params.get("show") === "retired" ? "retired" : "active",
    entryId: isProgramRecordId(entryId) ? entryId : null,
  };
}

export function buildScopeSearch({ filter, entryId, query }: ScopeRoute): string {
  const params = new URLSearchParams({ view: "program-scope" });
  if (filter === "retired") params.set("show", filter);
  if (query) params.set("q", query);
  if (entryId) params.set("entry", entryId);
  return `?${params.toString()}`;
}

/** Path URL for a Program scope view state (`/program-scope?entry=…`). */
export function scopeHref(route: ScopeRoute): string {
  return hrefForViewSearch(buildScopeSearch(route));
}
