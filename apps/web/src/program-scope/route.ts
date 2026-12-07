import { hrefForViewSearch } from "../routes/paths";
import { isProgramRecordId, type ScopeFilter } from "./transport";

/** The register filter and the selected entry, as kept in the URL. */
export type ScopeRoute = { filter: ScopeFilter; entryId: string | null };

export function parseScopeRoute(search: string): ScopeRoute {
  const params = new URLSearchParams(search);
  const entryId = params.get("entry");
  return {
    filter: params.get("show") === "retired" ? "retired" : "active",
    entryId: isProgramRecordId(entryId) ? entryId : null,
  };
}

export function buildScopeSearch({ filter, entryId }: ScopeRoute): string {
  const params = new URLSearchParams({ view: "program-scope" });
  if (filter === "retired") params.set("show", filter);
  if (entryId) params.set("entry", entryId);
  return `?${params.toString()}`;
}

/** Path URL for a Program scope view state (`/program-scope?entry=…`). */
export function scopeHref(route: ScopeRoute): string {
  return hrefForViewSearch(buildScopeSearch(route));
}
