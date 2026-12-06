import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { withRequestTimeout } from "../requestTimeout";
import { readCustomCatalog, TITLE_MAX_CHARS } from "./transport";

/** Query keys of the catalog's custom rules, all scoped to the signed-in session. */
export const customCatalogKeys = {
  all: (access: WorkspaceAccess) => ["custom-catalog", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, search: string, after: string | null) =>
    [...customCatalogKeys.all(access), search, after] as const,
};

/**
 * The catalog's custom rules, one server page at a time. Page n reads after the cursor that ended page n - 1, so
 * the cursors of the pages before the open one are kept; a new search starts again at page 1. While the next page
 * or search loads, the page already shown stays.
 */
export function useCustomCatalog(access: WorkspaceAccess, search: string) {
  const needle = search.trim();
  const [paging, setPaging] = useState<{ search: string; cursors: string[] }>({ search: "", cursors: [] });
  const cursors = paging.search === needle ? paging.cursors : [];
  const after = cursors.at(-1) ?? null;
  // No rule's title or identifier is longer than a title may be, so a longer search matches nothing.
  const searchable = [...needle].length <= TITLE_MAX_CHARS;
  const query = useQuery({
    queryKey: customCatalogKeys.page(access, needle, after),
    queryFn: ({ signal }) => readCustomCatalog(access, after, needle, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: searchable,
  });
  const nextAfter = query.data?.nextAfter ?? null;
  // While a page loads the one before it is shown, and its cursor is not the next page's.
  const settled = !query.isPlaceholderData;
  return {
    query,
    searchable,
    searching: needle !== "",
    page: cursors.length + 1,
    /** Moves one page forward or back; ignored while a page loads, so a cursor is never used twice. */
    goTo: (page: number) => {
      if (!settled) return;
      if (page > cursors.length + 1 && nextAfter) setPaging({ search: needle, cursors: [...cursors, nextAfter] });
      else if (page < cursors.length + 1) setPaging({ search: needle, cursors: cursors.slice(0, page - 1) });
    },
    settled,
  };
}

/** After a rule is defined: the catalog reads its pages again, and the token form's list of rules too. */
export function useCustomRulesChanged(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: customCatalogKeys.all(access) });
    void queryClient.invalidateQueries({ queryKey: ["custom-rules", ...sessionScopeKey(access)] });
  }, [access, queryClient]);
}
