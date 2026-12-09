import { keepPreviousData, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { isNotFoundError, type ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { readCustomCatalog, readCustomRule, type CustomCatalogPage, type CustomRuleDetail } from "./transport";

/** Query keys of the catalog's custom rules, all scoped to the signed-in session. */
export const customCatalogKeys = {
  all: (access: WorkspaceAccess) => ["custom-catalog", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, search: string, after: string | null) =>
    [...customCatalogKeys.all(access), search, after] as const,
};

/** Query keys of one custom rule's record, a page of its results at a time. */
export const customRuleKeys = {
  rule: (access: WorkspaceAccess, ruleId: string) => ["custom-rule", ...sessionScopeKey(access), ruleId] as const,
  page: (access: WorkspaceAccess, ruleId: string, after: string | null) => [...customRuleKeys.rule(access, ruleId), after] as const,
};

/**
 * One page read through the query cache. While another page or search loads, and after it fails, the page read last
 * stays shown under the failure, so Pagination and Retry stay in reach. A scope failure (an unreadable or mismatched
 * reply, a missing or hidden record, or 401/403) withdraws every page of `family` at once and settles as unavailable
 * without calling `onAccessChange` automatically; `useQuerySessionScope` forwards 401 and 403 to the shared handler,
 * while an unreadable or mismatched page waits for the person to recheck access by hand.
 */
function useKeptPage<T>(family: QueryKey, queryKey: QueryKey, read: (signal: AbortSignal) => Promise<T>,
  enabled = true) {
  const queryClient = useQueryClient();
  const familyId = JSON.stringify(family);
  const [unavailableScope, setUnavailableScope] = useState<{ scope: string; notFound: boolean } | null>(null);
  const activeUnavailable = unavailableScope?.scope === familyId ? unavailableScope : null;
  const unavailable = activeUnavailable !== null;
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => read(withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: enabled && !unavailable,
  });
  const kept = useRef<{ scope: string; data: T; at: number } | undefined>(undefined);
  if (!unavailable && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { scope: familyId, data: query.data, at: query.dataUpdatedAt };
  }
  const familyRef = useRef(family);
  familyRef.current = family;
  const familyIdRef = useRef(familyId);
  familyIdRef.current = familyId;
  const withdrawnScopeRef = useRef<string | undefined>(undefined);

  const withdraw = useCallback((notFound = false) => {
    withdrawnScopeRef.current = familyIdRef.current;
    kept.current = undefined;
    setUnavailableScope((current) =>
      current?.scope === familyIdRef.current && current.notFound === notFound
        ? current
        : { scope: familyIdRef.current, notFound },
    );
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    // Remove inactive pages immediately; the active page is removed in the passive effect below
    // once useQuery's own effect has applied `enabled: false` to its observer, so removing it does
    // not kick off a second fetch.
    queryClient.removeQueries({ queryKey: familyRef.current, type: "inactive" });
  }, [queryClient]);

  const failure = query.error;
  const failureOutOfScope = failure !== null && isScopeFailure(failure);
  const failureNotFound = isNotFoundError(failure);
  useLayoutEffect(() => {
    if (unavailable || !failureOutOfScope) return;
    withdraw(failureNotFound);
  }, [failureNotFound, failureOutOfScope, unavailable, withdraw]);

  // Runs after useQuery's passive effect has disabled the observer (`enabled: false`), safely
  // purging the active page as well without triggering another read.
  useEffect(() => {
    if (!unavailable) return;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
  }, [unavailable, queryClient]);

  useEffect(() => () => {
    if (withdrawnScopeRef.current === familyIdRef.current) {
      queryClient.removeQueries({ queryKey: familyRef.current });
    }
  }, [queryClient]);

  const outOfScope = unavailable || failureOutOfScope;
  const notFound = activeUnavailable ? activeUnavailable.notFound : failureNotFound;
  const keptForScope = kept.current?.scope === familyId ? kept.current : undefined;
  // A page that failed before it was ever read shows the one read last.
  const shown = outOfScope ? undefined
    : query.data !== undefined ? { data: query.data, at: query.dataUpdatedAt }
      : query.isError ? keptForScope : undefined;
  return {
    query,
    data: shown?.data,
    /** When the data shown was read. */
    loadedAt: shown?.at,
    /** The page the open key read itself: not one shown while it loads, nor one kept after it failed. */
    current: outOfScope || query.isPlaceholderData ? undefined : query.data,
    failure: outOfScope ? null : failure,
    unavailable: outOfScope,
    notFound,
    withdraw,
    retry: () => { if (!outOfScope) void query.refetch(); },
  };
}

/** A page of the catalog's custom rules, with the search it answered. */
type SearchedPage = CustomCatalogPage & { search: string };

/**
 * The catalog's custom rules, one server page at a time. Page n reads after the cursor that ended page n - 1, so
 * the cursors of the pages before the open one are kept; a new search, and clearing one, starts again at page 1.
 */
export function useCustomCatalog(access: WorkspaceAccess, search: string, _onAccessChange?: (error?: ApiError) => void) {
  const needle = search.trim();
  const [paging, setPaging] = useState<{ search: string; cursors: string[] }>({ search: "", cursors: [] });
  if (paging.search !== needle) setPaging({ search: needle, cursors: [] });
  const cursors = paging.search === needle ? paging.cursors : [];
  const after = cursors.at(-1) ?? null;
  // No rule's title or identifier is longer than a title may be, so a longer search matches nothing.
  const searchable = codePointLength(needle) <= TITLE_MAX;
  const page = useKeptPage<SearchedPage>(customCatalogKeys.all(access), customCatalogKeys.page(access, needle, after),
    async (signal) => ({ ...(await readCustomCatalog(access, after, needle, signal)), search: needle }), searchable);
  const nextAfter = page.current?.nextAfter ?? null;
  // While a page loads the one before it is shown, and its cursor is not the next page's.
  const settled = !page.query.isPlaceholderData;
  return {
    ...page,
    searchable,
    searching: needle !== "",
    /**
     * Whether the rules shown answered a search. While another page or search loads, and after it fails, the page
     * shown is one read before, so it is told by its own search, not by the one typed since.
     */
    searched: (searchable && page.data ? page.data.search : needle) !== "",
    page: cursors.length + 1,
    hasMore: nextAfter !== null,
    /** Moves one page forward or back; ignored while a page loads, so a cursor is never used twice. */
    goTo: (target: number) => {
      if (!settled) return;
      if (target > cursors.length + 1 && nextAfter) setPaging({ search: needle, cursors: [...cursors, nextAfter] });
      else if (target < cursors.length + 1) setPaging({ search: needle, cursors: cursors.slice(0, target - 1) });
    },
    settled,
  };
}

/** A custom rule's record with one page of its results, newest first. */
export function useCustomRule(access: WorkspaceAccess, ruleId: string, _onAccessChange?: (error?: ApiError) => void) {
  // Page n of the results reads after the cursor that ended page n - 1.
  const [cursors, setCursors] = useState<string[]>([]);
  const after = cursors.at(-1) ?? null;
  const record = useKeptPage<CustomRuleDetail>(customRuleKeys.rule(access, ruleId), customRuleKeys.page(access, ruleId, after),
    (signal) => readCustomRule(access, ruleId, after, signal));
  const nextAfter = record.current?.nextAfter ?? null;
  const settled = !record.query.isPlaceholderData;
  return {
    ...record,
    page: cursors.length + 1,
    hasMore: nextAfter !== null,
    goTo: (target: number) => {
      if (!settled) return;
      if (target > cursors.length + 1 && nextAfter) setCursors([...cursors, nextAfter]);
      else if (target < cursors.length + 1) setCursors(cursors.slice(0, target - 1));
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
