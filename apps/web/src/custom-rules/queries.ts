import { keepPreviousData, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { sessionScopeKey } from "../shared/access";
import { isNotFoundError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import {
  readCustomCatalog, readCustomRule, type CustomCatalogEntry, type CustomCatalogPage, type CustomRuleDefinition,
  type CustomRuleDetail,
} from "./transport";

/** Query keys of the catalog's custom rules, all scoped to the signed-in session. */
export const customCatalogKeys = {
  all: (access: WorkspaceAccess) => ["custom-catalog", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, archived: boolean, search: string, after: string | null) =>
    [...customCatalogKeys.all(access), archived, search, after] as const,
};

/** Query keys of one custom rule's record, a page of its results at a time. */
export const customRuleKeys = {
  rule: (access: WorkspaceAccess, ruleId: string) => ["custom-rule", ...sessionScopeKey(access), ruleId] as const,
  page: (access: WorkspaceAccess, ruleId: string, after: string | null) => [...customRuleKeys.rule(access, ruleId), after] as const,
};

/**
 * One page read through the query cache. While another page or search loads, and after it fails, the page read last
 * stays shown under the failure, so Pagination and Retry stay in reach. A scope failure (an unreadable or mismatched
 * reply, a missing or hidden record, or 401/403) withdraws this page and the cached pages of `family` that nothing
 * shows, and settles as unavailable without calling `onAccessChange` automatically; another page of `family` still on
 * screen reports its own failure. `useQuerySessionScope` forwards 401 and 403 to the shared handler, while an unreadable
 * or mismatched page waits for the person to recheck access by hand.
 */
function useKeptPage<T>(family: QueryKey, queryKey: QueryKey, read: (signal: AbortSignal) => Promise<T>,
  enabled = true) {
  const familyId = JSON.stringify(family);
  const { withdrawn, failure: withdrawnFor, withdraw, readByHand } = useScopeWithdrawal({
    queryKey, family, scope: familyId,
  });
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => read(withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: enabled && !withdrawn,
  });
  const kept = useRef<{ scope: string; data: T; at: number } | undefined>(undefined);
  if (withdrawn) {
    kept.current = undefined;
  } else if (query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { scope: familyId, data: query.data, at: query.dataUpdatedAt };
  }
  const keptForScope = kept.current?.scope === familyId ? kept.current : undefined;
  // A page that failed before it was ever read shows the one read last.
  const shown = withdrawn ? undefined
    : query.data !== undefined ? { data: query.data, at: query.dataUpdatedAt }
      : query.isError ? keptForScope : undefined;
  return {
    query,
    data: shown?.data,
    /** When the data shown was read. */
    loadedAt: shown?.at,
    /** The page the open key read itself: not one shown while it loads, nor one kept after it failed. */
    current: withdrawn || query.isPlaceholderData ? undefined : query.data,
    failure: withdrawn ? null : query.error,
    unavailable: withdrawn,
    notFound: withdrawn && isNotFoundError(withdrawnFor),
    withdraw,
    retry: () => { if (!query.isFetching) readByHand(query.refetch); },
  };
}

/**
 * Whether the catalog has a retired rule, read only while `enabled`: undefined until the answer is known, and true
 * when it could not be read, so the way to the retired rules stays.
 */
export function useHasRetiredRules(access: WorkspaceAccess, enabled: boolean): boolean | undefined {
  const query = useQuery({
    queryKey: customCatalogKeys.page(access, true, "", null),
    queryFn: async ({ signal }): Promise<SearchedPage> => ({
      ...(await readCustomCatalog(access, null, "", true, withRequestTimeout(signal))), search: "", archived: true,
    }),
    enabled,
  });
  return query.isError ? true : query.data && query.data.total > 0;
}

/** A page of the catalog's custom rules, with the search it answered and whether it lists the retired rules. */
type SearchedPage = CustomCatalogPage & { search: string; archived: boolean };

/**
 * The catalog's custom rules in use, or with `archived` the retired ones, one server page at a time. Page n reads
 * after the cursor that ended page n - 1, so the cursors of the pages before the open one are kept; a new search,
 * clearing one and switching between the rules in use and the archived ones start again at page 1.
 */
export function useCustomCatalog(access: WorkspaceAccess, search: string, archived = false) {
  const needle = search.trim();
  const family = customCatalogKeys.all(access);
  const scopeId = JSON.stringify([...family, archived]);
  const [paging, setPaging] = useState<{ scope: string; search: string; cursors: string[]; searchedBefore: boolean }>({
    scope: scopeId,
    search: needle,
    cursors: [],
    searchedBefore: needle !== "",
  });
  if (paging.scope !== scopeId) {
    setPaging({ scope: scopeId, search: needle, cursors: [], searchedBefore: needle !== "" });
  } else if (paging.search !== needle) {
    setPaging({
      scope: scopeId,
      search: needle,
      cursors: [],
      searchedBefore: paging.searchedBefore || paging.search !== "" || needle !== "",
    });
  }
  const activePaging = paging.scope === scopeId
    ? paging
    : { scope: scopeId, search: needle, cursors: [], searchedBefore: needle !== "" };
  const cursors = activePaging.search === needle ? activePaging.cursors : [];
  const after = cursors.at(-1) ?? null;
  // No rule's title or identifier is longer than a title may be, so a longer search matches nothing.
  const searchable = codePointLength(needle) <= TITLE_MAX;
  const page = useKeptPage<SearchedPage>(family, customCatalogKeys.page(access, archived, needle, after),
    async (signal) => ({ ...(await readCustomCatalog(access, after, needle, archived, signal)), search: needle, archived }),
    searchable);
  const nextAfter = searchable ? (page.current?.nextAfter ?? null) : null;
  // While a page loads the one before it is shown, and its cursor is not the next page's.
  const settled = !page.query.isPlaceholderData;
  // An earlier non-empty search's page never stands in for a different search or a cleared, uncached search.
  // The unfiltered catalog (`search === ""`) may stay shown while a search loads or fails, counted as all rules.
  const staleSearch = searchable && page.data !== undefined && page.data.search !== "" && page.data.search !== needle;
  // The rules in use never stand in for the archived ones, nor the other way round.
  const otherList = page.data !== undefined && page.data.archived !== archived;
  const data = !searchable || staleSearch || otherList ? undefined : page.data;
  const unfiltered = data !== undefined && data.search === "" && !data.archived;
  const searched = needle !== "" && (!searchable || data?.search === needle);
  const isFetching = searchable && !page.unavailable && page.query.isFetching;
  const searchedBefore = activePaging.searchedBefore || activePaging.search !== "" || needle !== "";
  return {
    ...page,
    data,
    loadedAt: data ? page.loadedAt : undefined,
    current: searchable ? page.current : undefined,
    failure: searchable ? page.failure : null,
    isFetching,
    searchable,
    searching: needle !== "",
    searchedBefore,
    /** Whether the page actually shown is the unfiltered catalog (`search === ""`). */
    unfiltered,
    /**
     * Whether the rules shown answered the search typed now. A kept page from an earlier search is never
     * counted as matching a new search, and the unfiltered page stays counted as all rules.
     */
    searched,
    page: cursors.length + 1,
    hasMore: nextAfter !== null,
    /** Moves one page forward or back; ignored while a page loads, so a cursor is never used twice. */
    goTo: (target: number) => {
      if (!settled) return;
      if (target > cursors.length + 1 && nextAfter) {
        setPaging({
          scope: scopeId,
          search: needle,
          cursors: [...cursors, nextAfter],
          searchedBefore,
        });
      } else if (target < cursors.length + 1) {
        setPaging({
          scope: scopeId,
          search: needle,
          cursors: cursors.slice(0, target - 1),
          searchedBefore,
        });
      }
    },
    settled,
  };
}

/** A custom rule's record with one page of its results, newest first. */
export function useCustomRule(access: WorkspaceAccess, ruleId: string) {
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

/** After a rule is defined, edited or retired: the catalog reads its pages again, and the token form's list of rules too. */
export function useCustomRulesChanged(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: customCatalogKeys.all(access) });
    void queryClient.invalidateQueries({ queryKey: ["custom-rules", ...sessionScopeKey(access)] });
  }, [access, queryClient]);
}

/**
 * After a rule is edited or retired: the saved definition goes at once into every cached page of its record and into
 * the catalog pages that list it. What the server derives from it reads again: the record (whether it is reported),
 * the catalog (which rules match a search, and which are retired) and the token form's list of rules.
 */
export function useCustomRuleSaved(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const changed = useCustomRulesChanged(access);
  return useCallback((rule: CustomRuleDefinition) => {
    const recordKey = customRuleKeys.rule(access, rule.id);
    const state = (entry: CustomCatalogEntry) => (rule.retirement ? "retired" as const : entry.state);
    queryClient.setQueriesData<CustomRuleDetail>({ queryKey: recordKey }, (detail) => detail && {
      ...detail,
      entry: { ...detail.entry, rule, state: state(detail.entry) },
    });
    queryClient.setQueriesData<CustomCatalogPage>({ queryKey: customCatalogKeys.all(access) }, (page) => page && {
      ...page,
      rules: page.rules.map((entry) => (entry.rule.id === rule.id ? { ...entry, rule, state: state(entry) } : entry)),
    });
    void queryClient.invalidateQueries({ queryKey: recordKey });
    changed();
  }, [access, changed, queryClient]);
}

/** After an edit or retirement is refused because the rule changed meanwhile: its record and the lists read again. */
export function useCustomRuleStale(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const changed = useCustomRulesChanged(access);
  return useCallback((ruleId: string) => {
    void queryClient.invalidateQueries({ queryKey: customRuleKeys.rule(access, ruleId) });
    changed();
  }, [access, changed, queryClient]);
}
