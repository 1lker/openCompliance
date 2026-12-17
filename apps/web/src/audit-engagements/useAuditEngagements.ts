import { translate } from "../i18n/auditEngagements";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { listAuditEngagements } from "./transport";
import type { AuditEngagement, AuditEngagementListFilters, EngagementListCounts } from "./types";

/** The last answer for one page of the list, kept so that coming back to the list shows it at once. */
type CachedListPage = {
  engagements: AuditEngagement[];
  counts?: EngagementListCounts;
  nextAfter: string | null;
  loadedAt: string;
};

/**
 * Where a page of the list is kept in the workspace's query cache: under the session's scope, so it goes when the
 * workspace, member or role changes, and under the page's filters and cursor.
 */
const listPageKeys = {
  all: (access: WorkspaceAccess) => ["audit-engagements", "list-page", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, filtersKey: string, after: string | undefined) =>
    [...listPageKeys.all(access), filtersKey, after ?? ""] as const,
};

/** Owns the engagements list lifecycle, URL-backed cursor pagination, filters, and access-scope clearing. */
export function useAuditEngagements({
  access,
  verifyingNavigation,
  enabled = true,
  urlAfter,
  filters,
  onAfterChange,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  verifyingNavigation: boolean;
  enabled?: boolean;
  urlAfter?: string;
  filters?: AuditEngagementListFilters;
  onAfterChange: (after?: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const filterQ = filters?.q?.trim() || undefined;
  const filterState = filters?.state || undefined;
  const filterList = filters?.list || undefined;
  const currentFiltersKey = JSON.stringify({ q: filterQ ?? "", state: filterState ?? "", list: filterList ?? "" });
  // An operator who comes back to the list sees the page it last showed while the list is read again behind it.
  // Every other role reads the list first: its engagements can be withdrawn between two visits.
  const [seed] = useState<CachedListPage | undefined>(() => (
    enabled && access.role === "operator"
      ? queryClient.getQueryData<CachedListPage>(listPageKeys.page(access, currentFiltersKey, urlAfter))
      : undefined
  ));
  const [engagements, setEngagements] = useState<AuditEngagement[]>(seed?.engagements ?? []);
  const [counts, setCounts] = useState<EngagementListCounts | undefined>(seed?.counts);
  const [cursors, setCursors] = useState<string[]>(() => (urlAfter ? [urlAfter] : []));
  const [nextAfter, setNextAfter] = useState<string | null>(seed?.nextAfter ?? null);
  const [loadedAt, setLoadedAt] = useState<string | undefined>(seed?.loadedAt);
  const [loading, setLoading] = useState(!seed);
  const [loadingPage, setLoadingPage] = useState(false);
  const [fetchedFiltersKey, setFetchedFiltersKey] = useState<string | null>(seed ? currentFiltersKey : null);
  const [stale, setStale] = useState(false);
  const [unavailableForRole, setUnavailableForRole] = useState(access.role === "tester");
  const [errorMessage, setErrorMessage] = useState("");
  const [attempt, setAttempt] = useState(0);

  const controllerRef = useRef<AbortController | null>(null);
  const fetchIdRef = useRef(0);
  const hasLoadedRef = useRef(Boolean(seed));
  /** True until the first read after a mount that started from a kept page: that read does not mark the list busy. */
  const quietReadRef = useRef(Boolean(seed));
  const cursorsRef = useRef(cursors);
  cursorsRef.current = cursors;
  const committedAfterRef = useRef<string | undefined>(urlAfter);
  const failedTurnRef = useRef<string[] | null>(null);
  const urlAfterRef = useRef(urlAfter);
  urlAfterRef.current = urlAfter;
  const onAfterChangeRef = useRef(onAfterChange);
  onAfterChangeRef.current = onAfterChange;
  const prevEffectDepsRef = useRef<{
    access: WorkspaceAccess;
    attempt: number;
    enabled: boolean;
    verifyingNavigation: boolean;
    filterQ?: string;
    filterState?: AuditEngagementListFilters["state"];
    filterList?: AuditEngagementListFilters["list"];
  } | null>(null);

  const clearListState = useCallback(() => {
    queryClient.removeQueries({ queryKey: ["audit-engagements", "list-page"] });
    hasLoadedRef.current = false;
    cursorsRef.current = [];
    committedAfterRef.current = undefined;
    failedTurnRef.current = null;
    setEngagements([]);
    setCounts(undefined);
    setCursors([]);
    setNextAfter(null);
    setLoadedAt(undefined);
    setFetchedFiltersKey(null);
    setLoadingPage(false);
    setStale(false);
    setErrorMessage("");
  }, [queryClient]);

  const handleAuthFailure = useCallback(
    (error?: ApiError) => {
      clearListState();
      onAccessChange(error);
    },
    [clearListState, onAccessChange],
  );

  const memberKey = `${access.workspaceId}\0${access.memberId}\0${access.role}`;
  const prevMemberKeyRef = useRef(memberKey);
  useEffect(() => {
    // On mount the list is already empty, or holds the page kept for this same member.
    if (prevMemberKeyRef.current === memberKey) return;
    prevMemberKeyRef.current = memberKey;
    quietReadRef.current = false;
    clearListState();
    setLoading(true);
    setUnavailableForRole(access.role === "tester");
  }, [access.role, clearListState, memberKey]);

  useLayoutEffect(() => {
    if (!verifyingNavigation) return;
    controllerRef.current?.abort();
    // Operators can read every engagement in their workspace, including revoked ones.
    if (access.role === "operator") {
      setLoadingPage(false);
      return;
    }
    clearListState();
    setLoading(true);
  }, [access.role, clearListState, verifyingNavigation]);

  const runFetch = useCallback((targetCursors: string[], isTurn: boolean) => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    const fetchId = ++fetchIdRef.current;

    const targetAfter = targetCursors.at(-1);
    const quiet = quietReadRef.current;
    quietReadRef.current = false;
    setLoading(!hasLoadedRef.current);
    setLoadingPage(hasLoadedRef.current && !quiet);
    setErrorMessage("");
    setStale(false);
    setUnavailableForRole(false);
    if (!isTurn) failedTurnRef.current = null;

    void listAuditEngagements(
      targetAfter,
      withRequestTimeout(controller.signal),
      filterQ || filterState || filterList ? { q: filterQ, state: filterState, list: filterList } : undefined,
    ).then(
      (pageData) => {
        if (controller.signal.aborted || fetchIdRef.current !== fetchId) return;
        if (!sameMemberScope(pageData.access, access)) {
          handleAuthFailure();
          return;
        }
        hasLoadedRef.current = true;
        cursorsRef.current = targetCursors;
        committedAfterRef.current = targetAfter;
        failedTurnRef.current = null;
        setCursors(targetCursors);
        setEngagements(pageData.engagements);
        setCounts(pageData.counts);
        setNextAfter(pageData.nextAfter ?? null);
        const readAt = new Date().toISOString();
        setLoadedAt(readAt);
        if (access.role === "operator") {
          queryClient.setQueryData<CachedListPage>(listPageKeys.page(access, currentFiltersKey, targetAfter), {
            engagements: pageData.engagements,
            counts: pageData.counts,
            nextAfter: pageData.nextAfter ?? null,
            loadedAt: readAt,
          });
        }
        setFetchedFiltersKey(currentFiltersKey);
        setLoading(false);
        setLoadingPage(false);
        setErrorMessage("");
        setStale(false);
        if (isTurn && targetAfter !== urlAfterRef.current) {
          onAfterChangeRef.current(targetAfter);
        }
      },
      (failure: unknown) => {
        if (controller.signal.aborted || fetchIdRef.current !== fetchId) return;
        if (isAuthError(failure)) {
          handleAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          clearListState();
          setLoading(false);
          setUnavailableForRole(true);
          return;
        }
        setLoading(false);
        setLoadingPage(false);
        if (isTurn) {
          failedTurnRef.current = targetCursors;
          setErrorMessage(translate("couldNotLoadThatPageOfAuditEngagements"));
        } else if (hasLoadedRef.current) {
          setStale(true);
        } else {
          setErrorMessage(translate("couldNotLoadAuditEngagements"));
        }
      },
    );
  }, [access, clearListState, currentFiltersKey, filterList, filterQ, filterState, handleAuthFailure, queryClient]);

  useEffect(() => {
    const prev = prevEffectDepsRef.current;
    const filtersChanged = prev !== null
      && (prev.filterQ !== filterQ || prev.filterState !== filterState || prev.filterList !== filterList);
    const onlyUrlAfterChanged = prev !== null
      && prev.access === access
      && prev.attempt === attempt
      && prev.enabled === enabled
      && prev.verifyingNavigation === verifyingNavigation
      && !filtersChanged;
    prevEffectDepsRef.current = { access, attempt, enabled, verifyingNavigation, filterQ, filterState, filterList };

    if (!enabled || verifyingNavigation) {
      controllerRef.current?.abort();
      setLoadingPage(false);
      failedTurnRef.current = null;
      return;
    }
    if (access.role === "tester") {
      controllerRef.current?.abort();
      setLoading(false);
      setLoadingPage(false);
      setUnavailableForRole(true);
      return;
    }
    if (onlyUrlAfterChanged && hasLoadedRef.current && urlAfter === committedAfterRef.current) {
      return;
    }

    const nextCursors = filtersChanged || !urlAfter
      ? []
      : cursorsRef.current.at(-1) === urlAfter
        ? cursorsRef.current
        : cursorsRef.current.includes(urlAfter)
          ? cursorsRef.current.slice(0, cursorsRef.current.indexOf(urlAfter) + 1)
          : [urlAfter];
    if (filtersChanged && urlAfter) {
      onAfterChangeRef.current(undefined);
    }
    if (nextCursors !== cursorsRef.current) {
      cursorsRef.current = nextCursors;
      committedAfterRef.current = nextCursors.at(-1);
      setCursors(nextCursors);
    }

    runFetch(nextCursors, false);
  }, [access, attempt, enabled, filterList, filterQ, filterState, runFetch, urlAfter, verifyingNavigation]);

  useEffect(() => () => {
    controllerRef.current?.abort();
  }, []);

  const reloadEngagements = useCallback(() => {
    failedTurnRef.current = null;
    setAttempt((value) => value + 1);
  }, []);

  const retryEngagements = useCallback(() => {
    if (failedTurnRef.current) {
      runFetch(failedTurnRef.current, true);
      return;
    }
    setAttempt((value) => value + 1);
  }, [runFetch]);

  const prependEngagement = useCallback((created: AuditEngagement) => {
    queryClient.removeQueries({ queryKey: ["audit-engagements", "list-page"] });
    hasLoadedRef.current = true;
    cursorsRef.current = [];
    committedAfterRef.current = undefined;
    failedTurnRef.current = null;
    setCursors([]);
    setEngagements((prev) => [created, ...prev.filter((item) => item.id !== created.id)]);
  }, [queryClient]);

  const removeStaleEngagement = useCallback((missingId: string) => {
    setEngagements((prev) => {
      if (!prev.some((item) => item.id === missingId)) return prev;
      failedTurnRef.current = null;
      setAttempt((value) => value + 1);
      return prev.filter((item) => item.id !== missingId);
    });
  }, []);

  const page = cursors.length + 1;
  const hasMore = nextAfter !== null;
  const filtersPending = Boolean(loadedAt && (loadingPage || fetchedFiltersKey !== currentFiltersKey));

  const goToPage = useCallback((target: number) => {
    if (loadingPage) return;
    const currentCursors = cursorsRef.current;
    const currentPage = currentCursors.length + 1;
    if (target > currentPage && nextAfter) {
      runFetch([...currentCursors, nextAfter], true);
    } else if (target < currentPage) {
      runFetch(currentCursors.slice(0, Math.max(0, target - 1)), true);
    }
  }, [loadingPage, nextAfter, runFetch]);

  return {
    engagements,
    counts,
    page,
    hasMore,
    loadedAt,
    loading,
    loadingPage,
    filtersPending,
    stale,
    unavailableForRole,
    errorMessage,
    reloadEngagements,
    retryEngagements,
    prependEngagement,
    removeStaleEngagement,
    goToPage,
    handleAuthFailure,
  };
}
