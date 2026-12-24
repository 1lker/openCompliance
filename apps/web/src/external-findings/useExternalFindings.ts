import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { loadSession, type WorkspaceAccess } from "../api";
import { hrefForViewSearch } from "../routes/paths";
import { sameAccess } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { ACTIVE_MODAL_SELECTOR } from "../ui/overlay/OverlayPresence";
import {
  findMainContainer,
  findPageFallbackTarget,
  focusFallbackTarget,
  focusRestoredTarget,
} from "../ui/overlay/useRestoreOverlayFocus";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  buildFindingsRouteSearch,
  findingsFilterKey,
  mergeUniqueReports,
  parseFindingsRoute,
  type DetailState,
  type FindingsTab,
  type FindingStatus,
  type ListState,
} from "./helpers";
import { getExternalFinding, listExternalFindings, type Finding } from "./transport";
import { useFindingMutations } from "./useFindingMutations";

type SessionVerdict = "scope_changed" | "confirmed_same";
interface SessionCheck {
  settled: Promise<SessionVerdict | "interrupted">;
}

interface ReportPagingState {
  findingId: string | null;
  loadedPage: number;
  requestPage: number;
  failedPage: number | null;
  attempt: number;
}

export interface UseExternalFindingsOptions {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation: boolean;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}

/** Own list, peek, full-record detail, pagination, URL filter, session revalidation, and focus state. */
export function useExternalFindings({
  access,
  search,
  verifyingNavigation,
  onNavigateSearch,
  onAccessChange,
}: UseExternalFindingsOptions) {
  const { t } = useTranslation("incidents-actions-registers");
  const { workspaceId, memberId, role } = access;
  const isOperator = role === "operator";
  const isTester = role === "tester";
  const accessKey = `${workspaceId}:${memberId}:${role}`;
  const route = useMemo(() => parseFindingsRoute(search), [search]);
  const activeFindingId = route.findingId ?? route.peekId;
  const showList = route.findingId === null;
  const searchQuery = route.q.trim();
  const statusKey = route.status.join(",");
  const filterKey = findingsFilterKey(route.q, route.status);

  const [listState, setListState] = useState<ListState>({ kind: "loading" });
  const [listFetching, setListFetching] = useState(false);
  const [listAttempt, setListAttempt] = useState(0);
  const [pageCursorState, setPageCursorState] = useState<{
    filterKey: string;
    cursors: Array<string | null>;
  }>({ filterKey: "", cursors: [null] });
  const pageCursors = pageCursorState.filterKey === filterKey ? pageCursorState.cursors : [null];

  const [detailState, setDetailState] = useState<DetailState>({ kind: "idle" });
  const [detailAttempt, setDetailAttempt] = useState(0);
  const [reportPaging, setReportPaging] = useState<ReportPagingState>({
    findingId: null,
    loadedPage: 1,
    requestPage: 1,
    failedPage: null,
    attempt: 0,
  });
  const reportCursorsRef = useRef<{ findingId: string | null; cursors: Array<number | undefined> }>({
    findingId: null,
    cursors: [undefined],
  });
  const detailReadyRef = useRef<{ findingId: string | null; loadedPage: number }>({
    findingId: null,
    loadedPage: 1,
  });
  const [loadingOlderReports, setLoadingOlderReports] = useState(false);
  const [loadOlderReportsError, setLoadOlderReportsError] = useState("");

  const revalidationRef = useRef<SessionCheck | null>(null);
  const scopeEpochRef = useRef(0);
  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const lastFocusedFindingRef = useRef<string | null>(null);
  const lastShownPeekIdRef = useRef<string | null>(route.peekId);
  const prevPeekIdRef = useRef<string | null>(route.peekId);
  const pendingTesterCloseFocusIdRef = useRef<string | null>(null);

  const activeReportPaging = reportPaging.findingId === activeFindingId
    ? reportPaging
    : { findingId: activeFindingId, loadedPage: 1, requestPage: 1, failedPage: null, attempt: 0 };
  const reportPage = activeReportPaging.loadedPage;
  const requestedReportPage = activeReportPaging.requestPage;
  const failedReportPage = activeReportPaging.failedPage;
  const reportPageAttempt = activeReportPaging.attempt;

  const revalidateSession = useCallback(async (
    failure: ApiError,
    signal: AbortSignal,
    options?: { allowNotFound?: boolean },
  ): Promise<SessionVerdict> => {
    if (signal.aborted) return "scope_changed";
    const running = revalidationRef.current;
    if (running !== null) {
      if (!options?.allowNotFound) return "scope_changed";
      const verdict = await running.settled;
      if (verdict !== "interrupted") return signal.aborted ? "scope_changed" : verdict;
      return revalidateSession(failure, signal, options);
    }
    const epoch = scopeEpochRef.current;
    const check: SessionCheck = {
      settled: (async () => {
        try {
          const session = await loadSession(withRequestTimeout(signal, SESSION_TIMEOUT_MS));
          if (signal.aborted || epoch !== scopeEpochRef.current) return "interrupted";
          if (!sameAccess(session, access)) {
            // A refused save goes through the session's refusal path, which an open drawer holds with what was
            // typed; the session applies the changed access once that drawer closes.
            onAccessChange(isAuthError(failure) ? failure : undefined);
            return "scope_changed";
          }
          if (failure.status === 404 && options?.allowNotFound) return "confirmed_same";
          onAccessChange(failure);
          return "scope_changed";
        } catch (sessionError) {
          if (signal.aborted || epoch !== scopeEpochRef.current) return "interrupted";
          onAccessChange(sessionError instanceof ApiError ? sessionError : failure);
          return "scope_changed";
        }
      })(),
    };
    revalidationRef.current = check;
    try {
      const verdict = await check.settled;
      return verdict === "interrupted" ? "scope_changed" : verdict;
    } finally {
      if (revalidationRef.current === check) revalidationRef.current = null;
    }
  }, [access, onAccessChange]);

  const refreshList = useCallback(() => setListAttempt((value) => value + 1), []);
  const refreshDetail = useCallback(() => setDetailAttempt((value) => value + 1), []);
  const resetDetailToFirstPage = useCallback((findingId: string) => {
    reportCursorsRef.current = { findingId, cursors: [undefined] };
    detailReadyRef.current = { findingId, loadedPage: 1 };
    setLoadOlderReportsError("");
    setLoadingOlderReports(false);
    setReportPaging((current) => ({
      findingId,
      loadedPage: 1,
      requestPage: 1,
      failedPage: null,
      attempt: current.attempt + 1,
    }));
  }, []);

  const mutations = useFindingMutations({
    workspaceId,
    memberId,
    isOperator,
    isTester,
    route,
    detailState,
    isFirstReportPage: reportPage === 1,
    scopeEpochRef,
    revalidateSession,
    onAccessChange,
    onNavigateSearch,
    setListState,
    setDetailState,
    refreshList,
    refreshDetail,
    resetDetailToFirstPage,
  });
  const { resetCreateForm, resetReportForm } = mutations;

  useEffect(() => {
    scopeEpochRef.current += 1;
    revalidationRef.current = null;
    detailReadyRef.current = { findingId: null, loadedPage: 1 };
    setListState({ kind: "loading" });
    setListFetching(false);
    setPageCursorState({ filterKey: "", cursors: [null] });
    setDetailState({ kind: "idle" });
    setReportPaging({ findingId: null, loadedPage: 1, requestPage: 1, failedPage: null, attempt: 0 });
    reportCursorsRef.current = { findingId: null, cursors: [undefined] };
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
    lastShownPeekIdRef.current = null;
    pendingTesterCloseFocusIdRef.current = null;
    resetCreateForm(true);
    resetReportForm();
  }, [accessKey, resetCreateForm, resetReportForm]);

  useLayoutEffect(() => {
    if (!verifyingNavigation) return;
    if (isTester) {
      // A renewed tester session can have different assignments under the same identity.
      scopeEpochRef.current += 1;
      revalidationRef.current = null;
      setListState({ kind: "loading" });
      setListFetching(false);
      setPageCursorState({ filterKey: "", cursors: [null] });
    }
    detailReadyRef.current = { findingId: null, loadedPage: 1 };
    setDetailState({ kind: "idle" });
    setReportPaging({ findingId: null, loadedPage: 1, requestPage: 1, failedPage: null, attempt: 0 });
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
    resetReportForm();
    resetCreateForm(true);
  }, [isTester, verifyingNavigation, resetCreateForm, resetReportForm]);

  useEffect(() => {
    if (verifyingNavigation || !showList) return;
    const controller = new AbortController();
    const epoch = scopeEpochRef.current;
    const requestedAfter = route.after;
    const statuses = statusKey ? (statusKey.split(",") as FindingStatus[]) : [];
    const signal = withRequestTimeout(controller.signal);
    setListFetching(true);

    void listExternalFindings(
      {
        after: requestedAfter ?? undefined,
        q: searchQuery || undefined,
        status: statuses.length > 0 ? statuses : undefined,
      },
      signal,
    ).then(
      (page) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        setListFetching(false);
        if (page.findings.some((entry) => entry.workspaceId !== workspaceId)) {
          setListState({ kind: "error" });
          onAccessChange();
          return;
        }
        setPageCursorState((current) => {
          const base = current.filterKey === filterKey ? current.cursors : [null];
          if (requestedAfter === null) return { filterKey, cursors: [null] };
          const existingIndex = base.indexOf(requestedAfter);
          if (existingIndex >= 0) return { filterKey, cursors: base.slice(0, existingIndex + 1) };
          return { filterKey, cursors: [...base, requestedAfter] };
        });
        setListState({
          kind: "ready",
          findings: page.findings,
          total: page.total ?? null,
          nextAfter: page.nextAfter ?? null,
          loadedAfter: requestedAfter,
          loadedFilterKey: filterKey,
          loadedAt: new Date().toISOString(),
        });
      },
      (failure: unknown) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        setListFetching(false);
        if (isAuthError(failure)) {
          void revalidateSession(failure, controller.signal);
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          void revalidateSession(failure, controller.signal, { allowNotFound: true }).then((result) => {
            if (!controller.signal.aborted && epoch === scopeEpochRef.current && result === "confirmed_same") {
              setListState({ kind: "unavailable" });
            }
          });
          return;
        }
        setListState((current) => current.kind === "ready" ? { ...current, stale: true } : { kind: "error" });
      },
    );

    return () => {
      controller.abort();
      setListFetching(false);
    };
  }, [
    accessKey,
    filterKey,
    listAttempt,
    onAccessChange,
    revalidateSession,
    route.after,
    searchQuery,
    showList,
    statusKey,
    verifyingNavigation,
    workspaceId,
  ]);

  useEffect(() => {
    resetReportForm();
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
  }, [accessKey, activeFindingId, verifyingNavigation, resetReportForm]);

  useEffect(() => {
    if (verifyingNavigation || !activeFindingId) {
      detailReadyRef.current = { findingId: null, loadedPage: 1 };
      setDetailState({ kind: "idle" });
      return;
    }
    if (reportCursorsRef.current.findingId !== activeFindingId) {
      reportCursorsRef.current = { findingId: activeFindingId, cursors: [undefined] };
    }
    const controller = new AbortController();
    const epoch = scopeEpochRef.current;
    const signal = withRequestTimeout(controller.signal);
    const beforeRevision = requestedReportPage === 1
      ? undefined
      : reportCursorsRef.current.cursors[requestedReportPage - 1];
    const hasLoadedActive = detailReadyRef.current.findingId === activeFindingId;
    const loadedPageForActive = hasLoadedActive ? detailReadyRef.current.loadedPage : 1;
    if (!hasLoadedActive) {
      detailReadyRef.current = { findingId: null, loadedPage: 1 };
      setDetailState({ kind: "loading", findingId: activeFindingId });
    }

    void getExternalFinding(activeFindingId, beforeRevision, signal).then(
      (details) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (details.workspaceId !== workspaceId) {
          setDetailState({ kind: "error", findingId: activeFindingId });
          onAccessChange();
          return;
        }
        setLoadOlderReportsError("");
        setLoadingOlderReports(false);
        const sortedReports = mergeUniqueReports([], details.reports);
        if (details.nextBeforeRevision != null) {
          reportCursorsRef.current.cursors[requestedReportPage] = details.nextBeforeRevision;
        }
        detailReadyRef.current = { findingId: activeFindingId, loadedPage: requestedReportPage };
        setReportPaging((current) => ({
          findingId: activeFindingId,
          loadedPage: requestedReportPage,
          requestPage: requestedReportPage,
          failedPage: null,
          attempt: current.findingId === activeFindingId ? current.attempt : 0,
        }));
        setDetailState((current) => {
          const previousLatest = current.kind === "ready" && current.details.id === activeFindingId
            ? current.latestReport
            : undefined;
          const pageNewest = sortedReports[0];
          const latestReport = requestedReportPage === 1
            ? pageNewest
            : previousLatest && (!pageNewest || previousLatest.revisionNumber >= pageNewest.revisionNumber)
              ? previousLatest
              : pageNewest;
          return {
            kind: "ready",
            details: { ...details, reports: sortedReports },
            latestReport,
            loadedAt: new Date().toISOString(),
          };
        });
      },
      (failure: unknown) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        setLoadingOlderReports(false);
        if (isAuthError(failure)) {
          void revalidateSession(failure, controller.signal);
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          void revalidateSession(failure, controller.signal, { allowNotFound: true }).then((result) => {
            if (controller.signal.aborted || epoch !== scopeEpochRef.current || result !== "confirmed_same") return;
            detailReadyRef.current = { findingId: null, loadedPage: 1 };
            setDetailState({ kind: "unavailable", findingId: activeFindingId });
            setListState((current) => {
              if (current.kind !== "ready") return current;
              const filtered = current.findings.filter((item) => item.id !== activeFindingId);
              return filtered.length === current.findings.length
                ? current
                : {
                    ...current,
                    findings: filtered,
                    total: current.total !== null ? Math.max(0, current.total - 1) : null,
                  };
            });
          });
          return;
        }
        if (hasLoadedActive && requestedReportPage !== loadedPageForActive) {
          setLoadOlderReportsError(t("couldNotLoadOlderReportsTryAgain"));
          setReportPaging((current) => (
            current.findingId === activeFindingId
              ? { ...current, failedPage: requestedReportPage }
              : {
                  findingId: activeFindingId,
                  loadedPage: loadedPageForActive,
                  requestPage: requestedReportPage,
                  failedPage: requestedReportPage,
                  attempt: 0,
                }
          ));
          return;
        }
        if (hasLoadedActive) {
          setDetailState((current) => (
            current.kind === "ready" && current.details.id === activeFindingId
              ? { ...current, stale: true }
              : { kind: "error", findingId: activeFindingId }
          ));
          return;
        }
        detailReadyRef.current = { findingId: null, loadedPage: 1 };
        setDetailState({ kind: "error", findingId: activeFindingId });
      },
    );

    return () => controller.abort();
  }, [
    accessKey,
    activeFindingId,
    detailAttempt,
    onAccessChange,
    reportPageAttempt,
    requestedReportPage,
    revalidateSession,
    verifyingNavigation,
    workspaceId,
  ]);

  // Focus the record page heading when opening a full finding record page (DESIGN.md Pattern 1).
  useEffect(() => {
    if (!route.findingId || verifyingNavigation || detailState.kind !== "ready") return;
    if (lastFocusedFindingRef.current === route.findingId) return;
    lastFocusedFindingRef.current = route.findingId;
    window.requestAnimationFrame(() => detailHeadingRef.current?.focus());
  }, [detailState.kind, route.findingId, verifyingNavigation]);

  useEffect(() => {
    if (!route.findingId) {
      lastFocusedFindingRef.current = null;
    }
  }, [route.findingId]);

  // Remember the last-shown finding across a tester's peek session (including J/K, Previous/Next,
  // and row switches) so post-close verification remounts the refreshed list and returns focus to
  // that row, the first remaining row if removed, or a visible on-page fallback if no rows remain.
  useEffect(() => {
    const prevPeekId = prevPeekIdRef.current;
    prevPeekIdRef.current = route.peekId;
    if (route.peekId !== null) {
      lastShownPeekIdRef.current = route.peekId;
      pendingTesterCloseFocusIdRef.current = null;
      return;
    }
    const closedFromId = lastShownPeekIdRef.current ?? prevPeekId;
    lastShownPeekIdRef.current = null;
    if (isTester && showList && closedFromId !== null && verifyingNavigation) {
      pendingTesterCloseFocusIdRef.current = closedFromId;
    } else if (!showList) {
      pendingTesterCloseFocusIdRef.current = null;
    }
  }, [isTester, route.peekId, showList, verifyingNavigation]);

  useEffect(() => {
    const targetId = pendingTesterCloseFocusIdRef.current;
    if (!targetId) return;
    if (!isTester || !showList || route.peekId !== null) {
      pendingTesterCloseFocusIdRef.current = null;
      return;
    }
    if (verifyingNavigation || listState.kind === "loading") return;
    pendingTesterCloseFocusIdRef.current = null;
    const active = document.activeElement;
    const main = findMainContainer();
    const mainHeading = main?.querySelector<HTMLElement>("h1") ?? null;
    const focusIsRecoverable =
      !active
      || active === document.body
      || active === document.documentElement
      || active === mainHeading;
    if (!focusIsRecoverable) return;
    if (document.querySelector(ACTIVE_MODAL_SELECTOR)) return;
    if (listState.kind === "ready") {
      const visible = listState.findings;
      if (visible.length > 0) {
        const targetIndex = visible.findIndex((item) => item.id === targetId);
        const table = `table[aria-label="${CSS.escape(auditText("findings"))}"]`;
        const rows = document.querySelectorAll<HTMLTableRowElement>(`${table} tbody tr`);
        const targetLink = rows[targetIndex >= 0 ? targetIndex : 0]?.querySelector<HTMLElement>("a[href]")
          ?? document.querySelector<HTMLElement>(`${table} tbody a[href]`);
        if (targetLink && !targetLink.closest("dialog")) {
          focusRestoredTarget(targetLink);
          return;
        }
      }
    }
    const fallbackTarget = findPageFallbackTarget(main);
    if (fallbackTarget) {
      focusFallbackTarget(fallbackTarget);
    }
  }, [isTester, listState, route.peekId, showList, verifyingNavigation]);

  const loadedAfter = listState.kind === "ready" ? listState.loadedAfter : route.after;

  const pageNumber = useMemo(() => {
    if (loadedAfter === null) return 1;
    const index = pageCursors.indexOf(loadedAfter);
    return index >= 0 ? index + 1 : 2;
  }, [loadedAfter, pageCursors]);

  const getPageHref = useCallback((targetPage: number): string => {
    const nextAfter = listState.kind === "ready" ? listState.nextAfter : null;
    let cursor: string | null = null;
    if (targetPage <= 1) {
      cursor = null;
    } else if (targetPage > pageNumber && nextAfter !== null) {
      cursor = nextAfter;
    } else {
      cursor = pageCursors[targetPage - 1] ?? null;
    }
    return hrefForViewSearch(
      buildFindingsRouteSearch({ ...route, findingId: null, peekId: null, after: cursor }),
    );
  }, [listState, pageCursors, pageNumber, route]);

  const handleReportPageChange = useCallback((targetPage: number) => {
    if (!activeFindingId || targetPage < 1 || loadingOlderReports) return;
    if (targetPage > reportPage && detailState.kind === "ready" && detailState.details.nextBeforeRevision == null) {
      return;
    }
    setLoadingOlderReports(true);
    setLoadOlderReportsError("");
    setReportPaging((current) => ({
      findingId: activeFindingId,
      loadedPage: current.findingId === activeFindingId ? current.loadedPage : 1,
      requestPage: targetPage,
      failedPage: null,
      attempt: current.attempt + 1,
    }));
  }, [activeFindingId, detailState, loadingOlderReports, reportPage]);

  const retryDetail = useCallback(() => {
    if (failedReportPage !== null) {
      handleReportPageChange(failedReportPage);
      return;
    }
    refreshDetail();
  }, [failedReportPage, handleReportPageChange, refreshDetail]);

  const updateFilters = useCallback((next: { q?: string; status?: FindingStatus[] }) => {
    onNavigateSearch(
      buildFindingsRouteSearch({
        ...route,
        findingId: null,
        peekId: null,
        after: null,
        q: next.q ?? route.q,
        status: next.status ?? route.status,
      }),
      { replace: true, settled: true },
    );
  }, [onNavigateSearch, route]);

  const openPeek = useCallback((findingId: string) => {
    onNavigateSearch(
      buildFindingsRouteSearch({ ...route, findingId: null, peekId: findingId }),
      { replace: route.peekId !== null, settled: true },
    );
  }, [onNavigateSearch, route]);

  const stepPeek = useCallback((findingId: string) => {
    onNavigateSearch(
      buildFindingsRouteSearch({ ...route, findingId: null, peekId: findingId }),
      { replace: true, settled: !isTester },
    );
  }, [isTester, onNavigateSearch, route]);

  const closePeek = useCallback(() => {
    if (!route.peekId) return;
    onNavigateSearch(
      buildFindingsRouteSearch({ ...route, findingId: null, peekId: null }),
      { unwindPeek: true, settled: !isTester },
    );
  }, [isTester, onNavigateSearch, route]);

  const setTab = useCallback((tab: FindingsTab) => {
    if (!route.findingId) return;
    onNavigateSearch(
      buildFindingsRouteSearch({ ...route, tab }),
      { replace: true, settled: true },
    );
  }, [onNavigateSearch, route]);

  const listHref = useMemo(
    () => hrefForViewSearch(buildFindingsRouteSearch({ ...route, findingId: null, peekId: null })),
    [route],
  );

  return {
    isOperator,
    isTester,
    route,
    listState,
    listFetching,
    detailState,
    activeFindingId,
    pageNumber,
    getPageHref,
    listHref,
    reportPage,
    loadingOlderReports,
    loadOlderReportsError,
    detailHeadingRef,
    setSearch: (q: string) => updateFilters({ q }),
    setStatuses: (status: FindingStatus[]) => updateFilters({ status }),
    clearFilters: () => updateFilters({ q: "", status: [] }),
    openPeek: isTester ? undefined : openPeek,
    stepPeek,
    closePeek,
    setTab,
    retryList: () => {
      setListState({ kind: "loading" });
      refreshList();
    },
    retryDetail,
    retryRefresh: () => {
      refreshList();
      refreshDetail();
    },
    onReportPageChange: handleReportPageChange,
    /** Shows a finding as an edit saved it, in the open record and in the list. */
    applyEditedFinding: (finding: Finding) => {
      setDetailState((current) => (current.kind !== "ready" || current.details.id !== finding.id ? current : {
        ...current,
        details: { ...current.details, ...finding },
        loadedAt: new Date().toISOString(),
      }));
      setListState((current) => (current.kind !== "ready" ? current : {
        ...current,
        findings: current.findings.map((item) => (item.id === finding.id ? { ...item, ...finding } : item)),
      }));
      refreshList();
    },
    refreshDetail,
    createForm: mutations.createForm,
    reportForm: mutations.reportForm,
  };
}
