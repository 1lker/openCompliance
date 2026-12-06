import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, loadSession, type WorkspaceAccess } from "../api";
import { hrefForViewSearch } from "../routes/paths";
import {
  buildFindingsRouteSearch,
  mergeUniqueReports,
  parseFindingsRoute,
  sameAccess,
  type DetailState,
  type FindingsTab,
  type FindingStatus,
  type ListState,
} from "./helpers";
import { getExternalFinding, listExternalFindings } from "./transport";
import { useFindingMutations } from "./useFindingMutations";

type SessionVerdict = "scope_changed" | "confirmed_same";
interface SessionCheck {
  settled: Promise<SessionVerdict | "interrupted">;
}

export interface UseExternalFindingsOptions {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation: boolean;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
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
  const { workspaceId, memberId, role } = access;
  const isOperator = role === "operator";
  const isTester = role === "tester";
  const accessKey = `${workspaceId}:${memberId}:${role}`;
  const route = useMemo(() => parseFindingsRoute(search), [search]);
  const activeFindingId = route.findingId ?? route.peekId;
  const showList = route.findingId === null;

  const [listState, setListState] = useState<ListState>({ kind: "loading" });
  const [listAttempt, setListAttempt] = useState(0);
  const [pageCursors, setPageCursors] = useState<Array<string | null>>([null]);

  const [detailState, setDetailState] = useState<DetailState>({ kind: "idle" });
  const [detailAttempt, setDetailAttempt] = useState(0);
  const [reportPaging, setReportPaging] = useState<{ findingId: string | null; page: number }>({
    findingId: null,
    page: 1,
  });
  const reportCursorsRef = useRef<{ findingId: string | null; cursors: Array<number | undefined> }>({
    findingId: null,
    cursors: [undefined],
  });
  const [loadingOlderReports, setLoadingOlderReports] = useState(false);
  const [loadOlderReportsError, setLoadOlderReportsError] = useState("");

  const revalidationRef = useRef<SessionCheck | null>(null);
  const scopeEpochRef = useRef(0);
  const newFindingButtonRef = useRef<HTMLButtonElement>(null);
  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const lastFocusedFindingRef = useRef<string | null>(null);

  const reportPage = reportPaging.findingId === activeFindingId ? reportPaging.page : 1;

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
          const session = await loadSession(AbortSignal.any([signal, AbortSignal.timeout(5_000)]));
          if (signal.aborted || epoch !== scopeEpochRef.current) return "interrupted";
          if (!sameAccess(session, access)) {
            onAccessChange();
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

  const mutations = useFindingMutations({
    workspaceId,
    memberId,
    isOperator,
    isTester,
    route,
    detailState,
    scopeEpochRef,
    revalidateSession,
    onAccessChange,
    onNavigateSearch,
    setListState,
    setDetailState,
    refreshList,
    refreshDetail,
  });
  const { resetCreateForm, resetReportForm } = mutations;

  useEffect(() => {
    scopeEpochRef.current += 1;
    revalidationRef.current = null;
    setListState({ kind: "loading" });
    setPageCursors([null]);
    setDetailState({ kind: "idle" });
    setReportPaging({ findingId: null, page: 1 });
    reportCursorsRef.current = { findingId: null, cursors: [undefined] };
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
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
      setPageCursors([null]);
    }
    setDetailState({ kind: "idle" });
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
    resetReportForm();
    resetCreateForm(true);
  }, [isTester, verifyingNavigation, resetCreateForm, resetReportForm]);

  // Keep cursor trail in sync with URL `after` so Pagination previous/next works cleanly.
  useEffect(() => {
    setPageCursors((current) => {
      if (route.after === null) return [null];
      if (current.includes(route.after)) return current;
      return [...current, route.after];
    });
  }, [route.after]);

  useEffect(() => {
    if (verifyingNavigation || !showList) return;
    const controller = new AbortController();
    const epoch = scopeEpochRef.current;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);

    void listExternalFindings(route.after ?? undefined, signal).then(
      (page) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (page.findings.some((entry) => entry.workspaceId !== workspaceId)) {
          onAccessChange();
          return;
        }
        setListState({
          kind: "ready",
          findings: page.findings,
          nextAfter: page.nextAfter ?? null,
          loadedAt: new Date().toISOString(),
        });
      },
      (failure: unknown) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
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

    return () => controller.abort();
  }, [accessKey, listAttempt, onAccessChange, revalidateSession, route.after, showList, verifyingNavigation, workspaceId]);

  useEffect(() => {
    resetReportForm();
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
  }, [accessKey, activeFindingId, verifyingNavigation, resetReportForm]);

  useEffect(() => {
    if (verifyingNavigation || !activeFindingId) {
      setDetailState({ kind: "idle" });
      return;
    }
    if (reportCursorsRef.current.findingId !== activeFindingId) {
      reportCursorsRef.current = { findingId: activeFindingId, cursors: [undefined] };
    }
    const controller = new AbortController();
    const epoch = scopeEpochRef.current;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    const beforeRevision = reportPage === 1 ? undefined : reportCursorsRef.current.cursors[reportPage - 1];
    setDetailState((current) => (
      current.kind === "ready" && current.details.id === activeFindingId
        ? current
        : { kind: "loading", findingId: activeFindingId }
    ));

    void getExternalFinding(activeFindingId, beforeRevision, signal).then(
      (details) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (details.workspaceId !== workspaceId) {
          onAccessChange();
          return;
        }
        setLoadOlderReportsError("");
        setLoadingOlderReports(false);
        const sortedReports = mergeUniqueReports([], details.reports);
        if (details.nextBeforeRevision != null) {
          reportCursorsRef.current.cursors[reportPage] = details.nextBeforeRevision;
        }
        setDetailState({
          kind: "ready",
          details: { ...details, reports: sortedReports },
          loadedAt: new Date().toISOString(),
        });
      },
      (failure: unknown) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        setLoadingOlderReports(false);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          void revalidateSession(failure, controller.signal);
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          void revalidateSession(failure, controller.signal, { allowNotFound: true }).then((result) => {
            if (controller.signal.aborted || epoch !== scopeEpochRef.current || result !== "confirmed_same") return;
            setDetailState({ kind: "unavailable", findingId: activeFindingId });
            setListState((current) => {
              if (current.kind !== "ready") return current;
              const filtered = current.findings.filter((item) => item.id !== activeFindingId);
              return filtered.length === current.findings.length ? current : { ...current, findings: filtered };
            });
          });
          return;
        }
        setDetailState((current) => {
          if (current.kind === "ready" && current.details.id === activeFindingId) {
            if (reportPage > 1) {
              setLoadOlderReportsError("Could not load older reports. Try again.");
              return current;
            }
            return { ...current, stale: true };
          }
          return { kind: "error", findingId: activeFindingId };
        });
      },
    );

    return () => controller.abort();
  }, [accessKey, activeFindingId, detailAttempt, onAccessChange, reportPage, revalidateSession, verifyingNavigation, workspaceId]);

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

  const pageNumber = useMemo(() => {
    if (route.after === null) return 1;
    const index = pageCursors.indexOf(route.after);
    return index >= 0 ? index + 1 : 2;
  }, [pageCursors, route.after]);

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
    setReportPaging({ findingId: activeFindingId, page: targetPage });
  }, [activeFindingId, detailState, loadingOlderReports, reportPage]);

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

  const closePeek = useCallback(() => {
    if (!route.peekId) return;
    onNavigateSearch(
      buildFindingsRouteSearch({ ...route, findingId: null, peekId: null }),
      { replace: true, settled: true },
    );
  }, [onNavigateSearch, route]);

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
    detailState,
    activeFindingId,
    pageNumber,
    getPageHref,
    listHref,
    reportPage,
    loadingOlderReports,
    loadOlderReportsError,
    newFindingButtonRef,
    detailHeadingRef,
    setSearch: (q: string) => updateFilters({ q }),
    setStatuses: (status: FindingStatus[]) => updateFilters({ status }),
    clearFilters: () => updateFilters({ q: "", status: [] }),
    closePeek,
    setTab,
    retryList: () => {
      setListState({ kind: "loading" });
      refreshList();
    },
    retryDetail: refreshDetail,
    retryRefresh: () => {
      refreshList();
      refreshDetail();
    },
    onReportPageChange: handleReportPageChange,
    createForm: mutations.createForm,
    reportForm: mutations.reportForm,
  };
}
