import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, loadSession, type WorkspaceAccess } from "../api";
import {
  buildFindingsSearch,
  focusNarrowDetail,
  mergeUniqueFindings,
  mergeUniqueReports,
  parseFindingParam,
  sameAccess,
  type DetailState,
  type ListState,
} from "./helpers";
import { getExternalFinding, listExternalFindings, type Finding } from "./transport";
import { useFindingMutations } from "./useFindingMutations";

type SessionVerdict = "scope_changed" | "confirmed_same";
interface SessionCheck {
  settled: Promise<SessionVerdict | "interrupted">;
}

export interface UseExternalFindingsOptions {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation: boolean;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}

/** Own list, detail, pagination, session revalidation, and focus state for External Findings. */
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
  const requestedFindingId = useMemo(() => parseFindingParam(search), [search]);

  const [listState, setListState] = useState<ListState>({ kind: "loading" });
  const [listAttempt, setListAttempt] = useState(0);
  const [loadingMoreFindings, setLoadingMoreFindings] = useState(false);
  const [loadMoreFindingsError, setLoadMoreFindingsError] = useState("");

  const [detailState, setDetailState] = useState<DetailState>({ kind: "idle" });
  const [detailAttempt, setDetailAttempt] = useState(0);
  const [loadingOlderReports, setLoadingOlderReports] = useState(false);
  const [loadOlderReportsError, setLoadOlderReportsError] = useState("");
  const [statusAnnouncement, setStatusAnnouncement] = useState("");

  const revalidationRef = useRef<SessionCheck | null>(null);
  const scopeEpochRef = useRef(0);
  const newFindingButtonRef = useRef<HTMLButtonElement>(null);
  const listHeadingRef = useRef<HTMLHeadingElement>(null);
  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const selectedButtonRef = useRef<HTMLButtonElement>(null);
  const pendingFocusRef = useRef<"detail" | "trigger" | null>(
    requestedFindingId !== null ? "detail" : null,
  );

  const revalidateSession = useCallback(async (
    failure: ApiError,
    signal: AbortSignal,
    options?: { allowNotFound?: boolean },
  ): Promise<SessionVerdict> => {
    if (signal.aborted) return "scope_changed";
    const running = revalidationRef.current;
    if (running !== null) {
      if (!options?.allowNotFound) return "scope_changed";
      // A 404 means "unavailable" only once the session is known to be unchanged, so it
      // waits for the check that is already running instead of assuming the outcome.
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
    detailState,
    scopeEpochRef,
    revalidateSession,
    onAccessChange,
    onNavigateSearch,
    setListState,
    setDetailState,
    refreshList,
    refreshDetail,
    setStatusAnnouncement,
  });
  const { resetCreateForm, resetReportForm } = mutations;

  useEffect(() => {
    scopeEpochRef.current += 1;
    revalidationRef.current = null;
    setListState({ kind: "loading" });
    setLoadingMoreFindings(false);
    setLoadMoreFindingsError("");
    setDetailState({ kind: "idle" });
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
    setStatusAnnouncement("");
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
      setLoadingMoreFindings(false);
      setLoadMoreFindingsError("");
      setStatusAnnouncement("");
    }
    setDetailState({ kind: "idle" });
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
    resetReportForm();
    resetCreateForm(true);
  }, [isTester, verifyingNavigation, resetCreateForm, resetReportForm]);

  useEffect(() => {
    if (verifyingNavigation) return;
    const controller = new AbortController();
    const epoch = scopeEpochRef.current;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);

    void listExternalFindings(undefined, signal).then(
      (page) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (page.findings.some((entry) => entry.workspaceId !== workspaceId)) {
          onAccessChange();
          return;
        }
        setLoadMoreFindingsError("");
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
  }, [accessKey, listAttempt, onAccessChange, revalidateSession, verifyingNavigation, workspaceId]);

  const activeFindingId = requestedFindingId
    ?? (listState.kind === "ready" ? (listState.findings[0]?.id ?? null) : null);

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
    const controller = new AbortController();
    const epoch = scopeEpochRef.current;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    setDetailState((current) => (
      current.kind === "ready" && current.details.id === activeFindingId
        ? current
        : { kind: "loading", findingId: activeFindingId }
    ));

    void getExternalFinding(activeFindingId, undefined, signal).then(
      (details) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (details.workspaceId !== workspaceId) {
          onAccessChange();
          return;
        }
        setDetailState({
          kind: "ready",
          details: { ...details, reports: mergeUniqueReports([], details.reports) },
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
        setDetailState((current) => (
          current.kind === "ready" && current.details.id === activeFindingId
            ? { ...current, stale: true }
            : { kind: "error", findingId: activeFindingId }
        ));
      },
    );

    return () => controller.abort();
  }, [accessKey, activeFindingId, detailAttempt, onAccessChange, revalidateSession, verifyingNavigation, workspaceId]);

  useEffect(() => {
    const target = pendingFocusRef.current;
    if (!target || verifyingNavigation) return;
    if (target === "detail" && detailState.kind === "ready") {
      pendingFocusRef.current = null;
      window.requestAnimationFrame(() => focusNarrowDetail(detailHeadingRef.current));
    } else if (target === "trigger" && listState.kind === "ready") {
      pendingFocusRef.current = null;
      window.requestAnimationFrame(() => {
        if (selectedButtonRef.current) selectedButtonRef.current.focus();
        else listHeadingRef.current?.focus();
      });
    }
  }, [detailState.kind, listState.kind, verifyingNavigation]);

  async function loadMoreFindings() {
    if (listState.kind !== "ready" || listState.nextAfter === null || loadingMoreFindings) return;
    const epoch = scopeEpochRef.current;
    const controller = new AbortController();
    setLoadingMoreFindings(true);
    setLoadMoreFindingsError("");
    try {
      const page = await listExternalFindings(
        listState.nextAfter,
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (epoch !== scopeEpochRef.current) return;
      if (page.findings.some((entry) => entry.workspaceId !== workspaceId)) {
        onAccessChange();
        return;
      }
      setListState((current) => current.kind !== "ready" ? current : {
        ...current,
        findings: mergeUniqueFindings(current.findings, page.findings),
        nextAfter: page.nextAfter ?? null,
        loadedAt: new Date().toISOString(),
        stale: false,
      });
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        await revalidateSession(failure, controller.signal);
        return;
      }
      setLoadMoreFindingsError("Could not load more findings. Try again.");
    } finally {
      if (epoch === scopeEpochRef.current) setLoadingMoreFindings(false);
    }
  }

  async function loadOlderReports() {
    if (detailState.kind !== "ready" || detailState.details.nextBeforeRevision == null || loadingOlderReports) return;
    const findingId = detailState.details.id;
    const epoch = scopeEpochRef.current;
    const controller = new AbortController();
    setLoadingOlderReports(true);
    setLoadOlderReportsError("");
    try {
      const older = await getExternalFinding(
        findingId,
        detailState.details.nextBeforeRevision,
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (epoch !== scopeEpochRef.current || older.id !== findingId) return;
      if (older.workspaceId !== workspaceId) {
        onAccessChange();
        return;
      }
      setDetailState((current) => (current.kind !== "ready" || current.details.id !== findingId) ? current : {
        ...current,
        details: {
          ...current.details,
          reports: mergeUniqueReports(current.details.reports, older.reports),
          nextBeforeRevision: older.nextBeforeRevision ?? null,
        },
        loadedAt: new Date().toISOString(),
        stale: false,
      });
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        await revalidateSession(failure, controller.signal);
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        const result = await revalidateSession(failure, controller.signal, { allowNotFound: true });
        if (result === "confirmed_same" && epoch === scopeEpochRef.current) {
          setDetailState({ kind: "unavailable", findingId });
        }
        return;
      }
      setLoadOlderReportsError("Could not load older reports. Try again.");
    } finally {
      if (epoch === scopeEpochRef.current) setLoadingOlderReports(false);
    }
  }

  return {
    isOperator,
    isTester,
    listState,
    detailState,
    activeFindingId,
    loadingMoreFindings,
    loadMoreFindingsError,
    loadingOlderReports,
    loadOlderReportsError,
    statusAnnouncement,
    setStatusAnnouncement,
    newFindingButtonRef,
    listHeadingRef,
    detailHeadingRef,
    selectedButtonRef,
    selectFinding: (finding: Finding) => {
      const nextSearch = buildFindingsSearch(finding.id);
      if (nextSearch === search) {
        window.requestAnimationFrame(() => focusNarrowDetail(detailHeadingRef.current));
        return;
      }
      pendingFocusRef.current = "detail";
      onNavigateSearch(nextSearch, { replace: false });
    },
    backToFindingsFromDetail: () => {
      if (selectedButtonRef.current) {
        selectedButtonRef.current.focus();
      } else {
        pendingFocusRef.current = "trigger";
        onNavigateSearch(buildFindingsSearch(), { replace: false });
      }
    },
    backToFindingsFromUnavailable: () => {
      pendingFocusRef.current = "trigger";
      onNavigateSearch(buildFindingsSearch(), { replace: true });
    },
    retryList: () => {
      setListState({ kind: "loading" });
      refreshList();
    },
    retryDetail: refreshDetail,
    retryRefresh: () => {
      refreshList();
      refreshDetail();
    },
    loadMoreFindings,
    loadOlderReports,
    createForm: mutations.createForm,
    reportForm: mutations.reportForm,
  };
}
