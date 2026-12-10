import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { mergeScheduleRuns, selectAssignableFailures } from "./selectors";
import {
  loadRemediationPage,
  loadScheduleRuns,
  RemediationTimeoutError,
} from "./transport";
import type {
  ActionFeedback,
  EligibleFailureCandidate,
  EligibleProofCandidate,
  OverviewLoadState,
  RemediationCheckRef,
  RemediationTask,
  RunsFetchErrorKind,
  ScheduleRun,
} from "./types";
import { useRemediationAuth } from "./useRemediationAuth";
import { useRemediationMutations } from "./useRemediationMutations";

export interface UseOverviewRemediationsOptions {
  access: WorkspaceAccess;
  checks: readonly RemediationCheckRef[];
  onAccessChange: (error?: ApiError) => void;
}

export function useOverviewRemediations({
  access,
  checks,
  onAccessChange,
}: UseOverviewRemediationsOptions) {
  const [state, setState] = useState<OverviewLoadState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [loadingPrimary, setLoadingPrimary] = useState(false);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [loadedAt, setLoadedAt] = useState<string>();
  const [busyPage, setBusyPage] = useState<"older" | "latest">();
  const [pageRetryDirection, setPageRetryDirection] = useState<"older" | "latest" | null>(null);

  const stateKindRef = useRef<OverviewLoadState["kind"]>(state.kind);
  stateKindRef.current = state.kind;
  const reloading = state.kind === "ready" && loadingPrimary;
  const [feedback, setFeedback] = useState<ActionFeedback>();
  const [showAssignForm, setShowAssignForm] = useState(false);
  const [activeVerifyTaskId, setActiveVerifyTaskId] = useState<string | null>(null);
  const [runs, setRuns] = useState<ScheduleRun[] | null>(null);
  const [runsError, setRunsError] = useState<RunsFetchErrorKind>(null);
  const [runsRetryMode, setRunsRetryMode] = useState<"older" | "fresh">("fresh");
  const [runsComplete, setRunsComplete] = useState(true);
  const [runsNextBefore, setRunsNextBefore] = useState<string | null>(null);
  const [loadingRuns, setLoadingRuns] = useState(false);
  const [loadingOlderRuns, setLoadingOlderRuns] = useState(false);
  const [selectedFailureKey, setSelectedFailureKey] = useState("");
  const [selectedOwner, setSelectedOwner] = useState("");

  const lifetime = useRef<AbortController | null>(null);
  const pageControllerRef = useRef<AbortController | null>(null);
  const pageSeqRef = useRef(0);
  const runsControllerRef = useRef<AbortController | null>(null);
  const runsSeqRef = useRef(0);

  const onPermissionDenied = useCallback(() => {
    setState((previous) => (previous.kind === "ready" ? previous : { kind: "denied" }));
    setRunsError("error");
    setPageRetryDirection(null);
    setFeedback({
      status: "warning",
      source: "permission",
      title: "Operator access required",
      description: "Only workspace operators can manage GitHub remediations.",
    });
  }, []);

  const {
    nextRequestGen,
    recordConfirmedSuccess,
    isGenCurrent,
    handleAuthError,
  } = useRemediationAuth(access, onAccessChange, onPermissionDenied);

  const {
    busyMutation: busyAction,
    abortMutations,
    executeAssign,
    executeVerify,
  } = useRemediationMutations({
    access,
    lifetime,
    nextRequestGen,
    recordConfirmedSuccess,
    isGenCurrent,
    handleAuthError,
    setFeedback,
    assignErrorTitle: "Could not assign remediation",
    verifyErrorTitle: "Could not verify remediation",
    verifyFallbackDescription: "The verification proof could not be recorded.",
  });

  const cancelScheduleRuns = useCallback((resetData: boolean) => {
    runsControllerRef.current?.abort();
    runsSeqRef.current += 1;
    setLoadingRuns(false);
    setLoadingOlderRuns(false);
    if (resetData) {
      setRuns(null);
      setRunsError(null);
      setRunsRetryMode("fresh");
      setRunsComplete(true);
      setRunsNextBefore(null);
    }
  }, []);

  const fetchScheduleRuns = useCallback(async (options?: { startBefore?: string; append?: boolean }) => {
    const baseSignal = lifetime.current?.signal;
    if (!baseSignal || baseSignal.aborted) return;
    const append = options?.append === true;

    runsControllerRef.current?.abort();
    const runController = new AbortController();
    runsControllerRef.current = runController;
    const reqId = ++runsSeqRef.current;
    const startedGen = nextRequestGen();
    const reqSignal = AbortSignal.any([baseSignal, runController.signal]);
    const isCurrent = () => !reqSignal.aborted && reqId === runsSeqRef.current && isGenCurrent(startedGen);

    setLoadingOlderRuns(append);
    setLoadingRuns(!append);
    setPageRetryDirection(null);
    setFeedback(undefined);
    if (!append) setRunsError(null);

    try {
      const result = await loadScheduleRuns(
        access.workspaceId,
        access.memberId,
        reqSignal,
        options?.startBefore ? { startBefore: options.startBefore } : undefined,
      );
      if (baseSignal.aborted || runController.signal.aborted || reqId !== runsSeqRef.current) return;
      if (result.status === "scope_mismatch") {
        onAccessChange();
        return;
      }
      recordConfirmedSuccess(startedGen);
      if (result.status === "unavailable") {
        setRuns([]);
        setRunsError(null);
        setRunsRetryMode("fresh");
        setRunsComplete(true);
        setRunsNextBefore(null);
        return;
      }
      setRuns((current) => (append && current ? mergeScheduleRuns(current, result.runs) : result.runs));
      setRunsError(null);
      setRunsRetryMode("fresh");
      setRunsComplete(result.complete);
      setRunsNextBefore(result.nextBefore);
    } catch (failure) {
      if (baseSignal.aborted || runController.signal.aborted || reqId !== runsSeqRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        void handleAuthError(failure, reqSignal, isCurrent);
      } else {
        const timedOut = failure instanceof RemediationTimeoutError;
        setRunsError(timedOut ? "timeout" : "error");
        setRunsRetryMode(append ? "older" : "fresh");
        setFeedback({
          status: "error",
          source: "runs",
          title: timedOut ? "Scheduled run lookup timed out" : "Could not load scheduled runs",
          description: timedOut
            ? "Scheduled GitHub runs did not respond before the timeout. Refresh or try again."
            : "Scheduled runs could not be loaded for selection. Try again.",
        });
      }
    } finally {
      if (!baseSignal.aborted && reqId === runsSeqRef.current) {
        setLoadingRuns(false);
        setLoadingOlderRuns(false);
      }
    }
  }, [access.memberId, access.workspaceId, handleAuthError, isGenCurrent, nextRequestGen, onAccessChange, recordConfirmedSuccess]);

  const reload = useCallback(() => {
    pageControllerRef.current?.abort();
    setBusyPage(undefined);
    setPageRetryDirection(null);
    setFeedback(undefined);
    setAttempt((value) => value + 1);
    if (showAssignForm || activeVerifyTaskId !== null) {
      void fetchScheduleRuns({ append: false });
    } else {
      cancelScheduleRuns(true);
    }
  }, [activeVerifyTaskId, cancelScheduleRuns, fetchScheduleRuns, showAssignForm]);

  useEffect(() => {
    const mountController = new AbortController();
    lifetime.current = mountController;
    return () => {
      mountController.abort();
      pageControllerRef.current?.abort();
      runsControllerRef.current?.abort();
      abortMutations();
    };
  }, [abortMutations]);

  useEffect(() => {
    pageControllerRef.current?.abort();
    const controller = new AbortController();
    pageControllerRef.current = controller;
    const reqId = ++pageSeqRef.current;
    const startedGen = nextRequestGen();
    const mountSignal = lifetime.current?.signal;
    const reqSignal = mountSignal ? AbortSignal.any([mountSignal, controller.signal]) : controller.signal;
    const isCurrent = () => (
      !reqSignal.aborted
      && !lifetime.current?.signal.aborted
      && reqId === pageSeqRef.current
      && isGenCurrent(startedGen)
    );

    setBusyPage(undefined);
    setPageRetryDirection(null);
    setFeedback(undefined);
    setRefreshFailed(false);
    setLoadingPrimary(true);
    setState((previous) => (previous.kind === "ready" ? previous : { kind: "loading" }));

    void loadRemediationPage(reqSignal).then(
      (page) => {
        if (lifetime.current?.signal.aborted || reqSignal.aborted || reqId !== pageSeqRef.current) return;
        setLoadingPrimary(false);
        if (page === null) {
          recordConfirmedSuccess(startedGen);
          setState({ kind: "unavailable" });
          return;
        }
        if (page.workspaceId !== access.workspaceId || page.memberId !== access.memberId) {
          onAccessChange();
          return;
        }
        recordConfirmedSuccess(startedGen);
        setRefreshFailed(false);
        setLoadedAt(new Date().toISOString());
        setState({ kind: "ready", page, older: false });
      },
      (failure: unknown) => {
        if (lifetime.current?.signal.aborted || reqSignal.aborted || reqId !== pageSeqRef.current) return;
        setLoadingPrimary(false);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          void handleAuthError(failure, reqSignal, isCurrent);
          return;
        }
        const timedOut = failure instanceof RemediationTimeoutError;
        if (stateKindRef.current === "ready") {
          setRefreshFailed(true);
          return;
        }
        setState({ kind: "error", timedOut });
      },
    );

    return () => {
      controller.abort();
    };
  }, [access.memberId, access.workspaceId, attempt, handleAuthError, isGenCurrent, nextRequestGen, onAccessChange, recordConfirmedSuccess]);

  async function changePage(direction: "older" | "latest") {
    const baseSignal = lifetime.current?.signal;
    if (!baseSignal || baseSignal.aborted || state.kind !== "ready") return;
    const before = direction === "older" ? state.page.nextBefore ?? undefined : undefined;
    if (direction === "older" && !before) return;

    pageControllerRef.current?.abort();
    const pageController = new AbortController();
    pageControllerRef.current = pageController;
    const reqId = ++pageSeqRef.current;
    const startedGen = nextRequestGen();
    const reqSignal = AbortSignal.any([baseSignal, pageController.signal]);
    const isCurrent = () => !reqSignal.aborted && reqId === pageSeqRef.current && isGenCurrent(startedGen);

    setLoadingPrimary(false);
    setBusyPage(direction);
    setPageRetryDirection(null);
    setFeedback(undefined);
    try {
      const next = await loadRemediationPage(reqSignal, before);
      if (baseSignal.aborted || pageController.signal.aborted || reqId !== pageSeqRef.current) return;
      if (next === null) {
        recordConfirmedSuccess(startedGen);
        setRefreshFailed(false);
        setState({ kind: "unavailable" });
        return;
      }
      if (next.workspaceId !== access.workspaceId || next.memberId !== access.memberId) {
        onAccessChange();
        return;
      }
      recordConfirmedSuccess(startedGen);
      setRefreshFailed(false);
      setLoadedAt(new Date().toISOString());
      setState({ kind: "ready", page: next, older: direction === "older" });
    } catch (failure) {
      if (baseSignal.aborted || pageController.signal.aborted || reqId !== pageSeqRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        void handleAuthError(failure, reqSignal, isCurrent);
      } else {
        const timedOut = failure instanceof RemediationTimeoutError;
        setPageRetryDirection(direction);
        setFeedback({
          status: "error",
          source: "remediations",
          title: timedOut ? "Remediation request timed out" : "Could not load remediation tasks",
          description: timedOut
            ? "Remediation history did not respond before the timeout. Try again or use Refresh."
            : "Try loading the remediation history again.",
        });
      }
    } finally {
      if (!baseSignal.aborted && reqId === pageSeqRef.current) {
        setBusyPage(undefined);
      }
    }
  }

  const ready = state.kind === "ready" ? state : null;
  const assignableFailures = useMemo<EligibleFailureCandidate[]>(
    () => (ready && runs ? selectAssignableFailures(runs, ready.page.tasks, checks) : []),
    [checks, ready, runs],
  );
  const selectedFailure = useMemo(
    () => assignableFailures.find((item) => `${item.runId}:${item.checkId}` === selectedFailureKey) ?? null,
    [assignableFailures, selectedFailureKey],
  );

  async function handleCreateAssignment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!ready || !selectedFailure || !selectedOwner || busyAction !== undefined) return;
    pageControllerRef.current?.abort();
    pageSeqRef.current += 1;
    setLoadingPrimary(false);
    await executeAssign(selectedFailure.runId, selectedFailure.checkId, selectedOwner, (saved) => {
      setState((current) => {
        if (current.kind !== "ready") return current;
        const existingIndex = current.page.tasks.findIndex((item) => item.id === saved.id);
        const nextTasks = existingIndex >= 0
          ? current.page.tasks.map((item) => (item.id === saved.id ? saved : item))
          : [saved, ...current.page.tasks];
        return { ...current, page: { ...current.page, tasks: nextTasks } };
      });
      setShowAssignForm(false);
      setSelectedFailureKey("");
    });
  }

  async function handleVerifyTask(task: RemediationTask, candidate: EligibleProofCandidate) {
    if (!ready || busyAction !== undefined) return;
    pageControllerRef.current?.abort();
    pageSeqRef.current += 1;
    setLoadingPrimary(false);
    await executeVerify(task.id, candidate, (verified) => {
      setState((current) => (current.kind === "ready"
        ? {
          ...current,
          page: {
            ...current.page,
            tasks: current.page.tasks.map((item) => (item.id === verified.id ? verified : item)),
          },
        }
        : current));
      setActiveVerifyTaskId(null);
    });
  }

  function toggleAssignForm() {
    const next = !showAssignForm;
    setShowAssignForm(next);
    if (next) void fetchScheduleRuns({ append: false });
    else if (activeVerifyTaskId === null) cancelScheduleRuns(false);
  }

  function toggleVerifyTask(taskId: string) {
    const next = activeVerifyTaskId === taskId ? null : taskId;
    setActiveVerifyTaskId(next);
    if (next !== null) {
      void fetchScheduleRuns({ append: false });
    } else if (!showAssignForm) {
      cancelScheduleRuns(false);
    }
  }

  return {
    state,
    ready,
    reloading,
    refreshFailed,
    loadedAt,
    busyPage,
    pageRetryDirection,
    feedback,
    showAssignForm,
    activeVerifyTaskId,
    runs,
    runsError,
    runsRetryMode,
    runsComplete,
    runsNextBefore,
    loadingRuns,
    loadingOlderRuns,
    selectedFailureKey,
    setSelectedFailureKey,
    selectedFailure,
    selectedOwner,
    setSelectedOwner,
    busyAction,
    assignableFailures,
    reload,
    changePage,
    fetchScheduleRuns,
    toggleAssignForm,
    toggleVerifyTask,
    handleCreateAssignment,
    handleVerifyTask,
  };
}
