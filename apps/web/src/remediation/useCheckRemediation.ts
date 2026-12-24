import { useTranslation } from "react-i18next";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { Check, WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { mergeScheduleRuns, selectEligibleProofCandidates } from "./selectors";
import {
  findRemediationForCheck,
  loadScheduleRuns,
  RemediationTimeoutError,
} from "./transport";
import type {
  ActionFeedback,
  CheckLoadState,
  EligibleProofCandidate,
  RemediationCheckRef,
  RunsFetchErrorKind,
} from "./types";
import { useRemediationAuth } from "./useRemediationAuth";
import { useRemediationMutations } from "./useRemediationMutations";

export interface UseCheckRemediationOptions {
  check: Check;
  checks: readonly RemediationCheckRef[];
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  enabled?: boolean;
}

export function useCheckRemediation({
  check,
  checks,
  access,
  onAccessChange,
  enabled = true,
}: UseCheckRemediationOptions) {
  const isOperator = access.role === "operator";
  const queryClient = useQueryClient();
  const remediationKey = useMemo(
    () => ["github-remediation", ...sessionScopeKey(access), check.id] as const,
    [access, check.id],
  );
  const remediationKeyRef = useRef(remediationKey);
  remediationKeyRef.current = remediationKey;
  const scopeToken = enabled && isOperator ? JSON.stringify(remediationKey) : "";

  const initialStateForScope = (): CheckLoadState => {
    if (!enabled || !isOperator) return { kind: "loading" };
    const cached = queryClient.getQueryData<CheckLoadState>(remediationKey);
    return cached ?? { kind: "loading" };
  };

  const [activeScope, setActiveScope] = useState(scopeToken);
  const [state, setState] = useState<CheckLoadState>(initialStateForScope);
  const [attempt, setAttempt] = useState(0);
  const [editing, setEditing] = useState(false);
  const [loadingPrimary, setLoadingPrimary] = useState(false);
  const [loadingOlderRemediations, setLoadingOlderRemediations] = useState(false);
  const [loadingOlderRuns, setLoadingOlderRuns] = useState(false);
  const [refreshingRuns, setRefreshingRuns] = useState(false);
  const [runsFetchError, setRunsFetchError] = useState<RunsFetchErrorKind>(null);
  const [runsRetryMode, setRunsRetryMode] = useState<"reload" | "older" | "fresh">("fresh");
  const { t } = useTranslation("security-operations");
  const [feedback, setFeedback] = useState<ActionFeedback>();

  const scopeChanged = activeScope !== scopeToken;
  const effectiveState = scopeChanged ? initialStateForScope() : state;
  if (scopeChanged) {
    setActiveScope(scopeToken);
    setState(effectiveState);
    setAttempt(0);
    setEditing(false);
    setLoadingPrimary(false);
    setLoadingOlderRemediations(false);
    setLoadingOlderRuns(false);
    setRefreshingRuns(false);
    setRunsFetchError(null);
    setRunsRetryMode("fresh");
    setFeedback(undefined);
  }

  const stateKindRef = useRef<CheckLoadState["kind"]>(effectiveState.kind);
  stateKindRef.current = effectiveState.kind;
  const reloading = effectiveState.kind === "ready" && loadingPrimary;

  const lifetime = useRef<AbortController | null>(null);
  const lookupControllerRef = useRef<AbortController | null>(null);
  const lookupSeqRef = useRef(0);
  const olderRemControllerRef = useRef<AbortController | null>(null);
  const olderRemSeqRef = useRef(0);
  const runsControllerRef = useRef<AbortController | null>(null);
  const runsSeqRef = useRef(0);

  const onPermissionDenied = useCallback(() => {
    setState((previous) => (previous.kind === "ready" ? previous : { kind: "denied" }));
    setRunsFetchError("error");
    setFeedback({
      status: "warning",
      source: "permission",
      title: "remediation.accessRequired",
    });
  }, []);

  const {
    nextRequestGen,
    recordConfirmedSuccess,
    isGenCurrent,
    handleAuthError,
  } = useRemediationAuth(access, onAccessChange, onPermissionDenied);

  const {
    busyMutation,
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
    assignErrorKey: "remediation.saveOwnershipError",
    verifyFallbackKey: "remediation.attachError",
  });

  const cancelPrimaryLookup = useCallback(() => {
    lookupControllerRef.current?.abort();
    lookupSeqRef.current += 1;
    setLoadingPrimary(false);
  }, []);

  const reload = useCallback(() => {
    olderRemControllerRef.current?.abort();
    olderRemSeqRef.current += 1;
    runsControllerRef.current?.abort();
    runsSeqRef.current += 1;
    setLoadingOlderRemediations(false);
    setLoadingOlderRuns(false);
    setRefreshingRuns(false);
    setFeedback(undefined);
    setAttempt((value) => value + 1);
  }, []);

  useEffect(() => {
    const mountController = new AbortController();
    lifetime.current = mountController;
    return () => {
      mountController.abort();
      lookupControllerRef.current?.abort();
      olderRemControllerRef.current?.abort();
      runsControllerRef.current?.abort();
      abortMutations();
    };
  }, [abortMutations, scopeToken]);

  useEffect(() => {
    if (!enabled || !isOperator) return;
    lookupControllerRef.current?.abort();
    const controller = new AbortController();
    lookupControllerRef.current = controller;
    const reqId = ++lookupSeqRef.current;
    const startedGen = nextRequestGen();
    const mountSignal = lifetime.current?.signal;
    const reqSignal = mountSignal ? AbortSignal.any([mountSignal, controller.signal]) : controller.signal;
    const isCurrent = () => (
      !reqSignal.aborted
      && !lifetime.current?.signal.aborted
      && reqId === lookupSeqRef.current
      && isGenCurrent(startedGen)
    );

    olderRemControllerRef.current?.abort();
    olderRemSeqRef.current += 1;
    runsControllerRef.current?.abort();
    runsSeqRef.current += 1;
    setLoadingOlderRemediations(false);
    setLoadingOlderRuns(false);
    setRefreshingRuns(false);
    setEditing(false);
    setFeedback(undefined);
    setLoadingPrimary(true);
    const cached = queryClient.getQueryData<CheckLoadState>(remediationKeyRef.current);
    setState((previous) => (previous.kind === "ready" ? previous : cached ?? { kind: "loading" }));

    void Promise.all([
      findRemediationForCheck(check.id, access.workspaceId, access.memberId, reqSignal),
      loadScheduleRuns(access.workspaceId, access.memberId, reqSignal),
    ]).then(
      ([remediationResult, scheduleResult]) => {
        if (
          lifetime.current?.signal.aborted
          || reqSignal.aborted
          || reqId !== lookupSeqRef.current
          || !isGenCurrent(startedGen)
        ) return;
        setLoadingPrimary(false);
        if (
          remediationResult.status === "scope_mismatch"
          || scheduleResult.status === "scope_mismatch"
        ) {
          queryClient.removeQueries({ queryKey: remediationKeyRef.current, exact: true });
          setState({ kind: "error", timedOut: false });
          onAccessChange();
          return;
        }
        recordConfirmedSuccess(startedGen);
        setRunsFetchError(null);
        setRunsRetryMode("fresh");
        if (remediationResult.status === "unavailable") {
          const nextState: CheckLoadState = { kind: "unavailable" };
          queryClient.setQueryData<CheckLoadState>(remediationKeyRef.current, nextState);
          setState(nextState);
          return;
        }

        const runs = scheduleResult.status === "ready" ? scheduleResult.runs : [];
        const runsComplete = scheduleResult.status === "ready" ? scheduleResult.complete : true;
        const runsNextBefore = scheduleResult.status === "ready" ? scheduleResult.nextBefore : null;

        let nextState: CheckLoadState;
        if (remediationResult.status === "found") {
          nextState = {
            kind: "ready",
            remediationStatus: "found",
            remediationNextBefore: null,
            task: remediationResult.task,
            runs,
            runsComplete,
            runsNextBefore,
          };
        } else if (remediationResult.status === "incomplete") {
          nextState = {
            kind: "ready",
            remediationStatus: "incomplete",
            remediationNextBefore: remediationResult.nextBefore,
            task: null,
            runs,
            runsComplete,
            runsNextBefore,
          };
        } else {
          nextState = {
            kind: "ready",
            remediationStatus: "absent",
            remediationNextBefore: null,
            task: null,
            runs,
            runsComplete,
            runsNextBefore,
          };
        }
        queryClient.setQueryData<CheckLoadState>(remediationKeyRef.current, nextState);
        setState(nextState);
      },
      (failure: unknown) => {
        if (
          lifetime.current?.signal.aborted
          || reqSignal.aborted
          || reqId !== lookupSeqRef.current
          || !isGenCurrent(startedGen)
        ) return;
        setLoadingPrimary(false);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          queryClient.removeQueries({ queryKey: remediationKeyRef.current, exact: true });
          void handleAuthError(failure, reqSignal, isCurrent);
          return;
        }
        const timedOut = failure instanceof RemediationTimeoutError;
        if (stateKindRef.current === "ready") {
          setRunsFetchError(timedOut ? "timeout" : "error");
          setRunsRetryMode("reload");
          setFeedback({
            status: "error",
            source: "remediations",
            title: timedOut ? "remediation.lookupTimeout" : "remediation.refreshError",
            retryAction: "reload",
          });
          return;
        }
        setState({ kind: "error", timedOut });
      },
    );

    return () => {
      controller.abort();
    };
  }, [
    access.memberId,
    access.workspaceId,
    attempt,
    check.id,
    enabled,
    handleAuthError,
    isGenCurrent,
    isOperator,
    nextRequestGen,
    onAccessChange,
    queryClient,
    recordConfirmedSuccess,
    scopeToken,
  ]);

  const ready = effectiveState.kind === "ready" ? effectiveState : null;
  const task = ready?.task ?? null;
  const runs = ready?.runs ?? [];
  const runsComplete = ready?.runsComplete ?? true;

  const failureRun = useMemo(
    () => runs.find((run) => (
      task
        ? run.id === task.failureRunId
        : run.result === "failed" && (run.checks !== undefined
          ? run.checks.some((linked) => linked.id === check.id && linked.status === "failed")
          : check.status === "failed" && run.checkIds.includes(check.id))
    )) ?? null,
    [check.id, check.status, runs, task],
  );

  const failureRunId = task?.failureRunId ?? failureRun?.id ?? null;
  const observedAt = task?.observedAt ?? failureRun?.observedAt ?? check.checkedAt;
  const isRemediationIncomplete = ready?.remediationStatus === "incomplete";
  const isFailureRunLookupIncomplete = ready !== null
    && ready.remediationStatus === "absent"
    && failureRun === null
    && !ready.runsComplete;
  const isUnconfirmedNonScheduled = ready !== null
    && ready.remediationStatus === "absent"
    && failureRun === null
    && ready.runsComplete
    && runsFetchError !== null;
  const isConfirmedNonScheduled = ready !== null
    && ready.remediationStatus === "absent"
    && failureRun === null
    && ready.runsComplete
    && runsFetchError === null;
  const canRenderPanels = ready !== null
    && !isRemediationIncomplete
    && (task !== null || failureRun !== null);

  const eligibleCandidates = useMemo(
    () => (task ? selectEligibleProofCandidates(task, failureRun, runs, checks) : []),
    [checks, failureRun, runs, task],
  );

  async function continueRemediationSearch() {
    const baseSignal = lifetime.current?.signal;
    if (!baseSignal || baseSignal.aborted || !ready?.remediationNextBefore) return;
    cancelPrimaryLookup();
    olderRemControllerRef.current?.abort();
    const subController = new AbortController();
    olderRemControllerRef.current = subController;
    const reqId = ++olderRemSeqRef.current;
    const startedGen = nextRequestGen();
    const reqSignal = AbortSignal.any([baseSignal, subController.signal]);
    const isCurrent = () => !reqSignal.aborted && reqId === olderRemSeqRef.current && isGenCurrent(startedGen);

    setLoadingOlderRemediations(true);
    setFeedback(undefined);

    try {
      const nextResult = await findRemediationForCheck(
        check.id,
        access.workspaceId,
        access.memberId,
        reqSignal,
        { startBefore: ready.remediationNextBefore },
      );
      if (
        baseSignal.aborted
        || subController.signal.aborted
        || reqId !== olderRemSeqRef.current
        || !isGenCurrent(startedGen)
      ) return;
      if (nextResult.status === "scope_mismatch") {
        onAccessChange();
        return;
      }
      recordConfirmedSuccess(startedGen);
      if (nextResult.status === "unavailable") {
        setState({ kind: "unavailable" });
        return;
      }
      setState((current) => {
        if (current.kind !== "ready") return current;
        if (nextResult.status === "found") {
          return {
            ...current,
            remediationStatus: "found",
            remediationNextBefore: null,
            task: nextResult.task,
          };
        }
        if (nextResult.status === "incomplete") {
          return {
            ...current,
            remediationStatus: "incomplete",
            remediationNextBefore: nextResult.nextBefore,
            task: null,
          };
        }
        return {
          ...current,
          remediationStatus: "absent",
          remediationNextBefore: null,
          task: null,
        };
      });
    } catch (failure) {
      if (
        baseSignal.aborted
        || subController.signal.aborted
        || reqId !== olderRemSeqRef.current
        || !isGenCurrent(startedGen)
      ) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        void handleAuthError(failure, reqSignal, isCurrent);
      } else {
        const timedOut = failure instanceof RemediationTimeoutError;
        setFeedback({
          status: "error",
          source: "remediations",
          title: timedOut ? "remediation.lookupTimeout" : "remediation.loadOlderError",
          retryAction: "older_remediations",
        });
      }
    } finally {
      if (!baseSignal.aborted && reqId === olderRemSeqRef.current) {
        setLoadingOlderRemediations(false);
      }
    }
  }

  async function fetchCheckScheduleRuns(mode: "older" | "fresh") {
    const baseSignal = lifetime.current?.signal;
    if (!baseSignal || baseSignal.aborted || !ready) return;
    if (mode === "older" && !ready.runsNextBefore) return;

    cancelPrimaryLookup();
    runsControllerRef.current?.abort();
    const runController = new AbortController();
    runsControllerRef.current = runController;
    const reqId = ++runsSeqRef.current;
    const startedGen = nextRequestGen();
    const reqSignal = AbortSignal.any([baseSignal, runController.signal]);
    const isCurrent = () => !reqSignal.aborted && reqId === runsSeqRef.current && isGenCurrent(startedGen);

    setLoadingOlderRuns(mode === "older");
    setRefreshingRuns(mode === "fresh");
    setFeedback(undefined);
    try {
      const result = await loadScheduleRuns(
        access.workspaceId,
        access.memberId,
        reqSignal,
        mode === "older" && ready.runsNextBefore ? { startBefore: ready.runsNextBefore } : undefined,
      );
      if (
        baseSignal.aborted
        || runController.signal.aborted
        || reqId !== runsSeqRef.current
        || !isGenCurrent(startedGen)
      ) return;
      if (result.status === "scope_mismatch") {
        onAccessChange();
        return;
      }
      recordConfirmedSuccess(startedGen);
      setRunsFetchError(null);
      setRunsRetryMode("fresh");
      if (result.status === "ready") {
        setState((current) => (current.kind === "ready"
          ? {
            ...current,
            runs: mode === "older" ? mergeScheduleRuns(current.runs, result.runs) : result.runs,
            runsComplete: result.complete,
            runsNextBefore: result.nextBefore,
          }
          : current));
      }
    } catch (failure) {
      if (
        baseSignal.aborted
        || runController.signal.aborted
        || reqId !== runsSeqRef.current
        || !isGenCurrent(startedGen)
      ) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        void handleAuthError(failure, reqSignal, isCurrent);
      } else {
        const timedOut = failure instanceof RemediationTimeoutError;
        setRunsFetchError(timedOut ? "timeout" : "error");
        setRunsRetryMode(mode);
        setFeedback({
          status: "error",
          source: "runs",
          title: timedOut ? "remediation.runsTimeout" : "remediation.runsLoadError",
          retryAction: mode === "older" ? "older_runs" : "fresh_runs",
        });
      }
    } finally {
      if (!baseSignal.aborted && reqId === runsSeqRef.current) {
        setLoadingOlderRuns(false);
        setRefreshingRuns(false);
      }
    }
  }

  async function submitOwner(ownerMemberId: string) {
    if (!ready || !failureRunId || busyMutation !== undefined) return;
    cancelPrimaryLookup();
    await executeAssign(failureRunId, check.id, ownerMemberId, (updated) => {
      const updateReady = (current: CheckLoadState | undefined): CheckLoadState | undefined => (
        current?.kind === "ready"
          ? {
            ...current,
            remediationStatus: "found",
            remediationNextBefore: null,
            task: updated,
          }
          : current
      );
      queryClient.setQueryData<CheckLoadState>(remediationKeyRef.current, updateReady);
      setState((current) => updateReady(current) ?? current);
      setEditing(false);
    });
  }

  async function submitProof(candidate: EligibleProofCandidate) {
    if (!ready || !task || busyMutation !== undefined) return;
    cancelPrimaryLookup();
    await executeVerify(task.id, candidate, (updated) => {
      const updateReady = (current: CheckLoadState | undefined): CheckLoadState | undefined => (
        current?.kind === "ready" ? { ...current, task: updated } : current
      );
      queryClient.setQueryData<CheckLoadState>(remediationKeyRef.current, updateReady);
      setState((current) => updateReady(current) ?? current);
    });
  }

  const evidenceSubBusy = reloading
    || loadingOlderRemediations
    || loadingOlderRuns
    || refreshingRuns
    || busyMutation !== undefined;

  return {
    isOperator,
    state: effectiveState,
    ready,
    task,
    runsComplete,
    runsFetchError,
    runsRetryMode,
    failureRun,
    failureRunId,
    observedAt,
    editing,
    reloading,
    loadingOlderRemediations,
    loadingOlderRuns,
    refreshingRuns,
    busyMutation,
    evidenceSubBusy,
    feedback: feedback && {
      ...feedback,
      title: t(feedback.title),
      description: feedback.description ? t(feedback.description) : undefined,
    },
    isRemediationIncomplete,
    isFailureRunLookupIncomplete,
    isUnconfirmedNonScheduled,
    isConfirmedNonScheduled,
    canRenderPanels,
    eligibleCandidates,
    reload,
    startEditing: () => {
      setFeedback((current) => (
        current?.source === "runs" || current?.source === "remediations" ? current : undefined
      ));
      setEditing(true);
    },
    cancelEditing: () => {
      setFeedback((current) => (
        current?.source === "runs" || current?.source === "remediations" ? current : undefined
      ));
      setEditing(false);
    },
    continueRemediationSearch,
    fetchCheckScheduleRuns,
    submitOwner,
    submitProof,
  };
}

export type CheckRemediationController = ReturnType<typeof useCheckRemediation>;
