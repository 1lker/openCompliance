import { auditText } from "../i18n/audit-review";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { loadSession, type Check, type WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { SESSION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { describeWriteError, sameSession } from "./selectors";
import {
  acknowledgementMatchesAccess,
  createReviewFollowUp,
  loadCheckReview,
  recordReviewDisposition,
  resolveReviewFollowUp,
  respondToReviewFollowUp,
  reviewMatchesAccess,
} from "./transport";
import type {
  ActionFeedback,
  ConfirmedReview404,
  ParsedMutationResult,
  RecordedDisposition,
  RequestTracker,
  ReviewLoadState,
  ReviewNotFoundScope,
  ReviewResponse,
  WriteOutcome,
} from "./types";
import { useReviewSnapshots } from "./useReviewSnapshots";
import { useActionToast } from "../ui/feedback";

export function useAuditorReview({
  checkId,
  access,
  confirmed404,
  enabled = true,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
  onResetDrafts,
}: {
  checkId: string;
  access: WorkspaceAccess;
  confirmed404?: ConfirmedReview404;
  enabled?: boolean;
  /** Receives the evidence now on screen and its revision. */
  onEvidenceSynced: (evidence: Check, evidenceRevisionDigest: string) => void;
  onReviewNotFound: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange: (error?: ApiError) => void;
  onResetDrafts?: () => void;
}) {
  const { workspaceId, memberId, role } = access;
  const expectedAccess = useMemo<WorkspaceAccess>(
    () => ({ workspaceId, memberId, role }),
    [workspaceId, memberId, role],
  );
  // The session this review was opened with, presets included: a change of presets alone is a new session.
  const sessionRef = useRef(access);
  sessionRef.current = access;

  const queryClient = useQueryClient();
  const toast = useActionToast();
  const scopeKeyParts = sessionScopeKey(access);
  const scopeToken = enabled ? JSON.stringify([...scopeKeyParts, checkId, confirmed404?.kind ?? "", confirmed404?.navRevision ?? ""]) : "";
  const reviewKey = useMemo(
    () => ["auditor-review", ...sessionScopeKey(access), checkId] as const,
    [access, checkId],
  );
  const reviewKeyRef = useRef(reviewKey);
  reviewKeyRef.current = reviewKey;

  const initialStateForScope = (): ReviewLoadState => {
    if (!enabled) return { kind: "loading" };
    if (confirmed404?.kind === "review") return { kind: "unavailable" };
    const cached = queryClient.getQueryData<ReviewResponse>(reviewKey);
    if (cached) {
      const updatedAt = queryClient.getQueryState(reviewKey)?.dataUpdatedAt;
      return {
        kind: "ready",
        review: cached,
        loadedAt: new Date(updatedAt && updatedAt > 0 ? updatedAt : Date.now()).toISOString(),
      };
    }
    return { kind: "loading" };
  };

  const [activeScope, setActiveScope] = useState(scopeToken);
  const [state, setState] = useState<ReviewLoadState>(initialStateForScope);
  const [attempt, setAttempt] = useState(0);
  const [reloadGeneration, setReloadGeneration] = useState(0);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<ActionFeedback>();

  const scopeChanged = activeScope !== scopeToken;
  const effectiveState = scopeChanged ? initialStateForScope() : state;
  if (scopeChanged) {
    setActiveScope(scopeToken);
    setState(effectiveState);
    setAttempt(0);
    setReloadGeneration(0);
    setBusy(false);
    setFeedback(undefined);
  }

  const resetDraftsRef = useRef(onResetDrafts);
  resetDraftsRef.current = onResetDrafts;
  const clearAllSnapshotsRef = useRef<() => void>(() => {});
  const lifetimeRef = useRef<AbortController | null>(null);
  const writeAbortRef = useRef<AbortController | undefined>(undefined);

  useEffect(() => {
    const lifetime = new AbortController();
    lifetimeRef.current = lifetime;
    return () => {
      lifetime.abort();
      writeAbortRef.current?.abort();
    };
  }, [scopeToken]);

  const revalidateSession = useCallback(async (fallbackError?: ApiError, callerSignal?: AbortSignal): Promise<boolean> => {
    const lifetime = lifetimeRef.current;
    if (!lifetime || lifetime.signal.aborted || callerSignal?.aborted) return true;
    const scope = callerSignal ? AbortSignal.any([lifetime.signal, callerSignal]) : lifetime.signal;
    try {
      const next = await loadSession(withRequestTimeout(scope, SESSION_TIMEOUT_MS));
      if (scope.aborted) return true;
      if (!sameSession(sessionRef.current, next)) {
        onAccessChange();
        return true;
      }
      if (fallbackError?.status === 401) {
        onAccessChange(fallbackError);
        return true;
      }
      return false;
    } catch (sessionError) {
      if (scope.aborted) return true;
      if (isAuthError(sessionError)) {
        onAccessChange(sessionError);
        return true;
      }
      if (fallbackError?.status === 401) {
        onAccessChange(fallbackError);
        return true;
      }
      return false;
    }
  }, [expectedAccess, onAccessChange]);

  const triggerScopeRecheck = useCallback((scope: ReviewNotFoundScope) => {
    queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
    clearAllSnapshotsRef.current();
    setFeedback(undefined);
    resetDraftsRef.current?.();
    setState({ kind: "loading" });
    onReviewNotFound(checkId, scope);
  }, [checkId, onReviewNotFound, queryClient]);

  const {
    snapshot,
    loadedReceipts,
    inspectedDigest,
    clearActiveSnapshot,
    clearAllSnapshots,
    toggleSnapshot,
    closeSnapshot,
    retrySnapshot,
  } = useReviewSnapshots({
    checkId,
    scopeToken,
    confirmed404,
    revalidateSession,
    triggerScopeRecheck,
  });
  clearAllSnapshotsRef.current = clearAllSnapshots;

  const applyLiveReview = useCallback((review: ReviewResponse) => {
    queryClient.setQueryData<ReviewResponse>(reviewKeyRef.current, review);
    onEvidenceSynced(review.evidence, review.evidenceRevisionDigest);
    setState({ kind: "ready", review, loadedAt: new Date().toISOString() });
  }, [onEvidenceSynced, queryClient]);

  const skipInitialReviewFetch = !enabled || (confirmed404?.kind === "review" && attempt === 0);

  useEffect(() => {
    if (skipInitialReviewFetch) return;
    const controller = new AbortController();
    const signal = withRequestTimeout(controller.signal);

    void loadCheckReview(checkId, signal).then(
      async (review) => {
        if (controller.signal.aborted) return;
        if (!reviewMatchesAccess(review, expectedAccess, checkId)) {
          queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
          const redirected = await revalidateSession();
          if (!controller.signal.aborted && !redirected) {
            setState({ kind: "error" });
          }
          return;
        }
        applyLiveReview(review);
      },
      async (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError) {
          if (error.status === 401) {
            queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
            await revalidateSession(error);
            return;
          }
          if (error.status === 403) {
            queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
            const redirected = await revalidateSession(error);
            if (!controller.signal.aborted && !redirected) {
              setState({ kind: "forbidden" });
            }
            return;
          }
          if (error.status === 404) {
            queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
            if (error.code === "route_unmounted") {
              setState({ kind: "unavailable" });
              return;
            }
            triggerScopeRecheck({ kind: "review" });
            return;
          }
        }
        setState((current) =>
          current.kind === "ready"
            ? { ...current, refreshError: auditText("couldNotRefreshIndependentReviewRecords") }
            : { kind: "error" },
        );
      },
    );

    return () => controller.abort();
  }, [
    checkId,
    expectedAccess,
    attempt,
    skipInitialReviewFetch,
    scopeToken,
    applyLiveReview,
    queryClient,
    revalidateSession,
    triggerScopeRecheck,
  ]);

  const reloadReview = useCallback((alsoRefreshWorkspace = false) => {
    setReloadGeneration((value) => value + 1);
    setFeedback(undefined);
    if (alsoRefreshWorkspace) {
      onAccessChange();
      return;
    }
    setState((current) => (current.kind === "ready" ? { ...current, refreshError: undefined } : { kind: "loading" }));
    setAttempt((value) => value + 1);
  }, [onAccessChange]);

  const refreshCommittedLiveReview = useCallback(async (
    signal: AbortSignal,
    controller: AbortController,
    submittedDigest: string,
    sameDigestMessage: string,
    recordedEarlierMessage: string,
  ): Promise<WriteOutcome> => {
    try {
      const live = await loadCheckReview(checkId, signal);
      if (controller.signal.aborted) return "committed_refresh_failed";
      if (!reviewMatchesAccess(live, expectedAccess, checkId)) {
        queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
        const redirected = await revalidateSession();
        if (!controller.signal.aborted && !redirected) {
          setState({ kind: "error", acknowledgedBeforeError: true });
        }
        return "committed_refresh_failed";
      }
      applyLiveReview(live);
      if (live.evidenceRevisionDigest !== submittedDigest) {
        setFeedback({
          kind: "info",
          message: auditText("recordedEarlier", { message: recordedEarlierMessage }),
        });
      } else {
        toast.done(sameDigestMessage);
      }
      return "applied";
    } catch (refreshFailure) {
      if (controller.signal.aborted) return "committed_refresh_failed";
      if (refreshFailure instanceof ApiError && refreshFailure.status === 404) {
        queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
        if (refreshFailure.code === "route_unmounted") {
          setState({ kind: "unavailable" });
          return "committed_refresh_failed";
        }
        triggerScopeRecheck({ kind: "review" });
        return "committed_refresh_failed";
      }
      if (isAuthError(refreshFailure)) {
        queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
        const redirected = await revalidateSession(refreshFailure);
        if (redirected || controller.signal.aborted) return "committed_refresh_failed";
        if (refreshFailure.status === 403) {
          setState({ kind: "forbidden" });
          return "committed_refresh_failed";
        }
      }
      clearActiveSnapshot();
      setState({ kind: "error", acknowledgedBeforeError: true });
      return "committed_refresh_failed";
    }
  }, [applyLiveReview, checkId, clearActiveSnapshot, expectedAccess, queryClient, revalidateSession, toast, triggerScopeRecheck]);

  const runWrite = useCallback(async (
    operation: (signal: AbortSignal) => Promise<ParsedMutationResult>,
    tracker: RequestTracker,
    submittedDigest: string,
    successMessage: string,
    failureFallback: string,
    onCommitted: () => void,
  ): Promise<WriteOutcome> => {
    if (busy) return "failed";
    writeAbortRef.current?.abort();
    const controller = new AbortController();
    writeAbortRef.current = controller;
    const signal = withRequestTimeout(controller.signal);
    setBusy(true);
    setFeedback(undefined);

    try {
      const result = await operation(signal);
      if (controller.signal.aborted) return "failed";

      if (result.kind === "acknowledged") {
        if (!acknowledgementMatchesAccess(result.acknowledgement, expectedAccess, checkId, tracker.id)) {
          queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
          const redirected = await revalidateSession();
          if (!controller.signal.aborted && !redirected) {
            setFeedback({
              kind: "error",
              message: auditText("returnedReviewAcknowledgementDidNotMatchYourActive"),
            });
          }
          return "failed";
        }

        // Retire the committed submission synchronously before refreshing GET /review so follow-up GET failures
        // or Retry actions can never re-send a duplicate POST.
        onCommitted();
        return await refreshCommittedLiveReview(
          signal,
          controller,
          submittedDigest,
          successMessage,
          auditText("yourEarlierSubmissionWasAlreadyRecordedOnA"),
        );
      }

      if (!reviewMatchesAccess(result.response, expectedAccess, checkId)) {
        queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true });
        const redirected = await revalidateSession();
        if (!controller.signal.aborted && !redirected) {
          setFeedback({
            kind: "error",
            message: auditText("returnedReviewIdentityDidNotMatchYourActive"),
          });
        }
        return "failed";
      }

      onCommitted();

      if (result.response.evidenceRevisionDigest !== submittedDigest) {
        return await refreshCommittedLiveReview(
          signal,
          controller,
          submittedDigest,
          successMessage,
          auditText("yourSubmissionWasRecordedOnTheRevisionYou"),
        );
      }

      applyLiveReview(result.response);
      toast.done(successMessage);
      return "applied";
    } catch (error) {
      if (controller.signal.aborted) return "failed";
      if (isNotFoundError(error)) {
        triggerScopeRecheck({ kind: "review" });
        return "failed";
      }
      if (isAuthError(error)) {
        const redirected = await revalidateSession(error);
        // A refused save whose text is still on the page keeps the review under it.
        stopUnlessDeferred(() => queryClient.removeQueries({ queryKey: reviewKeyRef.current, exact: true }));
        if (redirected || controller.signal.aborted) return "failed";
      }
      setFeedback(describeWriteError(error, failureFallback));
      return "failed";
    } finally {
      if (writeAbortRef.current === controller) writeAbortRef.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }, [applyLiveReview, busy, checkId, expectedAccess, queryClient, refreshCommittedLiveReview, revalidateSession, toast, triggerScopeRecheck]);

  const submitDisposition = useCallback((
    disposition: RecordedDisposition,
    rationale: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ): Promise<WriteOutcome> => {
    if (state.kind !== "ready") return Promise.resolve("failed");
    const submittedDigest = state.review.evidenceRevisionDigest;
    return runWrite(
      (signal) =>
        recordReviewDisposition(
          checkId,
          { workspaceId, memberId, requestId: tracker.id, evidenceRevisionDigest: submittedDigest, disposition, rationale },
          signal,
        ),
      tracker,
      submittedDigest,
      auditText("independentReviewDispositionRecorded"),
      auditText("couldNotRecordIndependentReviewDispositionTryAgain"),
      onCommitted,
    );
  }, [checkId, memberId, runWrite, state, workspaceId]);

  const submitFollowUp = useCallback((
    observationId: string | null,
    prompt: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ): Promise<WriteOutcome> => {
    if (state.kind !== "ready") return Promise.resolve("failed");
    const submittedDigest = state.review.evidenceRevisionDigest;
    return runWrite(
      (signal) =>
        createReviewFollowUp(
          checkId,
          { workspaceId, memberId, requestId: tracker.id, evidenceRevisionDigest: submittedDigest, observationId, prompt },
          signal,
        ),
      tracker,
      submittedDigest,
      auditText("followUpRequestSentToWorkspaceOperators"),
      auditText("couldNotCreateFollowUpRequestTryAgain"),
      onCommitted,
    );
  }, [checkId, memberId, runWrite, state, workspaceId]);

  const respondToFollowUp = useCallback((
    followUpId: string,
    note: string,
    sourceReference: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ): Promise<WriteOutcome> => {
    if (state.kind !== "ready") return Promise.resolve("failed");
    const submittedDigest = state.review.evidenceRevisionDigest;
    return runWrite(
      (signal) =>
        respondToReviewFollowUp(
          checkId,
          followUpId,
          { workspaceId, memberId, requestId: tracker.id, evidenceRevisionDigest: submittedDigest, note, sourceReference: sourceReference || null },
          signal,
        ),
      tracker,
      submittedDigest,
      auditText("followUpResponseRecorded"),
      auditText("couldNotRecordFollowUpResponseTryAgain"),
      () => {
        onCommitted();
        void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(sessionRef.current) });
      },
    );
  }, [checkId, memberId, queryClient, runWrite, state, workspaceId]);

  const resolveFollowUp = useCallback((
    followUpId: string,
    resolutionNote: string,
    tracker: RequestTracker,
    onCommitted: () => void,
  ): Promise<WriteOutcome> => {
    if (state.kind !== "ready") return Promise.resolve("failed");
    const submittedDigest = state.review.evidenceRevisionDigest;
    return runWrite(
      (signal) =>
        resolveReviewFollowUp(
          checkId,
          followUpId,
          { workspaceId, memberId, requestId: tracker.id, evidenceRevisionDigest: submittedDigest, resolutionNote: resolutionNote || null },
          signal,
        ),
      tracker,
      submittedDigest,
      auditText("followUpRequestMarkedResolved"),
      auditText("couldNotResolveFollowUpRequestTryAgain"),
      () => {
        onCommitted();
        void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(sessionRef.current) });
      },
    );
  }, [checkId, memberId, queryClient, runWrite, state, workspaceId]);

  return {
    state: effectiveState,
    busy: scopeChanged ? false : busy,
    feedback: scopeChanged ? undefined : feedback,
    snapshot,
    loadedReceipts,
    inspectedDigest,
    reloadGeneration: scopeChanged ? 0 : reloadGeneration,
    reloadReview,
    revalidateSession,
    toggleSnapshot,
    closeSnapshot,
    retrySnapshot,
    submitDisposition,
    submitFollowUp,
    respondToFollowUp,
    resolveFollowUp,
  };
}

export type AuditorReviewController = ReturnType<typeof useAuditorReview>;
