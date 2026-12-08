import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, loadSession, type Check, type WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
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
import {
  ReviewApiError,
  type ActionFeedback,
  type ConfirmedReview404,
  type ParsedMutationResult,
  type RecordedDisposition,
  type RequestTracker,
  type ReviewLoadState,
  type ReviewNotFoundScope,
  type ReviewResponse,
  type WriteOutcome,
} from "./types";
import { useReviewSnapshots } from "./useReviewSnapshots";
import { useActionToast } from "../ui/feedback";

export function useAuditorReview({
  checkId,
  access,
  confirmed404,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
  onResetDrafts,
}: {
  checkId: string;
  access: WorkspaceAccess;
  confirmed404?: ConfirmedReview404;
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

  const [state, setState] = useState<ReviewLoadState>(() =>
    confirmed404?.kind === "review" ? { kind: "unavailable" } : { kind: "loading" },
  );
  const [attempt, setAttempt] = useState(0);
  const [reloadGeneration, setReloadGeneration] = useState(0);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<ActionFeedback>();
  const queryClient = useQueryClient();
  const toast = useActionToast();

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
  }, []);

  const revalidateSession = useCallback(async (fallbackError?: ApiError, callerSignal?: AbortSignal): Promise<boolean> => {
    const lifetime = lifetimeRef.current;
    if (!lifetime || lifetime.signal.aborted || callerSignal?.aborted) return true;
    const scope = callerSignal ? AbortSignal.any([lifetime.signal, callerSignal]) : lifetime.signal;
    try {
      const next = await loadSession(AbortSignal.any([scope, AbortSignal.timeout(5_000)]));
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
      if (sessionError instanceof ApiError && (sessionError.status === 401 || sessionError.status === 403)) {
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
    clearAllSnapshotsRef.current();
    setFeedback(undefined);
    resetDraftsRef.current?.();
    setState({ kind: "loading" });
    onReviewNotFound(checkId, scope);
  }, [checkId, onReviewNotFound]);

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
    confirmed404,
    revalidateSession,
    triggerScopeRecheck,
  });
  clearAllSnapshotsRef.current = clearAllSnapshots;

  const applyLiveReview = useCallback((review: ReviewResponse) => {
    onEvidenceSynced(review.evidence, review.evidenceRevisionDigest);
    setState({ kind: "ready", review, loadedAt: new Date().toISOString() });
  }, [onEvidenceSynced]);

  const skipInitialReviewFetch = confirmed404?.kind === "review" && attempt === 0;

  useEffect(() => {
    if (skipInitialReviewFetch) return;
    const controller = new AbortController();
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);

    void loadCheckReview(checkId, signal).then(
      async (review) => {
        if (controller.signal.aborted) return;
        if (!reviewMatchesAccess(review, expectedAccess, checkId)) {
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
        if (error instanceof ReviewApiError) {
          if (error.status === 401) {
            await revalidateSession(error);
            return;
          }
          if (error.status === 403) {
            const redirected = await revalidateSession(error);
            if (!controller.signal.aborted && !redirected) {
              setState({ kind: "forbidden" });
            }
            return;
          }
          if (error.status === 404) {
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
            ? { ...current, refreshError: "Could not refresh independent review records." }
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
    applyLiveReview,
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
          message: `${recordedEarlierMessage} The newer current evidence revision is loaded before another action.`,
        });
      } else {
        toast.done(sameDigestMessage);
      }
      return "applied";
    } catch (refreshFailure) {
      if (controller.signal.aborted) return "committed_refresh_failed";
      if (refreshFailure instanceof ReviewApiError && refreshFailure.status === 404) {
        if (refreshFailure.code === "route_unmounted") {
          setState({ kind: "unavailable" });
          return "committed_refresh_failed";
        }
        triggerScopeRecheck({ kind: "review" });
        return "committed_refresh_failed";
      }
      if (refreshFailure instanceof ReviewApiError && (refreshFailure.status === 401 || refreshFailure.status === 403)) {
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
  }, [applyLiveReview, checkId, clearActiveSnapshot, expectedAccess, revalidateSession, toast, triggerScopeRecheck]);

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
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    setBusy(true);
    setFeedback(undefined);

    try {
      const result = await operation(signal);
      if (controller.signal.aborted) return "failed";

      if (result.kind === "acknowledged") {
        if (!acknowledgementMatchesAccess(result.acknowledgement, expectedAccess, checkId, tracker.id)) {
          const redirected = await revalidateSession();
          if (!controller.signal.aborted && !redirected) {
            setFeedback({
              kind: "error",
              message: "Returned review acknowledgement did not match your active session. Reload before retrying.",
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
          "Your earlier submission was already recorded on a previous revision of this evidence.",
        );
      }

      if (!reviewMatchesAccess(result.response, expectedAccess, checkId)) {
        const redirected = await revalidateSession();
        if (!controller.signal.aborted && !redirected) {
          setFeedback({
            kind: "error",
            message: "Returned review identity did not match your active session. Reload before retrying.",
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
          "Your submission was recorded on the revision you reviewed.",
        );
      }

      applyLiveReview(result.response);
      toast.done(successMessage);
      return "applied";
    } catch (error) {
      if (controller.signal.aborted) return "failed";
      if (error instanceof ReviewApiError && error.status === 404) {
        triggerScopeRecheck({ kind: "review" });
        return "failed";
      }
      if (error instanceof ReviewApiError && (error.status === 401 || error.status === 403)) {
        const redirected = await revalidateSession(error);
        if (redirected || controller.signal.aborted) return "failed";
      }
      setFeedback(describeWriteError(error, failureFallback));
      return "failed";
    } finally {
      if (writeAbortRef.current === controller) writeAbortRef.current = undefined;
      if (!controller.signal.aborted) setBusy(false);
    }
  }, [applyLiveReview, busy, checkId, expectedAccess, refreshCommittedLiveReview, revalidateSession, toast, triggerScopeRecheck]);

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
      "Independent review disposition recorded.",
      "Could not record independent review disposition. Try again.",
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
      "Follow-up request sent to workspace operators.",
      "Could not create follow-up request. Try again.",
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
      "Follow-up response recorded.",
      "Could not record follow-up response. Try again.",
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
      "Follow-up request marked resolved.",
      "Could not resolve follow-up request. Try again.",
      () => {
        onCommitted();
        void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(sessionRef.current) });
      },
    );
  }, [checkId, memberId, queryClient, runWrite, state, workspaceId]);

  return {
    state,
    busy,
    feedback,
    snapshot,
    loadedReceipts,
    inspectedDigest,
    reloadGeneration,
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
