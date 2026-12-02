import { useCallback, useRef, useState, type MutableRefObject } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { describeRemediationError } from "./selectors";
import {
  assignRemediation,
  RemediationApiError,
  RemediationTimeoutError,
  verifyRemediation,
} from "./transport";
import type { ActionFeedback, EligibleProofCandidate, RemediationTask } from "./types";
import { useStableAssignmentRequestIds } from "./useStableRequestIds";

export interface UseRemediationMutationsOptions {
  access: WorkspaceAccess;
  lifetime: MutableRefObject<AbortController | null>;
  nextRequestGen: () => number;
  recordConfirmedSuccess: (gen: number) => void;
  isGenCurrent: (startedGen: number) => boolean;
  handleAuthError: (failure: ApiError, reqSignal: AbortSignal, isCurrent: () => boolean) => Promise<void>;
  setFeedback: (feedback: ActionFeedback | undefined) => void;
  assignErrorTitle: string;
  assignTimeoutDescription: string;
  verifyErrorTitle: string;
  verifyFallbackDescription: string;
}

export function useRemediationMutations({
  access,
  lifetime,
  nextRequestGen,
  recordConfirmedSuccess,
  isGenCurrent,
  handleAuthError,
  setFeedback,
  assignErrorTitle,
  assignTimeoutDescription,
  verifyErrorTitle,
  verifyFallbackDescription,
}: UseRemediationMutationsOptions) {
  const [busyMutation, setBusyMutation] = useState<"assign" | "verify">();
  const mutationPending = useRef(false);
  const mutationControllerRef = useRef<AbortController | null>(null);
  const mutationSeqRef = useRef(0);
  const requestIds = useStableAssignmentRequestIds();

  const abortMutations = useCallback(() => {
    mutationControllerRef.current?.abort();
  }, []);

  const executeAssign = useCallback(async (
    failureRunId: string,
    failureCheckId: string,
    ownerMemberId: string,
    onSaved: (saved: RemediationTask) => void,
  ) => {
    const baseSignal = lifetime.current?.signal;
    if (!baseSignal || baseSignal.aborted || mutationPending.current) return;

    mutationControllerRef.current?.abort();
    const mutController = new AbortController();
    mutationControllerRef.current = mutController;
    const reqId = ++mutationSeqRef.current;
    const startedGen = nextRequestGen();
    const reqSignal = AbortSignal.any([baseSignal, mutController.signal]);
    const isCurrent = () => !reqSignal.aborted && reqId === mutationSeqRef.current && isGenCurrent(startedGen);

    const requestId = requestIds.getOrCreate(failureRunId, failureCheckId, ownerMemberId);
    mutationPending.current = true;
    setBusyMutation("assign");
    setFeedback(undefined);

    try {
      const saved = await assignRemediation(
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          failureRunId,
          failureCheckId,
          ownerMemberId,
        },
        reqSignal,
      );
      requestIds.clearAfterSuccess(failureRunId, failureCheckId, ownerMemberId);
      if (reqSignal.aborted) return;
      recordConfirmedSuccess(startedGen);
      onSaved(saved);
    } catch (failure) {
      if (reqSignal.aborted) return;
      if (failure instanceof RemediationApiError && failure.status === 409) {
        requestIds.resetAll();
      }
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        void handleAuthError(failure, reqSignal, isCurrent);
      } else if (failure instanceof RemediationApiError && (failure.status === 409 || failure.status === 400)) {
        setFeedback({
          status: "warning",
          title: assignErrorTitle === "Could not save remediation ownership"
            ? "Remediation assignment rejected"
            : assignErrorTitle,
          description: describeRemediationError(failure, "Could not save remediation ownership."),
        });
      } else {
        const timedOut = failure instanceof RemediationTimeoutError;
        setFeedback({
          status: "error",
          title: timedOut ? "Assignment request timed out" : assignErrorTitle,
          description: timedOut
            ? assignTimeoutDescription
            : describeRemediationError(failure, "The assignment could not be stored. Try again."),
        });
      }
    } finally {
      if (reqId === mutationSeqRef.current) {
        mutationPending.current = false;
        if (!baseSignal.aborted) setBusyMutation(undefined);
      }
    }
  }, [
    access.memberId,
    access.workspaceId,
    assignErrorTitle,
    assignTimeoutDescription,
    handleAuthError,
    isGenCurrent,
    lifetime,
    nextRequestGen,
    recordConfirmedSuccess,
    requestIds,
    setFeedback,
  ]);

  const executeVerify = useCallback(async (
    taskId: string,
    candidate: EligibleProofCandidate,
    onVerified: (verified: RemediationTask) => void,
  ) => {
    const baseSignal = lifetime.current?.signal;
    if (!baseSignal || baseSignal.aborted || mutationPending.current) return;

    mutationControllerRef.current?.abort();
    const mutController = new AbortController();
    mutationControllerRef.current = mutController;
    const reqId = ++mutationSeqRef.current;
    const startedGen = nextRequestGen();
    const reqSignal = AbortSignal.any([baseSignal, mutController.signal]);
    const isCurrent = () => !reqSignal.aborted && reqId === mutationSeqRef.current && isGenCurrent(startedGen);

    mutationPending.current = true;
    setBusyMutation("verify");
    setFeedback(undefined);

    try {
      const verified = await verifyRemediation(
        taskId,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          proofRunId: candidate.runId,
          proofCheckId: candidate.checkId,
        },
        reqSignal,
      );
      if (reqSignal.aborted) return;
      recordConfirmedSuccess(startedGen);
      onVerified(verified);
    } catch (failure) {
      if (reqSignal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        void handleAuthError(failure, reqSignal, isCurrent);
      } else if (failure instanceof RemediationApiError && failure.status === 409) {
        setFeedback({
          status: "warning",
          title: verifyErrorTitle === "Could not verify remediation" && verifyFallbackDescription.includes("recorded")
            ? "Verification proof rejected"
            : verifyErrorTitle,
          description: describeRemediationError(failure, verifyFallbackDescription),
        });
      } else {
        const timedOut = failure instanceof RemediationTimeoutError;
        setFeedback({
          status: "error",
          title: timedOut ? "Verification request timed out" : verifyErrorTitle,
          description: timedOut
            ? "Recording verification proof timed out. Refresh to inspect the current task state or try again."
            : describeRemediationError(failure, verifyFallbackDescription),
        });
      }
    } finally {
      if (reqId === mutationSeqRef.current) {
        mutationPending.current = false;
        if (!baseSignal.aborted) setBusyMutation(undefined);
      }
    }
  }, [
    access.memberId,
    access.workspaceId,
    handleAuthError,
    isGenCurrent,
    lifetime,
    nextRequestGen,
    recordConfirmedSuccess,
    setFeedback,
    verifyErrorTitle,
    verifyFallbackDescription,
  ]);

  return {
    busyMutation,
    abortMutations,
    executeAssign,
    executeVerify,
  };
}
