import { useCallback, useRef, useState, type MutableRefObject } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import { remediationErrorKey } from "./selectors";
import {
  assignRemediation,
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
  assignErrorKey: string;
  verifyFallbackKey: string;
}

export function useRemediationMutations({
  access,
  lifetime,
  nextRequestGen,
  recordConfirmedSuccess,
  isGenCurrent,
  handleAuthError,
  setFeedback,
  assignErrorKey,
  verifyFallbackKey,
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
      if (failure instanceof ApiError && failure.status === 409) {
        requestIds.resetAll();
      }
      if (isAuthError(failure)) {
        void handleAuthError(failure, reqSignal, isCurrent);
      } else if (failure instanceof ApiError && (failure.status === 409 || failure.status === 400)) {
        setFeedback({
          status: "warning",
          source: "assign",
          title: assignErrorKey === "remediation.saveOwnershipError"
            ? "remediation.assignmentRejected"
            : assignErrorKey,
          description: remediationErrorKey(failure, "remediation.saveOwnership"),
        });
      } else {
        const timedOut = failure instanceof RemediationTimeoutError;
        setFeedback({
          status: "error",
          source: "assign",
          title: timedOut ? "remediation.assignmentTimeout" : assignErrorKey,
          description: timedOut
            ? undefined
            : remediationErrorKey(failure, "remediation.saveOwnerError"),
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
    assignErrorKey,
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
      if (isAuthError(failure)) {
        void handleAuthError(failure, reqSignal, isCurrent);
      } else if (failure instanceof ApiError && failure.status === 409) {
        setFeedback({
          status: "warning",
          source: "verify",
          title: "remediation.proofRejected",
          description: remediationErrorKey(failure, verifyFallbackKey),
        });
      } else {
        const timedOut = failure instanceof RemediationTimeoutError;
        setFeedback({
          status: "error",
          source: "verify",
          title: timedOut ? "remediation.verificationTimeout" : "remediation.verifyRemediationError",
          description: timedOut
            ? undefined
            : remediationErrorKey(failure, verifyFallbackKey),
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
    verifyFallbackKey,
  ]);

  return {
    busyMutation,
    abortMutations,
    executeAssign,
    executeVerify,
  };
}
