import { useCallback, useRef } from "react";
import { createRequestId } from "../shared/requestId";
import { assignmentTargetKey } from "./selectors";

/**
 * Maintains a stable `requestId` per `(failureRunId, failureCheckId, ownerMemberId)`
 * target across retries of a failed attempt, rotating to a fresh ID only after
 * a `200 OK` response or when the operator selects a different target.
 */
export function useStableAssignmentRequestIds() {
  const pendingByTarget = useRef<Map<string, string>>(new Map());

  const getOrCreate = useCallback((
    failureRunId: string,
    failureCheckId: string,
    ownerMemberId: string,
  ): string => {
    const key = assignmentTargetKey(failureRunId, failureCheckId, ownerMemberId);
    const existing = pendingByTarget.current.get(key);
    if (existing) return existing;
    const fresh = createRequestId("rem");
    pendingByTarget.current.clear();
    pendingByTarget.current.set(key, fresh);
    return fresh;
  }, []);

  const clearAfterSuccess = useCallback((
    failureRunId: string,
    failureCheckId: string,
    ownerMemberId: string,
  ) => {
    const key = assignmentTargetKey(failureRunId, failureCheckId, ownerMemberId);
    pendingByTarget.current.delete(key);
  }, []);

  const resetAll = useCallback(() => {
    pendingByTarget.current.clear();
  }, []);

  return { getOrCreate, clearAfterSuccess, resetAll };
}
