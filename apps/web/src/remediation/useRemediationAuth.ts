import { useCallback, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { revalidateRemediationSession } from "./transport";

/**
 * Coordinates generation-watermarked `/api/session` revalidation across all
 * read and mutation slots of a remediation component so delayed `401`/`403`
 * revalidations never sign out or overwrite access after a newer request has
 * already confirmed matching actor scope.
 */
export function useRemediationAuth(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  onPermissionDenied: () => void,
) {
  const authGenClockRef = useRef(0);
  const latestConfirmedSuccessGenRef = useRef(0);

  const nextRequestGen = useCallback(() => {
    authGenClockRef.current += 1;
    return authGenClockRef.current;
  }, []);

  const recordConfirmedSuccess = useCallback((gen: number) => {
    latestConfirmedSuccessGenRef.current = Math.max(latestConfirmedSuccessGenRef.current, gen);
  }, []);

  const isGenCurrent = useCallback(
    (startedGen: number) => startedGen >= latestConfirmedSuccessGenRef.current,
    [],
  );

  const handleAuthError = useCallback(async (
    failure: ApiError,
    reqSignal: AbortSignal,
    isCurrent: () => boolean,
  ) => {
    if (!isCurrent() || reqSignal.aborted) return;
    try {
      const current = await revalidateRemediationSession(reqSignal);
      if (!isCurrent() || reqSignal.aborted) return;
      if (
        current.workspaceId !== access.workspaceId
        || current.memberId !== access.memberId
        || current.role !== access.role
      ) {
        onAccessChange();
        return;
      }
      if (failure.status === 401) {
        onAccessChange(failure);
      } else {
        onPermissionDenied();
      }
    } catch (sessionError) {
      if (!isCurrent() || reqSignal.aborted) return;
      onAccessChange(sessionError instanceof ApiError ? sessionError : failure);
    }
  }, [access.memberId, access.role, access.workspaceId, onAccessChange, onPermissionDenied]);

  return {
    nextRequestGen,
    recordConfirmedSuccess,
    isGenCurrent,
    handleAuthError,
  };
}
