import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { installationIdentityKeys } from "./queries";
import {
  confirmInstallationIdentity,
  isRecoveryScopeFailure,
  loadInstallationIdentity,
  type ConfirmableInstallationMode,
  type InstallationIdentity,
} from "./transport";
import { STALE_TIME } from "../shared/queryTiming";

function confirmErrorKey(error: unknown): string {
  if (apiErrorCode(error) === "drill_mode_permanent") {
    const payload = (error as { payload?: unknown }).payload;
    if (isRecord(payload) && typeof payload.message === "string" && payload.message.trim().length > 0) {
      return "recovery.install.permanentError";
    }
    return "recovery.install.permanentFallback";
  }
  return "recovery.install.confirmFailed";
}

/**
 * Reads the installation's restored-copy identity for workspace administrators.
 * Callers must only mount this hook when the signed-in member holds `workspace_administration:workspace`.
 */
export function useInstallationIdentity(access: WorkspaceAccess) {
  const query = useQuery<InstallationIdentity>({
    queryKey: installationIdentityKeys.all(access),
    queryFn: ({ signal }) => loadInstallationIdentity(access, withRequestTimeout(signal)),
    staleTime: STALE_TIME.short,
  });

  const retry = useCallback(() => {
    void query.refetch();
  }, [query]);

  const scopeFailure = query.isError && isRecoveryScopeFailure(query.error);

  return {
    identity: scopeFailure ? undefined : query.data,
    loadFailed: query.isError && !scopeFailure,
    retrying: query.isFetching,
    retry,
  };
}

/** Confirms the installation as production or as a drill copy, for the same workspace administrators. */
export function useConfirmInstallation(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const mutation = useMutation({
    mutationFn: (mode: ConfirmableInstallationMode) =>
      confirmInstallationIdentity(access, mode, withRequestTimeout()),
    onSuccess: (confirmed) => {
      queryClient.setQueryData(installationIdentityKeys.all(access), confirmed);
    },
  });

  const confirm = useCallback(
    async (mode: ConfirmableInstallationMode): Promise<{ ok: true; identity: InstallationIdentity } | { ok: false; errorKey: string }> => {
      try {
        const identity = await mutation.mutateAsync(mode);
        return { ok: true, identity };
      } catch (failure) {
        if (isAuthError(failure)) {
          queryClient.removeQueries({ queryKey: installationIdentityKeys.all(access) });
          onAccessChange(failure);
          return { ok: false, errorKey: "" };
        }
        return { ok: false, errorKey: confirmErrorKey(failure) };
      }
    },
    [access, mutation, onAccessChange, queryClient],
  );

  return { confirming: mutation.isPending, confirm };
}
