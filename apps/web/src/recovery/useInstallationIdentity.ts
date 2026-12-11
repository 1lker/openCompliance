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

const DRILL_PERMANENT_FALLBACK =
  "This copy is confirmed as a restore drill and cannot be switched to production. Restore the backup again and confirm it as production.";
const GENERIC_CONFIRM_ERROR = "Could not confirm installation mode. Try again.";

function confirmErrorMessage(error: unknown): string {
  if (apiErrorCode(error) === "drill_mode_permanent") {
    const payload = (error as { payload?: unknown }).payload;
    if (isRecord(payload) && typeof payload.message === "string" && payload.message.trim().length > 0) {
      return payload.message;
    }
    return DRILL_PERMANENT_FALLBACK;
  }
  return GENERIC_CONFIRM_ERROR;
}

/**
 * Reads and confirms the installation's restored-copy identity for workspace administrators.
 * Callers must only mount this hook when the signed-in member holds `workspace_administration:workspace`.
 */
export function useInstallationIdentity(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const query = useQuery<InstallationIdentity>({
    queryKey: installationIdentityKeys.all(access),
    queryFn: ({ signal }) => loadInstallationIdentity(access, withRequestTimeout(signal)),
    staleTime: 30_000,
  });

  const mutation = useMutation({
    mutationFn: (mode: ConfirmableInstallationMode) =>
      confirmInstallationIdentity(access, mode, withRequestTimeout()),
    onSuccess: (confirmed) => {
      queryClient.setQueryData(installationIdentityKeys.all(access), confirmed);
    },
  });

  const confirm = useCallback(
    async (mode: ConfirmableInstallationMode): Promise<{ ok: true; identity: InstallationIdentity } | { ok: false; error: string }> => {
      try {
        const identity = await mutation.mutateAsync(mode);
        return { ok: true, identity };
      } catch (failure) {
        if (isAuthError(failure)) {
          queryClient.removeQueries({ queryKey: installationIdentityKeys.all(access) });
          onAccessChange(failure);
          return { ok: false, error: "" };
        }
        return { ok: false, error: confirmErrorMessage(failure) };
      }
    },
    [access, mutation, onAccessChange, queryClient],
  );

  const retry = useCallback(() => {
    void query.refetch();
  }, [query]);

  const scopeFailure = query.isError && isRecoveryScopeFailure(query.error);

  return {
    identity: scopeFailure ? undefined : query.data,
    loadFailed: query.isError && !scopeFailure,
    retrying: query.isFetching,
    retry,
    confirming: mutation.isPending,
    confirm,
  };
}
