import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import type { WorkspaceAccess } from "../../api";
import { ApiError } from "../../shared/apiError";
import { trustCenterKeys } from "../queries";
import { decideAccessRequest, loadAccessRequests, type AccessRequestAction } from "../transport";
import type { AccessRequestDecisionResult, TrustCenterAccessRequest } from "../types";

export interface AccessDecisionFailure {
  message: string;
  changed?: true;
}

function failureMessage(action: AccessRequestAction, error: unknown): AccessDecisionFailure {
  if (error instanceof ApiError) {
    if (error.code === "access_request_decided") {
      return { message: "Someone already decided this request. Showing the current list.", changed: true };
    }
    if (error.code === "trust_center_access_expired") {
      return { message: "This access has ended. Approve a new request instead.", changed: true };
    }
    if (error.code === "invalid_state_transition") {
      return { message: "This request changed. Showing the current list.", changed: true };
    }
    if (error.code === "conflict" && action === "approve") {
      return { message: "None of the requested documents is still published.", changed: true };
    }
    if (error.status === 404) return { message: "This request no longer exists.", changed: true };
    if (error.code === "invalid_request") return { message: "Check the number of days, then try again." };
  }
  return { message: "Could not save the decision. Try again." };
}

/** Loads the Trust Center's access requests and records approve, decline, revoke and new-link decisions. */
export function useAccessRequests(access: WorkspaceAccess, enabled: boolean) {
  const queryClient = useQueryClient();
  const scope = JSON.stringify(trustCenterKeys.accessRequests(access));
  const listKey = useMemo(() => trustCenterKeys.accessRequests(access), [scope]);
  const overviewKey = useMemo(() => trustCenterKeys.overview(access), [scope]);

  const query = useQuery({
    enabled,
    queryKey: listKey,
    queryFn: ({ signal }) => loadAccessRequests(access, signal),
  });

  const mutation = useMutation({
    mutationFn: (input: { id: string; action: AccessRequestAction; days?: number; reason?: string }) =>
      decideAccessRequest(access, input.id, input.action, { days: input.days, reason: input.reason }, new AbortController().signal),
    onSuccess: ({ request }) => {
      queryClient.setQueryData<TrustCenterAccessRequest[]>(listKey, (current) =>
        current?.map((item) => (item.id === request.id ? request : item)),
      );
      void queryClient.invalidateQueries({ queryKey: listKey, exact: true });
      void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
    },
  });

  const decide = useCallback(async (input: {
    id: string;
    action: AccessRequestAction;
    days?: number;
    reason?: string;
  }): Promise<AccessRequestDecisionResult | AccessDecisionFailure> => {
    try {
      return await mutation.mutateAsync(input);
    } catch (error) {
      const failure = failureMessage(input.action, error);
      if (failure.changed) void queryClient.invalidateQueries({ queryKey: listKey, exact: true });
      return failure;
    }
  }, [listKey, mutation, queryClient]);

  return {
    requests: query.data,
    status: query.data ? "ready" as const : query.isError ? "error" as const : "loading" as const,
    refreshFailed: query.isError && Boolean(query.data),
    retry: () => void query.refetch(),
    isDeciding: mutation.isPending,
    decide,
  };
}

export function isDecisionFailure(
  result: AccessRequestDecisionResult | AccessDecisionFailure,
): result is AccessDecisionFailure {
  return "message" in result;
}
