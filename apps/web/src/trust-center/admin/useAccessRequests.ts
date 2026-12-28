import { i18n } from "../../i18n";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo } from "react";
import type { WorkspaceAccess } from "../../api";
import { ApiError } from "../../shared/apiError";
import { trustCenterKeys } from "../queries";
import { decideAccessRequest, declineWaitingRequests, loadAccessRequests, type AccessRequestAction, type AccessRequestList } from "../transport";
import type { AccessRequestDecisionResult } from "../types";

const translate = i18n.getFixedT(null, "trust-center");

export interface AccessDecisionFailure {
  message: string;
  changed?: true;
}

function failureMessage(action: AccessRequestAction, error: unknown): AccessDecisionFailure {
  if (error instanceof ApiError) {
    if (error.code === "access_request_decided") {
      return { message: translate("failure.decided"), changed: true };
    }
    if (error.code === "trust_center_access_expired") {
      return { message: translate("failure.ended"), changed: true };
    }
    if (error.code === "invalid_state_transition" || error.code === "revision_changed") {
      return { message: translate("failure.changed"), changed: true };
    }
    if (error.code === "conflict" && action === "approve") {
      return { message: translate("failure.none"), changed: true };
    }
    if (error.code === "legal_hold_active") return { message: translate("failure.held") };
    if (error.status === 404) return { message: translate("failure.gone"), changed: true };
    if (error.code === "invalid_request") return { message: translate("failure.days") };
  }
  return { message: translate("failure.decision") };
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
    mutationFn: (input: { id: string; action: AccessRequestAction; days?: number; reason?: string; expectedRequestedAt?: string }) =>
      decideAccessRequest(access, input.id, input.action, {
        days: input.days, reason: input.reason, expectedRequestedAt: input.expectedRequestedAt,
      }, new AbortController().signal),
    onSuccess: ({ request }) => {
      queryClient.setQueryData<AccessRequestList>(listKey, (current) =>
        current && { ...current, requests: current.requests.map((item) => (item.id === request.id ? request : item)) },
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
    /** The request as the member saw it; an approval of one that changed since is refused. */
    expectedRequestedAt?: string;
  }): Promise<AccessRequestDecisionResult | AccessDecisionFailure> => {
    try {
      return await mutation.mutateAsync(input);
    } catch (error) {
      const failure = failureMessage(input.action, error);
      if (failure.changed) void queryClient.invalidateQueries({ queryKey: listKey, exact: true });
      return failure;
    }
  }, [listKey, mutation, queryClient]);

  const bulkDecline = useMutation({
    mutationFn: (ids: readonly string[]) => declineWaitingRequests(access, ids, new AbortController().signal),
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: listKey, exact: true });
      void queryClient.invalidateQueries({ queryKey: overviewKey, exact: true });
    },
  });

  return {
    requests: query.data?.requests,
    keptCount: query.data?.keptCount ?? 0,
    status: query.data ? "ready" as const : query.isError ? "error" as const : "loading" as const,
    refreshFailed: query.isError && Boolean(query.data),
    loadedAt: query.dataUpdatedAt ? new Date(query.dataUpdatedAt).toISOString() : undefined,
    retry: () => void query.refetch(),
    isDeciding: mutation.isPending || bulkDecline.isPending,
    decide,
    declineWaiting: bulkDecline.mutateAsync,
  };
}

export function isDecisionFailure(
  result: AccessRequestDecisionResult | AccessDecisionFailure,
): result is AccessDecisionFailure {
  return "message" in result;
}
