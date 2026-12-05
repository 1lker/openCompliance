import { useQuery, useQueryClient, type QueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { sessionScopeKey, shouldRetry } from "../data/queryClient";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import type { PolicyControlLink } from "./linksTransport";

/** Query keys of policy links and the required-policy list, all scoped to the signed-in session. */
export const policyLinkKeys = {
  all: (access: WorkspaceAccess) => ["policy-links", ...sessionScopeKey(access)] as const,
  required: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "required"] as const,
  policyControls: (access: WorkspaceAccess, policyId: string) =>
    [...policyLinkKeys.all(access), "policy", policyId] as const,
  controlPolicies: (access: WorkspaceAccess, controlId: string) =>
    [...policyLinkKeys.all(access), "control", controlId] as const,
  /** Every policy of the workspace, for the policy picker. */
  policyChoices: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "policy-choices"] as const,
  /** The starter policy templates of this release. */
  templates: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "templates"] as const,
  /** Controls by page, newest first, for the control picker. */
  controlChoices: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "control-choices"] as const,
};

/**
 * Hands a refused read to the screen's access path. A 401 already goes through the session-expiry
 * path of the query client, so only a 403 is passed on here.
 */
export function reportAccessError(onAccessChange: (error?: ApiError) => void) {
  return (failure: unknown) => {
    if (failure instanceof ApiError && failure.status === 403) onAccessChange(failure);
  };
}

/**
 * Invalidates the exact reads a link or unlink changes: the required list, the policy's links and
 * each control's links.
 */
export function invalidateLinkReads(
  queryClient: QueryClient, access: WorkspaceAccess, policyId: string, links: readonly Pick<PolicyControlLink, "controlId">[],
) {
  const keys: QueryKey[] = [
    policyLinkKeys.required(access),
    policyLinkKeys.policyControls(access, policyId),
    ...[...new Set(links.map((link) => link.controlId))].map((controlId) => policyLinkKeys.controlPolicies(access, controlId)),
  ];
  return Promise.all(keys.map((queryKey) => queryClient.invalidateQueries({ queryKey, exact: true })));
}

/**
 * A whole list read through the query cache. A failed refetch keeps the last good result; a scope
 * failure withdraws it and reports the failure once.
 */
export function useLinkQuery<T>(
  queryKey: QueryKey,
  read: (signal: AbortSignal) => Promise<T>,
  onAccessError: (failure: unknown) => void,
  enabled = true,
) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => read(bounded(signal)),
    enabled: enabled && !unavailable,
    retry: (failureCount, failure) => !isScopeFailure(failure) && shouldRetry(failureCount, failure),
  });

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    onAccessError(failure);
    return true;
  }, [onAccessError, queryClient]);

  const failure = query.error;
  useLayoutEffect(() => {
    if (failure) rejectScope(failure);
  }, [failure, rejectScope]);

  const data = unavailable ? undefined : query.data;
  const status = unavailable ? "unavailable" : query.isFetching ? "loading" : query.isError ? "error" : data !== undefined ? "ready" : "loading";
  return {
    data,
    status,
    refetch: () => { if (!unavailable) void query.refetch(); },
    rejectScope,
  } as const;
}
