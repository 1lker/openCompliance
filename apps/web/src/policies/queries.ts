import { useQuery, useQueryClient, type InvalidateOptions, type QueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import type { PolicyControlLink } from "./linksTransport";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";

/** Query keys of the policy register, scoped to the signed-in session. */
export const policyKeys = {
  all: (access: WorkspaceAccess) => ["policies", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...policyKeys.all(access), "list"] as const,
  list: (
    access: WorkspaceAccess,
    q = "",
    facets?: { state?: readonly string[]; owner?: readonly string[]; review?: readonly string[] },
  ) => {
    const state = facets?.state?.length ? [...facets.state].sort().join(",") : "";
    const owner = facets?.owner?.length ? [...facets.owner].sort().join(",") : "";
    const review = facets?.review?.length ? [...facets.review].sort().join(",") : "";
    if (!state && !owner && !review) {
      return [...policyKeys.lists(access), q.trim()] as const;
    }
    return [...policyKeys.lists(access), q.trim(), state, owner, review] as const;
  },
  /** The pages after the first of one list, read together to group the whole library: under that list's own key. */
  remaining: (
    access: WorkspaceAccess,
    q: string,
    facets: { state?: readonly string[]; owner?: readonly string[]; review?: readonly string[] } | undefined,
    after: string | null,
  ) => [...policyKeys.list(access, q, facets), "after", after] as const,
};

/** Query keys of policy links and the required-policy list, all scoped to the signed-in session. */
export const policyLinkKeys = {
  all: (access: WorkspaceAccess) => ["policy-links", ...sessionScopeKey(access)] as const,
  required: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "required"] as const,
  policyControls: (access: WorkspaceAccess, policyId: string) =>
    [...policyLinkKeys.all(access), "policy", policyId] as const,
  /** The exceptions to one policy, by page. */
  exceptions: (access: WorkspaceAccess, policyId: string) =>
    [...policyLinkKeys.all(access), "exceptions", policyId] as const,
  controlPoliciesAll: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "control"] as const,
  controlPolicies: (access: WorkspaceAccess, controlId: string) =>
    [...policyLinkKeys.controlPoliciesAll(access), controlId] as const,
  /** Every policy of the workspace, for the policy picker. */
  policyChoices: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "policy-choices"] as const,
  /** The starter policy templates of this release. */
  templates: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "templates"] as const,
  /** Controls by page, newest first, for the control picker. */
  controlChoices: (access: WorkspaceAccess) => [...policyLinkKeys.all(access), "control-choices"] as const,
};

/**
 * Clears or invalidates cached views whose rows a policy write can change:
 * the policy register list, policy picker choices, required-policy standings, and control policy links.
 */
export function invalidatePolicyData(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  options?: { keepMountedList?: boolean },
) {
  if (options?.keepMountedList) {
    void queryClient.invalidateQueries({ queryKey: policyKeys.lists(access) });
  } else {
    queryClient.removeQueries({ queryKey: policyKeys.lists(access) });
  }
  void queryClient.invalidateQueries({ queryKey: policyLinkKeys.policyChoices(access), exact: true });
  void queryClient.invalidateQueries({
    queryKey: policyLinkKeys.required(access),
    exact: true,
    refetchType: options?.keepMountedList ? "none" : "active",
  });
  queryClient.removeQueries({ queryKey: policyLinkKeys.controlPoliciesAll(access), type: "inactive" });
  void queryClient.invalidateQueries({ queryKey: policyLinkKeys.controlPoliciesAll(access), type: "active" });
}

/**
 * Invalidates the exact reads a link or unlink changes: the required list, the policy's links and
 * each control's links. Pass `{ cancelRefetch: false }` right after `invalidatePolicyData` to wait for
 * the reads it has just started instead of sending them again.
 */
export function invalidateLinkReads(
  queryClient: QueryClient, access: WorkspaceAccess, policyId: string, links: readonly Pick<PolicyControlLink, "controlId">[],
  options?: InvalidateOptions,
) {
  const keys: QueryKey[] = [
    policyLinkKeys.required(access),
    policyLinkKeys.policyControls(access, policyId),
    ...[...new Set(links.map((link) => link.controlId))].map((controlId) => policyLinkKeys.controlPolicies(access, controlId)),
  ];
  return Promise.all(keys.map((queryKey) => queryClient.invalidateQueries({ queryKey, exact: true }, options)));
}

/**
 * A whole list read through the query cache. A failed refetch keeps the last good result; a scope
 * failure withdraws it and reports the failure once.
 */
export function useLinkQuery<T>(
  queryKey: QueryKey,
  read: (signal: AbortSignal) => Promise<T>,
  onAccessError?: (failure: unknown) => void,
  enabled = true,
) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => read(withRequestTimeout(signal)),
    enabled: enabled && !unavailable,
  });

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    onAccessError?.(failure);
    closeAfterRefusal(failure, () => {
      setUnavailable(true);
      void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
      queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    });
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
