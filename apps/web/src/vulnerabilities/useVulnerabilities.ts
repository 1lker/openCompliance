import { keepPreviousData, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import {
  vulnerabilityKeys,
  vulnerabilityListQuery,
  vulnerabilityPolicyQuery,
  vulnerabilityScopeOptionsQuery,
} from "./queries";
import { getVulnerability, VulnerabilityApiError } from "./transport";
import type {
  Vulnerability,
  VulnerabilityDetail,
  VulnerabilityListFilters,
  VulnerabilityListPage,
} from "./types";

/**
 * Keeps the last good page visible while another page or filter loads and across a transient failure,
 * so Retry keeps loaded rows on screen. A scope failure (401/403 or workspace/member mismatch)
 * withdraws every cached query for the family immediately.
 */
function useScopedKeptQuery<T>(
  familyKey: QueryKey,
  queryOptions: { queryKey: QueryKey; queryFn: (context: { signal: AbortSignal }) => Promise<T> },
  onAccessChange: (error?: ApiError) => void,
  enabled = true,
) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const query = useQuery({
    queryKey: queryOptions.queryKey,
    queryFn: ({ signal }) => queryOptions.queryFn({ signal }),
    placeholderData: keepPreviousData,
    enabled: enabled && !unavailable,
  });

  const kept = useRef<{ data: T; at: number } | undefined>(undefined);
  if (!unavailable && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { data: query.data, at: query.dataUpdatedAt };
  }
  const familyRef = useRef(familyKey);
  familyRef.current = familyKey;

  const failure = query.error;
  useLayoutEffect(() => {
    if (unavailable || !failure || !isScopeFailure(failure)) return;
    setUnavailable(true);
    kept.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    if (failure instanceof ControlScopeError) onAccessChange();
  }, [failure, onAccessChange, queryClient, unavailable]);

  const outOfScope = unavailable || (failure !== null && isScopeFailure(failure));
  const shown = outOfScope
    ? undefined
    : query.data !== undefined
      ? { data: query.data, at: query.dataUpdatedAt }
      : query.isError
        ? kept.current
        : undefined;

  return {
    query,
    data: shown?.data,
    loadedAt: shown?.at,
    current: outOfScope || query.isPlaceholderData ? undefined : query.data,
    failure: outOfScope ? null : failure,
    unavailable: outOfScope,
    isFetching: query.isFetching,
    settled: !query.isPlaceholderData,
    retry: () => {
      if (!outOfScope) void query.refetch();
    },
  };
}

export function useVulnerabilityList(
  access: WorkspaceAccess,
  filters: VulnerabilityListFilters,
  before: string | null,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const result = useScopedKeptQuery<VulnerabilityListPage>(
    vulnerabilityKeys.all(access),
    vulnerabilityListQuery(access, filters, before),
    onAccessChange,
  );

  const patchVulnerabilityInLists = useCallback((updated: Vulnerability) => {
    queryClient.setQueriesData<VulnerabilityListPage>(
      { queryKey: vulnerabilityKeys.lists(access) },
      (current) => {
        if (!current) return current;
        const exists = current.vulnerabilities.some((item) => item.id === updated.id);
        if (!exists) return current;
        return {
          ...current,
          vulnerabilities: current.vulnerabilities.map((item) => (item.id === updated.id ? updated : item)),
        };
      },
    );
  }, [access, queryClient]);

  const invalidateLists = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.lists(access) });
  }, [access, queryClient]);

  return {
    ...result,
    patchVulnerabilityInLists,
    invalidateLists,
  };
}

function isDetailScopeFailure(failure: unknown): boolean {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
}

export function useVulnerabilityDetail(
  access: WorkspaceAccess,
  id: string | null,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const validId = id !== null && isProgramRecordId(id);
  const [unavailable, setUnavailable] = useState(false);

  const query = useQuery<VulnerabilityDetail>({
    queryKey: vulnerabilityKeys.detail(access, id ?? "none"),
    queryFn: ({ signal }) => (validId
      ? getVulnerability(access, id, signal)
      : Promise.reject(new VulnerabilityApiError(404, "not_found"))),
    enabled: validId && !unavailable,
    retry: (failureCount, error) => {
      if (error instanceof VulnerabilityApiError && (error.status === 404 || error.status === 400)) return false;
      return failureCount < 1 && error instanceof TypeError;
    },
  });

  const failure = query.error;
  useLayoutEffect(() => {
    if (unavailable || !failure || !isDetailScopeFailure(failure)) return;
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: vulnerabilityKeys.all(access) });
    queryClient.removeQueries({ queryKey: vulnerabilityKeys.all(access) });
    if (failure instanceof ControlScopeError) onAccessChange();
  }, [access, failure, onAccessChange, queryClient, unavailable]);

  const outOfScope = unavailable || (failure !== null && isDetailScopeFailure(failure));
  const missing = !validId
    || (!outOfScope && failure instanceof VulnerabilityApiError && (failure.status === 404 || failure.status === 400));

  const setDetail = useCallback((detail: VulnerabilityDetail) => {
    queryClient.setQueryData(vulnerabilityKeys.detail(access, detail.vulnerability.id), detail);
  }, [access, queryClient]);

  const invalidateDetail = useCallback((targetId: string) => {
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.detail(access, targetId), exact: true });
  }, [access, queryClient]);

  return {
    data: outOfScope || missing ? undefined : query.data,
    loadedAt: outOfScope || missing || query.data === undefined ? undefined : query.dataUpdatedAt,
    status: outOfScope
      ? ("unavailable" as const)
      : missing
        ? ("missing" as const)
        : query.isError
          ? ("failed" as const)
          : query.data !== undefined
            ? ("ready" as const)
            : ("loading" as const),
    isFetching: query.isFetching,
    retry: () => {
      if (!outOfScope && validId) void query.refetch();
    },
    setDetail,
    invalidateDetail,
  };
}

export function useVulnerabilityPolicy(access: WorkspaceAccess, enabled: boolean) {
  return useQuery({
    ...vulnerabilityPolicyQuery(access),
    enabled: enabled && access.role === "operator",
  });
}

export function useVulnerabilityScopeOptions(access: WorkspaceAccess, enabled: boolean) {
  return useQuery({
    ...vulnerabilityScopeOptionsQuery(access),
    enabled: enabled && access.role === "operator",
  });
}
