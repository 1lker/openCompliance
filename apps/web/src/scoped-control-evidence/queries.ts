import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import {
  checkOutcomesMatchScope,
  countEvidenceStatuses,
  listScopedControlEvidence,
  scopedTotal,
  type ControlEvidenceReadiness,
} from "./transport";

/** Query keys of the control evidence read for one scope entry, scoped to the signed-in session. */
export const scopedEvidenceKeys = {
  all: (access: WorkspaceAccess) => ["scoped-control-evidence", ...sessionScopeKey(access)] as const,
  entry: (access: WorkspaceAccess, scopeEntryId: string) => [...scopedEvidenceKeys.all(access), scopeEntryId] as const,
};

function countsChanged(left: ControlEvidenceReadiness["counts"], right: ControlEvidenceReadiness["counts"]): boolean {
  return left.currentEvidence !== right.currentEvidence
    || left.staleEvidence !== right.staleEvidence
    || left.earlierEvidenceOnly !== right.earlierEvidenceOnly
    || left.noEvidence !== right.noEvidence
    || left.earlierScopeOnly !== right.earlierScopeOnly
    || left.currentCheckOutcomes?.passed !== right.currentCheckOutcomes?.passed
    || left.currentCheckOutcomes?.failed !== right.currentCheckOutcomes?.failed
    || left.currentCheckOutcomes?.insufficientEvidence !== right.currentCheckOutcomes?.insufficientEvidence
    || left.currentCheckOutcomes?.notApplicable !== right.currentCheckOutcomes?.notApplicable
    || left.currentCheckOutcomes?.notReported !== right.currentCheckOutcomes?.notReported;
}

function hasConsistentMergedSnapshot(
  previous: ControlEvidenceReadiness,
  next: ControlEvidenceReadiness,
  merged: ControlEvidenceReadiness["controls"],
): boolean {
  if (countsChanged(previous.counts, next.counts)) return false;

  const totalScoped = scopedTotal(next.counts);
  if (next.nextBefore ? merged.length >= totalScoped : merged.length !== totalScoped) {
    return false;
  }

  const mergedCounts = countEvidenceStatuses(merged);
  if (
    mergedCounts.current > next.counts.currentEvidence
    || mergedCounts.stale > (next.counts.staleEvidence ?? 0)
    || mergedCounts.earlierOnly > next.counts.earlierEvidenceOnly
    || mergedCounts.none > next.counts.noEvidence
  ) {
    return false;
  }

  if (
    next.nextBefore === null
    && (
      mergedCounts.current !== next.counts.currentEvidence
      || mergedCounts.stale !== (next.counts.staleEvidence ?? 0)
      || mergedCounts.earlierOnly !== next.counts.earlierEvidenceOnly
      || mergedCounts.none !== next.counts.noEvidence
    )
  ) {
    return false;
  }

  return checkOutcomesMatchScope(merged, next.counts.currentCheckOutcomes, next.nextBefore === null);
}

/**
 * The control evidence readiness of one program scope entry: its first page in the query cache, further pages merged
 * into that page, and a refresh that reads the first page again. A further page read while the scope's counts moved
 * starts over from the first page, so the rows on screen always agree with the counts above them.
 */
export function useScopedControlEvidence(access: WorkspaceAccess, scopeEntryId: string) {
  const queryClient = useQueryClient();
  const queryKey = scopedEvidenceKeys.entry(access, scopeEntryId);
  const moreRequest = useRef<AbortController | null>(null);

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => listScopedControlEvidence(access, scopeEntryId, null, withRequestTimeout(signal)),
    // A peek that closes or steps to another entry drops what it merged, so it never reopens on a stale longer list.
    gcTime: 0,
    // A read on focus or reconnect would put the first page back over the pages the person loaded; Refresh does it on request.
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  const more = useMutation({
    mutationFn: async () => {
      const previous = queryClient.getQueryData<ControlEvidenceReadiness>(queryKey);
      if (!previous?.nextBefore) return;
      moreRequest.current?.abort();
      const controller = new AbortController();
      moreRequest.current = controller;
      const signal = withRequestTimeout(controller.signal);
      const next = await listScopedControlEvidence(access, scopeEntryId, previous.nextBefore, signal);
      const merged = [...previous.controls, ...next.controls];
      const resolved = hasConsistentMergedSnapshot(previous, next, merged)
        ? { ...next, controls: merged }
        : await listScopedControlEvidence(access, scopeEntryId, null, signal);
      if (controller.signal.aborted) return;
      queryClient.setQueryData<ControlEvidenceReadiness>(queryKey, resolved);
    },
  });

  useEffect(() => () => moreRequest.current?.abort(), [scopeEntryId]);

  const { refetch } = query;
  const { mutate, reset } = more;
  const refresh = useCallback(() => {
    reset();
    void refetch();
  }, [refetch, reset]);
  const loadMore = useCallback(() => mutate(), [mutate]);

  return {
    data: query.data,
    loadedAt: query.dataUpdatedAt,
    isLoading: query.data === undefined && !query.isError,
    isRefreshing: query.data !== undefined && query.isFetching,
    /** The read failed: with nothing to show, or with the earlier result still shown. */
    failed: query.isError,
    isLoadingMore: more.isPending,
    loadMoreFailed: more.isError,
    refresh,
    loadMore,
  };
}
