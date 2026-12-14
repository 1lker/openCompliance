import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState } from "react";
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

/** The pages read after the first, and the page on screen: 0 is the first page, 1 the first of `pages`. */
type PagesRead = { base: ControlEvidenceReadiness; pages: ControlEvidenceReadiness[]; at: number };

/**
 * The control evidence readiness of one program scope entry, one page of controls at a time for `RecordPages`. The first
 * page is held in the query cache and a refresh reads it again; each further page is read from the cursor that ended
 * the page before it, and a page read once comes back when it is returned to. The facts above the rows are the ones the
 * page on screen was read with. A further page read while the scope's counts moved starts over from the first page, so
 * the rows on screen always agree with the counts above them.
 */
export function useScopedControlEvidence(access: WorkspaceAccess, scopeEntryId: string) {
  const queryClient = useQueryClient();
  const queryKey = scopedEvidenceKeys.entry(access, scopeEntryId);
  const moreRequest = useRef<AbortController | null>(null);
  const [read, setRead] = useState<PagesRead | null>(null);

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => listScopedControlEvidence(access, scopeEntryId, null, withRequestTimeout(signal)),
    // A peek that closes or steps to another entry drops what it read, so it never reopens on a stale later page.
    gcTime: 0,
    // A read on focus or reconnect would put the first page back over the page the person is on; Refresh does it on request.
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  // The pages read after the first belong to the first page they were read from: a new first page starts again.
  const first = query.data;
  const kept = first && read?.base === first ? read : null;
  const pages = first ? [first, ...(kept?.pages ?? [])] : [];
  const at = kept?.at ?? 0;
  const shown = pages[at];

  const more = useMutation({
    mutationFn: async () => {
      const previous = shown;
      if (!first || !previous?.nextBefore) return;
      moreRequest.current?.abort();
      const controller = new AbortController();
      moreRequest.current = controller;
      const signal = withRequestTimeout(controller.signal);
      const next = await listScopedControlEvidence(access, scopeEntryId, previous.nextBefore, signal);
      const merged = [...pages.slice(0, at + 1).flatMap((entry) => entry.controls), ...next.controls];
      if (hasConsistentMergedSnapshot(previous, next, merged)) {
        if (controller.signal.aborted) return;
        setRead({ base: first, pages: [...pages.slice(1, at + 1), next], at: at + 1 });
        return;
      }
      const restarted = await listScopedControlEvidence(access, scopeEntryId, null, signal);
      if (controller.signal.aborted) return;
      setRead(null);
      queryClient.setQueryData<ControlEvidenceReadiness>(queryKey, restarted);
    },
  });

  useEffect(() => () => moreRequest.current?.abort(), [scopeEntryId]);

  const { refetch } = query;
  const { mutate, reset } = more;
  const refresh = useCallback(() => {
    reset();
    void refetch();
  }, [refetch, reset]);
  const readNext = () => {
    reset();
    mutate();
  };
  const busy = query.isFetching || more.isPending;
  const goTo = (target: number) => {
    const index = target - 1;
    if (!first || busy || index < 0 || index === at) return;
    if (index < pages.length) {
      reset();
      setRead({ base: first, pages: pages.slice(1), at: index });
    } else if (index === at + 1 && shown?.nextBefore) {
      readNext();
    }
  };

  return {
    /** The page on screen, with the facts it was read with. */
    data: shown,
    loadedAt: query.dataUpdatedAt,
    isLoading: query.data === undefined && !query.isError,
    isRefreshing: query.data !== undefined && query.isFetching,
    /** The read failed: with nothing to show, or with the earlier result still shown. */
    failed: query.isError,
    /** A page is being read, while the page read last stays on screen. */
    isReadingPage: more.isPending,
    /** The page asked for could not be read; the page read last is still on screen. */
    pageFailed: more.isError,
    /** The number of the page on screen, 1-based. */
    pageNumber: at + 1,
    refresh,
    goTo,
    retryPage: readNext,
  };
}
