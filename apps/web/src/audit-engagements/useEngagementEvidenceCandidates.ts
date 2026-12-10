import { useInfiniteQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { CheckStatus, WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import {
  candidateRowKey,
  listEvidenceCandidates,
  type EvidenceCandidate,
  type EvidenceCandidateCursor,
  type EvidenceCandidateFilterKind,
} from "./candidatesTransport";
import { engagementCandidateKeys } from "./queries";
import { loadOperatorCheckReview } from "./transport";
import { MAX_ENGAGEMENT_SELECTIONS, type AuditSelection } from "./types";

/** A review read answered for another workspace, member or role than the one asking. */
class ScopeMismatch extends Error {}

export type CheckResolutionTarget = {
  rowKey: string;
  checkId: string;
  title: string;
};

type ResolutionFailure = {
  message: string;
  targets: CheckResolutionTarget[];
};

/**
 * Unified server-searched, filterable, keyset-paged evidence candidate hook backed by
 * `GET /api/audit-engagements/evidence-candidates` and race-safe check revision digest resolution
 * for `check` and `prowler_finding` rows.
 */
export function useEngagementEvidenceCandidates({
  access,
  search,
  kinds,
  results,
  selectedCheckIds,
  committedCount,
  maxSelections = MAX_ENGAGEMENT_SELECTIONS,
  onResolvedCheck,
  onRemoveCheck,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  search: string;
  kinds: readonly EvidenceCandidateFilterKind[];
  results: readonly CheckStatus[];
  selectedCheckIds: ReadonlySet<string>;
  committedCount: number;
  maxSelections?: number;
  onResolvedCheck: (selection: Extract<AuditSelection, { kind: "check" }>, title: string) => void;
  onRemoveCheck: (checkId: string) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const [resolving, setResolving] = useState<Record<string, string>>({});
  const [resolutionFailure, setResolutionFailure] = useState<ResolutionFailure>();

  const lifetimeRef = useRef<AbortController | null>(null);
  const awaitedRef = useRef(new Map<string, symbol>());
  const resolvingRef = useRef<Record<string, string>>({});
  const digestsRef = useRef<Record<string, string>>({});
  const selectedCheckIdsRef = useRef(selectedCheckIds);
  selectedCheckIdsRef.current = selectedCheckIds;
  const committedCountRef = useRef(committedCount);
  committedCountRef.current = committedCount;
  const maxSelectionsRef = useRef(maxSelections);
  maxSelectionsRef.current = maxSelections;
  const onResolvedCheckRef = useRef(onResolvedCheck);
  onResolvedCheckRef.current = onResolvedCheck;
  const onRemoveCheckRef = useRef(onRemoveCheck);
  onRemoveCheckRef.current = onRemoveCheck;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const handledFailure = useRef<unknown>(null);
  const withdrawnKeyRef = useRef<QueryKey | null>(null);

  const scopeSession = sessionScopeKey(access).join("|");
  const queryKey = useMemo(
    () => engagementCandidateKeys.page(access, { search, kinds, results }),
    [access, kinds, results, search],
  );
  const queryKeyId = JSON.stringify(queryKey);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;

  const cachedError = queryClient.getQueryState(queryKey)?.error;
  const cachedScopeFailure = cachedError != null && isScopeFailure(cachedError) ? cachedError : null;

  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => listEvidenceCandidates(
      access,
      { search, kinds, results, cursor: pageParam },
      withRequestTimeout(signal),
    ),
    initialPageParam: null as EvidenceCandidateCursor | null,
    getNextPageParam: (last) => last.nextCursor,
    enabled: !unavailable && cachedScopeFailure === null,
  });

  const prevScopeSessionRef = useRef({ scopeSession, queryClient });
  useEffect(() => {
    const controller = new AbortController();
    lifetimeRef.current = controller;
    const previous = prevScopeSessionRef.current;
    if (previous.scopeSession !== scopeSession || previous.queryClient !== queryClient) {
      prevScopeSessionRef.current = { scopeSession, queryClient };
      if (withdrawnKeyRef.current) {
        const targetKey = withdrawnKeyRef.current;
        withdrawnKeyRef.current = null;
        queryClient.removeQueries({ queryKey: targetKey, exact: true });
      }
      handledFailure.current = null;
      setUnavailable(false);
      awaitedRef.current.clear();
      resolvingRef.current = {};
      digestsRef.current = {};
      setResolving({});
      setResolutionFailure(undefined);
    }
    return () => controller.abort();
  }, [scopeSession, queryClient]);

  // Changing or clearing search/filters drops the prior filter's cached pages once inactive, so
  // returning to an earlier search starts fresh at page 1 instead of showing stale extra pages.
  // Reopening an unmounted drawer keeps its cached pages intact.
  const prevQueryKeyRef = useRef({ id: queryKeyId, key: queryKey });
  useEffect(() => {
    const previous = prevQueryKeyRef.current;
    prevQueryKeyRef.current = { id: queryKeyId, key: queryKey };
    if (previous.id !== queryKeyId) {
      queryClient.removeQueries({ queryKey: previous.key, exact: true, type: "inactive" });
    }
  }, [queryClient, queryKey, queryKeyId]);

  const failure = query.error ?? cachedScopeFailure;
  useLayoutEffect(() => {
    if (unavailable || !failure || handledFailure.current === failure) return;
    if (!isScopeFailure(failure)) return;
    handledFailure.current = failure;
    withdrawnKeyRef.current = keyRef.current;
    setUnavailable(true);
    // Cancel in-flight reads now; purge in the passive effect below (or unmount cleanup) once
    // useInfiniteQuery's observer has applied `enabled: false`, so removal never refetches page 1.
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    if (failure instanceof ControlScopeError) {
      onAuthFailureRef.current();
    }
  }, [failure, queryClient, unavailable]);

  // Runs after useInfiniteQuery's passive effect has disabled the observer (`enabled: false`),
  // safely purging the active query without triggering a page-1 refetch.
  useEffect(() => {
    if (!unavailable) return;
    const targetKey = withdrawnKeyRef.current;
    if (!targetKey) return;
    withdrawnKeyRef.current = null;
    void queryClient.cancelQueries({ queryKey: targetKey, exact: true });
    queryClient.removeQueries({ queryKey: targetKey, exact: true });
  }, [unavailable, queryClient]);

  useEffect(() => () => {
    if (withdrawnKeyRef.current) {
      const targetKey = withdrawnKeyRef.current;
      withdrawnKeyRef.current = null;
      queryClient.removeQueries({ queryKey: targetKey, exact: true });
    }
  }, [queryClient]);

  const scopeFailed = unavailable || (failure !== null && isScopeFailure(failure));
  const data = scopeFailed ? undefined : query.data;

  const items = useMemo<EvidenceCandidate[]>(() => {
    if (!data) return [];
    const seen = new Set<string>();
    const merged: EvidenceCandidate[] = [];
    for (const page of data.pages) {
      for (const item of page.items) {
        const key = candidateRowKey(item);
        if (seen.has(key)) continue;
        seen.add(key);
        merged.push(item);
      }
    }
    return merged;
  }, [data]);

  const remainingRoom = useCallback(() => {
    const pending = Object.keys(resolvingRef.current)
      .filter((checkId) => !selectedCheckIdsRef.current.has(checkId)).length;
    return Math.max(maxSelectionsRef.current - committedCountRef.current - pending, 0);
  }, []);

  /**
   * Resolves the current evidence revision digest for each check or Prowler finding and selects
   * each one that stays waited on, strictly bounded by remaining selection capacity. Taking a
   * check back removes its wait token immediately so an earlier read that finishes later never
   * re-adds it.
   */
  const selectChecks = useCallback(async (targets: readonly CheckResolutionTarget[], maxAdditions?: number) => {
    const signal = lifetimeRef.current?.signal;
    if (!signal || signal.aborted) return;

    const liveRoom = remainingRoom();
    const room = maxAdditions === undefined ? liveRoom : Math.min(liveRoom, Math.max(maxAdditions, 0));
    if (room === 0) return;

    const known = digestsRef.current;
    const pending = resolvingRef.current;
    const seenIds = new Set<string>();
    const chosen: CheckResolutionTarget[] = [];
    for (const target of targets) {
      if (chosen.length >= room) break;
      if (seenIds.has(target.checkId)) continue;
      if (target.checkId in pending || selectedCheckIdsRef.current.has(target.checkId)) continue;
      seenIds.add(target.checkId);
      chosen.push(target);
    }
    if (chosen.length === 0) return;

    const cachedTargets: Array<{ target: CheckResolutionTarget; digest: string }> = [];
    const waiting: CheckResolutionTarget[] = [];
    for (const target of chosen) {
      const digest = known[target.checkId];
      if (digest) cachedTargets.push({ target, digest });
      else waiting.push(target);
    }

    // Commit checks whose revision digest is already known synchronously so mixed batches never
    // leave cached checks unchecked, ghost-awaited, or uncounted while uncached siblings load.
    if (cachedTargets.length > 0) {
      const nextSelected = new Set(selectedCheckIdsRef.current);
      for (const { target, digest } of cachedTargets) {
        awaitedRef.current.delete(target.checkId);
        nextSelected.add(target.checkId);
        onResolvedCheckRef.current(
          { kind: "check", checkId: target.checkId, evidenceRevisionDigest: digest },
          target.title,
        );
      }
      selectedCheckIdsRef.current = nextSelected;
      committedCountRef.current += cachedTargets.length;
    }

    if (waiting.length === 0) return;

    const reads = new Map(waiting.map((target) => [target.checkId, Symbol(target.checkId)] as const));
    for (const [id, read] of reads) awaitedRef.current.set(id, read);
    const current = (id: string) => awaitedRef.current.get(id) === reads.get(id);

    const nextResolving = { ...resolvingRef.current };
    for (const target of waiting) nextResolving[target.checkId] = target.rowKey;
    resolvingRef.current = nextResolving;
    setResolving(nextResolving);
    setResolutionFailure(undefined);

    const outcomes = await Promise.allSettled(waiting.map(async (target) => {
      const review = await loadOperatorCheckReview(target.checkId, withRequestTimeout(signal));
      if (!sameMemberScope(review, access)) {
        throw new ScopeMismatch();
      }
      return review.evidenceRevisionDigest;
    }));
    if (signal.aborted) return;

    const resolved: Record<string, string> = {};
    const failed: CheckResolutionTarget[] = [];
    let refusal: unknown;
    outcomes.forEach((outcome, index) => {
      const target = waiting[index];
      if (!target) return;
      if (outcome.status === "fulfilled") resolved[target.checkId] = outcome.value;
      else if (outcome.reason instanceof ScopeMismatch || isAuthError(outcome.reason)) refusal ??= outcome.reason;
      else if (current(target.checkId)) failed.push(target);
    });

    if (Object.keys(resolved).length > 0) {
      digestsRef.current = { ...digestsRef.current, ...resolved };
    }
    const waitingIds = new Set(waiting.map((target) => target.checkId));
    const ended = new Set([...waitingIds].filter((id) => current(id) || !awaitedRef.current.has(id)));
    if (ended.size > 0) {
      const nextResolving: Record<string, string> = {};
      for (const [id, rowKey] of Object.entries(resolvingRef.current)) {
        if (!ended.has(id)) nextResolving[id] = rowKey;
      }
      resolvingRef.current = nextResolving;
      setResolving(nextResolving);
    }
    if (failed.length > 0) {
      setResolutionFailure({
        message: `Could not select ${failed[0]!.title}. Your other choices are kept.`,
        targets: failed,
      });
    }
    if (refusal !== undefined) {
      if (refusal instanceof ScopeMismatch) onAuthFailureRef.current();
      else onAuthFailureRef.current(refusal as ApiError);
      return;
    }
    for (const target of waiting) {
      if (!current(target.checkId)) continue;
      awaitedRef.current.delete(target.checkId);
      const digest = resolved[target.checkId];
      if (digest) {
        onResolvedCheckRef.current(
          { kind: "check", checkId: target.checkId, evidenceRevisionDigest: digest },
          target.title,
        );
      }
    }
  }, [access, remainingRoom]);

  /** Takes checks out of the selection, including any whose revision digest is still in flight. */
  const unselectChecks = useCallback((checkIds: readonly string[]) => {
    const ids = new Set(checkIds);
    for (const checkId of ids) {
      awaitedRef.current.delete(checkId);
      onRemoveCheckRef.current(checkId);
    }
    let changed = false;
    const nextResolving: Record<string, string> = {};
    for (const [id, rowKey] of Object.entries(resolvingRef.current)) {
      if (ids.has(id)) {
        changed = true;
      } else {
        nextResolving[id] = rowKey;
      }
    }
    if (changed) {
      resolvingRef.current = nextResolving;
      setResolving(nextResolving);
    }
  }, []);

  const hasPages = data !== undefined;
  const loading = !scopeFailed && !hasPages && (query.isPending || query.isFetching);
  const loadingMore = !scopeFailed && query.isFetchingNextPage;
  const hasMore = !scopeFailed && Boolean(query.hasNextPage);
  const queryError = !scopeFailed && !query.isFetching && (query.isError || query.isFetchNextPageError)
    ? (query.isFetchNextPageError ? "Could not load additional evidence records." : "Could not load evidence records.")
    : undefined;
  const error = scopeFailed ? "Could not load evidence records." : (resolutionFailure?.message ?? queryError);

  const pendingRowKeys = useMemo(() => new Set(Object.values(resolving)), [resolving]);
  const pendingCount = useMemo(
    () => Object.keys(resolving).filter((checkId) => !selectedCheckIds.has(checkId)).length,
    [resolving, selectedCheckIds],
  );
  const currentRoom = Math.max(maxSelections - committedCount - pendingCount, 0);

  useEffect(() => {
    if (resolutionFailure && currentRoom === 0) {
      setResolutionFailure(undefined);
    }
  }, [currentRoom, resolutionFailure]);

  /** Repeats strictly the failed operation: failed check revisions, next page, or page 1. */
  const retry = useCallback(() => {
    if (resolutionFailure) {
      const room = remainingRoom();
      const targets = resolutionFailure.targets;
      setResolutionFailure(undefined);
      if (room > 0) void selectChecks(targets, room);
    } else if (query.isFetchNextPageError) {
      void query.fetchNextPage();
    } else {
      void query.refetch();
    }
  }, [query, remainingRoom, resolutionFailure, selectChecks]);

  const loadMore = useCallback(() => {
    if (!query.isFetchingNextPage && query.hasNextPage) {
      void query.fetchNextPage();
    }
  }, [query]);

  return {
    items,
    loading,
    loadingMore,
    hasMore,
    error,
    scopeFailed,
    pendingRowKeys,
    pendingCount,
    selectChecks,
    unselectChecks,
    retry,
    loadMore,
  };
}
