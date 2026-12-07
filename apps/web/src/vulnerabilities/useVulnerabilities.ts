import { keepPreviousData, useQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { isProgramRecordId } from "../program-scope/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import {
  vulnerabilityHistoryQuery,
  vulnerabilityKeys,
  vulnerabilityListQuery,
  vulnerabilityPolicyQuery,
} from "./queries";
import { getVulnerability, VulnerabilityApiError } from "./transport";
import type {
  Vulnerability,
  VulnerabilityDetail,
  VulnerabilityHistoryEntry,
  VulnerabilityHistoryPage,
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
  enabled = true,
) {
  const queryClient = useQueryClient();
  const validId = id !== null && isProgramRecordId(id);
  const [unavailable, setUnavailable] = useState(false);

  const query = useQuery<VulnerabilityDetail>({
    queryKey: vulnerabilityKeys.detail(access, id ?? "none"),
    queryFn: ({ signal }) => (validId
      ? getVulnerability(access, id, signal)
      : Promise.reject(new VulnerabilityApiError(404, "not_found"))),
    enabled: enabled && validId && !unavailable,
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

const EMPTY_HISTORY: readonly VulnerabilityHistoryEntry[] = [];

interface KeptHistoryPage {
  scope: string;
  page: number;
  entries: readonly VulnerabilityHistoryEntry[];
  nextBefore: string | null;
}

/**
 * Cursor-pages vulnerability history through TanStack Query under `vulnerabilityKeys`.
 * Page 1 comes from `detail.history`; older pages read `GET /api/vulnerabilities/{id}/history`
 * with the workspace QueryClient's single transient retry and keep the last loaded page on failure.
 * A 401/403/scope failure clears loaded entries at once; a 404 transitions to the record's missing state.
 */
export function useVulnerabilityHistory(
  access: WorkspaceAccess,
  vulnerabilityId: string,
  firstEntries: readonly VulnerabilityHistoryEntry[],
  firstNextBefore: string | null,
  resetKey: string,
  onScopeLost: (kind: "missing" | "unavailable") => void,
) {
  const queryClient = useQueryClient();
  const historiesKey = vulnerabilityKeys.histories(access, vulnerabilityId);
  const scopeId = `${JSON.stringify(historiesKey)}:${resetKey}`;

  const [state, setState] = useState<{
    scope: string;
    cursors: string[];
    loss: "missing" | "unavailable" | null;
  }>({ scope: scopeId, cursors: [], loss: null });

  if (state.scope !== scopeId) {
    setState({ scope: scopeId, cursors: [], loss: null });
  }

  const activeCursors = state.scope === scopeId ? state.cursors : [];
  const activeLoss = state.scope === scopeId ? state.loss : null;
  const activeCursor = activeCursors.at(-1) ?? null;
  const page = activeCursors.length + 1;

  const historiesKeyRef = useRef(historiesKey);
  historiesKeyRef.current = historiesKey;
  const scopeIdRef = useRef(scopeId);
  scopeIdRef.current = scopeId;
  const onScopeLostRef = useRef(onScopeLost);
  onScopeLostRef.current = onScopeLost;

  const query = useQuery<VulnerabilityHistoryPage>({
    ...vulnerabilityHistoryQuery(access, vulnerabilityId, activeCursor),
    placeholderData: keepPreviousData,
    enabled: activeCursor !== null && activeLoss === null,
  });

  const kept = useRef<KeptHistoryPage | undefined>(undefined);
  if (activeLoss !== null) {
    kept.current = undefined;
  } else if (activeCursor === null) {
    kept.current = { scope: scopeId, page: 1, entries: firstEntries, nextBefore: firstNextBefore };
  } else if (query.data !== undefined && !query.isPlaceholderData) {
    kept.current = {
      scope: scopeId,
      page,
      entries: query.data.history,
      nextBefore: query.data.nextBefore,
    };
  }

  const failure = activeCursor !== null ? query.error : null;
  const scopeFailure = failure !== null && isDetailScopeFailure(failure);
  const notFoundFailure = failure !== null
    && !scopeFailure
    && failure instanceof VulnerabilityApiError
    && (failure.status === 404 || failure.status === 400);
  const loss: "missing" | "unavailable" | null = activeLoss
    ?? (scopeFailure ? "unavailable" : notFoundFailure ? "missing" : null);

  useLayoutEffect(() => {
    if (activeLoss !== null || (!scopeFailure && !notFoundFailure)) return;
    const nextLoss: "missing" | "unavailable" = scopeFailure ? "unavailable" : "missing";
    kept.current = undefined;
    setState((current) => ({
      scope: scopeIdRef.current,
      cursors: current.scope === scopeIdRef.current ? current.cursors : [],
      loss: nextLoss,
    }));
    void queryClient.cancelQueries({ queryKey: historiesKeyRef.current });
    queryClient.removeQueries({ queryKey: historiesKeyRef.current, type: "inactive" });
    onScopeLostRef.current(nextLoss);
  }, [activeLoss, notFoundFailure, queryClient, scopeFailure]);

  useEffect(() => {
    if (activeLoss === null) return;
    void queryClient.cancelQueries({ queryKey: historiesKeyRef.current });
    queryClient.removeQueries({ queryKey: historiesKeyRef.current });
  }, [activeLoss, queryClient]);

  const keptForScope = kept.current?.scope === scopeId ? kept.current : undefined;
  const shownPage: { page: number; entries: readonly VulnerabilityHistoryEntry[]; nextBefore: string | null } = loss !== null
    ? { page: 1, entries: EMPTY_HISTORY, nextBefore: null }
    : activeCursor === null
      ? { page: 1, entries: firstEntries, nextBefore: firstNextBefore }
      : query.data !== undefined && !query.isPlaceholderData
        ? { page, entries: query.data.history, nextBefore: query.data.nextBefore }
        : keptForScope
          ?? { page: 1, entries: firstEntries, nextBefore: firstNextBefore };

  const currentNextBefore = loss !== null
    ? null
    : activeCursor === null
      ? firstNextBefore
      : !query.isPlaceholderData && query.data !== undefined
        ? query.data.nextBefore
        : null;
  const { isFetching, refetch } = query;
  const turning = activeCursor !== null && loss === null && isFetching;
  const failed = activeCursor !== null && loss === null && query.isError;
  const settled = activeCursor === null || (!query.isPlaceholderData && !isFetching);

  const goToPage = useCallback((targetPage: number) => {
    if (loss !== null || !settled || targetPage < 1 || targetPage === page) return;
    if (targetPage === 1) {
      setState((current) => ({
        scope: scopeIdRef.current,
        cursors: [],
        loss: current.scope === scopeIdRef.current ? current.loss : null,
      }));
      return;
    }
    if (targetPage > page) {
      if (!currentNextBefore) return;
      setState((current) => ({
        scope: scopeIdRef.current,
        cursors: [...(current.scope === scopeIdRef.current ? current.cursors : []), currentNextBefore],
        loss: current.scope === scopeIdRef.current ? current.loss : null,
      }));
      return;
    }
    setState((current) => ({
      scope: scopeIdRef.current,
      cursors: (current.scope === scopeIdRef.current ? current.cursors : []).slice(0, Math.max(0, targetPage - 1)),
      loss: current.scope === scopeIdRef.current ? current.loss : null,
    }));
  }, [currentNextBefore, loss, page, settled]);

  const retry = useCallback(() => {
    if (loss !== null || activeCursor === null || isFetching) return;
    void refetch();
  }, [activeCursor, isFetching, loss, refetch]);

  return {
    page,
    shownPage: shownPage.page,
    entries: shownPage.entries,
    hasMore: currentNextBefore !== null,
    turning,
    failed,
    status: loss ?? (failed ? ("error" as const) : ("ready" as const)),
    goToPage,
    retry,
  };
}

export function useVulnerabilityPolicy(access: WorkspaceAccess, enabled: boolean) {
  return useQuery({
    ...vulnerabilityPolicyQuery(access),
    enabled: enabled && access.role === "operator",
  });
}
