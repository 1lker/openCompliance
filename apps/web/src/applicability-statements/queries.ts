import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { ScopePage } from "../program-scope/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import {
  listStatements, readStatementDetailPage, type Statement, type StatementDetailPage, type StatementEntry,
} from "./transport";

/** Query keys for applicability statements, all scoped to the signed-in session. */
export const statementKeys = {
  all: (access: WorkspaceAccess) => ["applicability-statements", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...statementKeys.all(access), "list"] as const,
  listPage: (access: WorkspaceAccess, before: string | null) => [...statementKeys.list(access), before] as const,
  detail: (access: WorkspaceAccess, statementId: string) => [...statementKeys.all(access), "detail", statementId] as const,
  detailPage: (access: WorkspaceAccess, statementId: string, before: string | null) =>
    [...statementKeys.detail(access, statementId), before] as const,
};

function isMissingStatementError(failure: unknown): boolean {
  return failure instanceof ApiError && (failure.status === 404 || failure.status === 400);
}

/**
 * One server page of applicability statements at a time, newest first.
 * Keeps the last loaded page visible while paging or after a transient failure so Retry and Pagination stay in reach.
 */
export function useStatementRegister(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  enabled = true,
) {
  const queryClient = useQueryClient();
  const [cursors, setCursors] = useState<string[]>([]);
  const [unavailable, setUnavailable] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const kept = useRef<{ data: ScopePage<Statement>; at: number } | undefined>(undefined);
  const before = cursors.at(-1) ?? null;

  const family = useMemo(() => statementKeys.all(access), [access]);
  const familyHash = JSON.stringify(family);
  const familyRef = useRef(family);
  familyRef.current = family;

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [familyHash]);

  const query = useQuery({
    queryKey: statementKeys.listPage(access, before),
    queryFn: ({ signal }) => listStatements(access, before, withRequestTimeout(signal)),
    placeholderData: keepPreviousData,
    enabled: enabled && !unavailable,
  });

  if (!unavailable && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { data: query.data, at: query.dataUpdatedAt };
  }

  const withdraw = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    lifetime.current?.abort();
    setUnavailable(true);
    kept.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    return true;
  }, [queryClient]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!withdraw(failure)) return false;
    if (isAuthError(failure)) onAccessChange(failure);
    return true;
  }, [onAccessChange, withdraw]);

  const failure = query.error;
  useLayoutEffect(() => {
    if (failure) withdraw(failure);
  }, [failure, withdraw]);

  const outOfScope = unavailable || (failure !== null && isScopeFailure(failure));
  const shown = outOfScope
    ? undefined
    : query.data !== undefined
      ? { data: query.data, at: query.dataUpdatedAt }
      : query.isError
        ? kept.current
        : undefined;
  const current = outOfScope || query.isPlaceholderData ? undefined : query.data;
  const nextBefore = current?.nextBefore ?? null;
  const settled = !query.isPlaceholderData && !query.isFetching;

  const findCached = useCallback((id: string): Statement | undefined => {
    const direct = shown?.data.items.find((item) => item.id === id);
    if (direct) return direct;
    const entries = queryClient.getQueriesData<ScopePage<Statement>>({ queryKey: statementKeys.list(access) });
    for (const [, page] of entries) {
      const match = page?.items.find((item) => item.id === id);
      if (match) return match;
    }
    return undefined;
  }, [access, queryClient, shown]);

  const remember = useCallback((saved: Statement) => {
    setCursors([]);
    queryClient.setQueryData<ScopePage<Statement>>(statementKeys.listPage(access, null), (existing) => {
      if (!existing) return { items: [saved], nextBefore: null };
      const items = [saved, ...existing.items.filter((item) => item.id !== saved.id)].slice(0, REGISTER_PAGE_SIZE);
      return { ...existing, items };
    });
    void queryClient.invalidateQueries({ queryKey: statementKeys.list(access) });
  }, [access, queryClient]);

  return {
    data: shown?.data,
    loadedAt: shown?.at,
    loading: !outOfScope && query.isFetching && !shown,
    failure: outOfScope ? null : failure,
    unavailable: outOfScope,
    page: cursors.length + 1,
    hasMore: nextBefore !== null,
    settled,
    goTo: (target: number) => {
      if (!settled) return;
      if (target > cursors.length + 1 && nextBefore) setCursors([...cursors, nextBefore]);
      else if (target < cursors.length + 1) setCursors(cursors.slice(0, target - 1));
    },
    retry: () => {
      if (enabled && !outOfScope) void query.refetch();
    },
    rejectScope,
    mutationSignal: () => lifetime.current?.signal,
    findCached,
    remember,
  };
}

/** One server page of a statement's pinned controls in the query cache, with its 0-based starting offset. */
type CachedStatementDetailPage = StatementDetailPage & { pageStart: number };

/**
 * One applicability statement and one server page of its pinned controls, newest control ID first.
 * Enforces the cumulative entry count across pages, keeps loaded rows on transient failures, and
 * separates 404 not-found from scope/integrity refusals.
 */
export function useStatementDetail(
  access: WorkspaceAccess,
  statementId: string | null,
  onAccessChange: (error?: ApiError) => void,
  initialStatement?: Statement,
) {
  const queryClient = useQueryClient();
  const [cursors, setCursors] = useState<string[]>([]);
  const [unavailable, setUnavailable] = useState(false);
  const [notFound, setNotFound] = useState(statementId === null);
  const countsByCursor = useRef(new Map<string, number>());
  const observedEntries = useRef(new Map<string, StatementEntry>());
  const expectedStatement = useRef<Statement | undefined>(initialStatement);
  const kept = useRef<{ data: CachedStatementDetailPage; at: number } | undefined>(undefined);
  const detailFamily = useMemo(
    () => (statementId ? statementKeys.detail(access, statementId) : null),
    [access, statementId],
  );
  const detailScope = detailFamily ? JSON.stringify(detailFamily) : null;
  const lastScope = useRef(detailScope);

  if (lastScope.current !== detailScope) {
    lastScope.current = detailScope;
    countsByCursor.current = new Map();
    observedEntries.current = new Map();
    expectedStatement.current = initialStatement;
    kept.current = undefined;
    setCursors([]);
    setUnavailable(false);
    setNotFound(statementId === null);
  }

  const recordCachedPage = useCallback((page: CachedStatementDetailPage, pageCursor?: string | null) => {
    if (!expectedStatement.current) expectedStatement.current = page.statement;
    if (pageCursor !== undefined && pageCursor !== null) {
      countsByCursor.current.set(pageCursor, page.pageStart);
    }
    if (page.nextBefore !== null) {
      countsByCursor.current.set(page.nextBefore, page.pageStart + page.items.length);
    }
    for (const item of page.items) observedEntries.current.set(item.controlId, item);
  }, []);

  const hydrateFromCache = useCallback(() => {
    if (!detailFamily) return;
    const cached = queryClient.getQueriesData<CachedStatementDetailPage>({ queryKey: detailFamily });
    for (const [key, page] of cached) {
      if (!page) continue;
      const cursor = key.at(-1);
      recordCachedPage(page, typeof cursor === "string" ? cursor : null);
    }
  }, [detailFamily, queryClient, recordCachedPage]);

  useEffect(() => {
    if (initialStatement && !expectedStatement.current) expectedStatement.current = initialStatement;
  }, [initialStatement]);

  const before = cursors.at(-1) ?? null;
  const family = useMemo(() => statementKeys.all(access), [access]);
  const familyRef = useRef(family);
  familyRef.current = family;

  const query = useQuery<CachedStatementDetailPage>({
    queryKey: statementKeys.detailPage(access, statementId ?? "invalid", before),
    queryFn: async ({ signal }) => {
      if (!statementId) throw new ControlScopeError();
      if (!expectedStatement.current || (before !== null && !countsByCursor.current.has(before))) {
        hydrateFromCache();
      }
      const acceptedBefore = before === null ? 0 : countsByCursor.current.get(before);
      if (acceptedBefore === undefined) throw new ControlScopeError();
      const page = await readStatementDetailPage(
        access, statementId, before, acceptedBefore, withRequestTimeout(signal), expectedStatement.current,
      );
      const cachedPage: CachedStatementDetailPage = { ...page, pageStart: acceptedBefore };
      expectedStatement.current = page.statement;
      if (!signal.aborted) recordCachedPage(cachedPage, before);
      return cachedPage;
    },
    placeholderData: keepPreviousData,
    enabled: statementId !== null && !unavailable && !notFound,
  });

  if (!unavailable && !notFound && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { data: query.data, at: query.dataUpdatedAt };
  }

  const withdraw = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    setUnavailable(true);
    kept.current = undefined;
    countsByCursor.current = new Map();
    observedEntries.current = new Map();
    expectedStatement.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    return true;
  }, [queryClient]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!withdraw(failure)) return false;
    if (isAuthError(failure)) onAccessChange(failure);
    return true;
  }, [onAccessChange, withdraw]);

  const failure = query.error;
  useLayoutEffect(() => {
    if (!failure) return;
    if (isAuthError(failure)) {
      withdraw(failure);
    } else if (isMissingStatementError(failure) && !kept.current) {
      setNotFound(true);
    } else if (isScopeFailure(failure)) {
      withdraw(failure);
    }
  }, [failure, withdraw]);

  const outOfScope = unavailable || (failure !== null && !isMissingStatementError(failure) && isScopeFailure(failure))
    || (failure !== null && isMissingStatementError(failure) && Boolean(kept.current));
  const missing = notFound || (failure !== null && isMissingStatementError(failure) && !kept.current);
  if (!outOfScope && !missing) hydrateFromCache();
  const shown = outOfScope || missing
    ? undefined
    : query.data !== undefined
      ? { data: query.data, at: query.dataUpdatedAt }
      : query.isError
        ? kept.current
        : undefined;
  const current = outOfScope || missing || query.isPlaceholderData ? undefined : query.data;
  const nextBefore = current?.nextBefore ?? null;
  const settled = !query.isPlaceholderData && !query.isFetching;
  const pageStart = shown?.data.pageStart ?? 0;

  return {
    data: shown?.data,
    statement: shown?.data.statement ?? (outOfScope || missing ? undefined : initialStatement),
    loadedAt: shown?.at,
    knownEntries: outOfScope || missing ? [] : [...observedEntries.current.values()],
    loading: !outOfScope && !missing && query.isFetching && !shown,
    failure: outOfScope || missing ? null : failure,
    unavailable: outOfScope,
    notFound: missing,
    page: cursors.length + 1,
    pageStart,
    hasMore: nextBefore !== null,
    settled,
    goTo: (target: number) => {
      if (!settled) return;
      if (target > cursors.length + 1 && nextBefore) setCursors([...cursors, nextBefore]);
      else if (target < cursors.length + 1) setCursors(cursors.slice(0, target - 1));
    },
    retry: () => {
      if (!outOfScope && !missing) void query.refetch();
    },
    rejectScope,
  };
}
