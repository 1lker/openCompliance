import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { withRequestTimeout } from "../requestTimeout";
import {
  ChangeApiError,
  ChangeScopeError,
  getChangeRecord,
  getChangeSettings,
  listChanges,
  listChangeSystems,
} from "./transport";
import type { ChangeListFilters, ChangeListPage, ChangeRecord, ChangeSettings } from "./types";

/** Query keys of the change register, all scoped to the signed-in session. */
export const changeKeys = {
  all: (access: WorkspaceAccess) => ["change-records", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...changeKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, filterKey: string) => [...changeKeys.lists(access), filterKey] as const,
  details: (access: WorkspaceAccess, changeId: string) => [...changeKeys.all(access), "detail", changeId] as const,
  detail: (access: WorkspaceAccess, changeId: string, beforeHistory: string | null = null) =>
    [...changeKeys.all(access), "detail", changeId, beforeHistory] as const,
  settings: (access: WorkspaceAccess) => [...changeKeys.all(access), "settings"] as const,
  systems: (access: WorkspaceAccess) => [...changeKeys.all(access), "systems"] as const,
};

function isChangeScopeFailure(error: unknown): boolean {
  return error instanceof ChangeScopeError
    || (error instanceof ApiError && (error.status === 401 || error.status === 403));
}

export function serializeChangeFilters(filters: ChangeListFilters): string {
  return JSON.stringify({
    q: filters.q?.trim() ?? "",
    from: filters.from ?? "",
    to: filters.to ?? "",
    state: filters.state ?? null,
    changeType: filters.changeType ?? null,
    category: filters.category ?? null,
    systemId: filters.systemId ?? null,
    source: filters.source ?? null,
    after: filters.after ?? null,
  });
}

/**
 * Cursor-paged register list backed by `usePagedRecordsQuery`. Keeps loaded rows visible under a
 * refresh failure banner with Retry and load timestamp, and withdraws immediately on scope failure.
 */
export function useChangeRegisterQuery(
  access: WorkspaceAccess,
  filters: ChangeListFilters,
  onAccessChange: (error?: ApiError) => void,
) {
  const filterKey = serializeChangeFilters(filters);
  const queryKey = useMemo(() => changeKeys.list(access, filterKey), [access, filterKey]);
  const [meta, setMeta] = useState<{
    filterKey: string;
    total: number;
    settings: ChangeSettings;
    loadedAt: string;
  } | null>(null);
  const keptRef = useRef<{
    items: ChangeRecord[];
    nextAfter: string | null;
    total: number;
    settings: ChangeSettings;
    loadedAt: string;
  } | null>(null);

  const onAccessError = useCallback((failure: unknown) => {
    keptRef.current = null;
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChange(failure);
    } else if (failure instanceof ChangeScopeError) {
      onAccessChange();
    }
  }, [onAccessChange]);

  const read = useCallback(async (before: string | null, signal: AbortSignal) => {
    const page: ChangeListPage = await listChanges(
      access,
      { ...filters, after: before ?? filters.after ?? null },
      withRequestTimeout(signal),
    );
    const loadedAt = new Date().toISOString();
    setMeta({ filterKey, total: page.total, settings: page.settings, loadedAt });
    keptRef.current = {
      items: page.changes,
      nextAfter: page.nextAfter,
      total: page.total,
      settings: page.settings,
      loadedAt,
    };
    return { items: page.changes, nextBefore: page.nextAfter };
  }, [access, filterKey, filters]);

  const records = usePagedRecordsQuery<ChangeRecord>(queryKey, read, onAccessError);

  const items = records.status === "unavailable"
    ? undefined
    : records.page?.items ?? keptRef.current?.items;
  const nextAfter = records.status === "unavailable"
    ? null
    : records.page ? records.page.nextBefore : (keptRef.current?.nextAfter ?? null);
  const total = records.status === "unavailable"
    ? 0
    : meta?.filterKey === filterKey ? meta.total : (keptRef.current?.total ?? items?.length ?? 0);
  const settings = records.status === "unavailable"
    ? null
    : meta?.settings ?? keptRef.current?.settings ?? null;
  const loadedAt = records.status === "unavailable"
    ? null
    : meta?.loadedAt ?? keptRef.current?.loadedAt ?? null;

  return {
    items,
    nextAfter,
    total,
    settings,
    loadedAt,
    status: records.status,
    busy: records.busy,
    retry: () => records.load(null),
    remember: records.remember,
  };
}

/** Detail query for one change record (used by both ChangeRecordPeek and ChangeRecordPage). */
export function useChangeRecordQuery(
  access: WorkspaceAccess,
  changeId: string | null,
  onAccessChange: (error?: ApiError) => void,
  beforeHistory: string | null = null,
) {
  const queryClient = useQueryClient();
  const [unavailable, setUnavailable] = useState(false);
  const queryKey = useMemo(
    () => (
      changeId
        ? changeKeys.detail(access, changeId, beforeHistory)
        : [...changeKeys.all(access), "detail", "none"] as const
    ),
    [access, beforeHistory, changeId],
  );
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => getChangeRecord(access, changeId!, withRequestTimeout(signal), beforeHistory),
    enabled: Boolean(changeId) && !unavailable,
    placeholderData: (previous) => (previous?.change.id === changeId ? previous : undefined),
  });

  const failure = query.error;
  useLayoutEffect(() => {
    if (!failure || unavailable || !isChangeScopeFailure(failure)) return;
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey });
    queryClient.removeQueries({ queryKey });
    if (failure instanceof ApiError) onAccessChange(failure);
    else onAccessChange();
  }, [failure, onAccessChange, queryClient, queryKey, unavailable]);

  const notFound = failure instanceof ChangeApiError && (failure.status === 404 || failure.status === 400);
  const loadedAt = query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null;

  return {
    detail: unavailable ? undefined : query.data,
    loadedAt,
    loading: !unavailable && query.isPending && Boolean(changeId),
    fetching: query.isFetching,
    notFound,
    error: !unavailable && !notFound && query.isError ? failure : null,
    retry: () => { if (!unavailable && changeId) void query.refetch(); },
  };
}

export function useChangeSettingsQuery(
  access: WorkspaceAccess,
  enabled: boolean,
) {
  return useQuery({
    queryKey: changeKeys.settings(access),
    queryFn: ({ signal }) => getChangeSettings(access, withRequestTimeout(signal)),
    enabled,
  });
}

export function useChangeSystemsQuery(
  access: WorkspaceAccess,
  enabled: boolean,
) {
  return useQuery({
    queryKey: changeKeys.systems(access),
    queryFn: ({ signal }) => listChangeSystems(access, withRequestTimeout(signal)),
    enabled,
  });
}

/** Targeted cache invalidations after a change mutation or import. */
export function useChangeMutationsSync(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const invalidateListAndRecord = useCallback((changeId?: string) => {
    void queryClient.invalidateQueries({ queryKey: changeKeys.lists(access) });
    if (changeId) {
      void queryClient.invalidateQueries({ queryKey: changeKeys.details(access, changeId) });
    }
  }, [access, queryClient]);

  const invalidateSettings = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: changeKeys.settings(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: changeKeys.lists(access) });
  }, [access, queryClient]);

  return { invalidateListAndRecord, invalidateSettings };
}
