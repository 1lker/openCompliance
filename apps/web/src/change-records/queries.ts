import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listAssignmentMembers } from "../assignment-members/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { useScopeWithdrawal } from "../data/useScopeWithdrawal";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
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
  approversRoot: (access: WorkspaceAccess) => [...changeKeys.all(access), "approvers"] as const,
  approvers: (access: WorkspaceAccess, requesterMemberId: string) =>
    [...changeKeys.approversRoot(access), requesterMemberId] as const,
};

function isChangeScopeFailure(error: unknown): boolean {
  return error instanceof ChangeScopeError || isAuthError(error);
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
    sort: filters.sort ?? "newest",
    after: filters.after ?? null,
    page: filters.page ?? 1,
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
    hasMore: boolean;
    total: number;
    settings: ChangeSettings;
    loadedAt: string;
  } | null>(null);

  const onAccessError = useCallback((failure: unknown) => {
    keptRef.current = null;
    if (failure instanceof ChangeScopeError) {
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
      hasMore: page.hasMore,
      total: page.total,
      settings: page.settings,
      loadedAt,
    };
    return { items: page.changes, nextBefore: page.nextAfter, hasMore: page.hasMore };
  }, [access, filterKey, filters]);

  const records = usePagedRecordsQuery<ChangeRecord>(queryKey, read, onAccessError, {
    serverOrder: (filters.sort ?? "newest") !== "newest",
  });

  const items = records.status === "unavailable"
    ? undefined
    : records.page?.items ?? keptRef.current?.items;
  const nextAfter = records.status === "unavailable"
    ? null
    : records.page ? records.page.nextBefore : (keptRef.current?.nextAfter ?? null);
  const total = records.status === "unavailable"
    ? 0
    : meta?.filterKey === filterKey ? meta.total : (keptRef.current?.total ?? items?.length ?? 0);
  // A page cached before the one now read still knows whether another page follows it.
  const hasMore = records.status === "unavailable"
    ? false
    : records.page ? (records.page.hasMore ?? records.page.nextBefore !== null) : (keptRef.current?.hasMore ?? false);
  const settings = records.status === "unavailable"
    ? null
    : meta?.settings ?? keptRef.current?.settings ?? null;
  const loadedAt = records.status === "unavailable"
    ? null
    : meta?.loadedAt ?? keptRef.current?.loadedAt ?? null;

  return {
    items,
    nextAfter,
    hasMore,
    total,
    settings,
    loadedAt,
    status: records.status,
    busy: records.busy,
    retry: () => records.load(null),
    reinstate: records.reinstate,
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
  const queryKey = useMemo(
    () => (
      changeId
        ? changeKeys.detail(access, changeId, beforeHistory)
        : [...changeKeys.all(access), "detail", "none"] as const
    ),
    [access, beforeHistory, changeId],
  );
  const { withdrawn, readByHand } = useScopeWithdrawal({
    queryKey,
    isOutOfScope: isChangeScopeFailure,
    onWithdraw: (failure) => {
      if (failure instanceof ChangeScopeError) onAccessChange();
    },
  });
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => getChangeRecord(access, changeId!, withRequestTimeout(signal), beforeHistory),
    enabled: Boolean(changeId) && !withdrawn,
    placeholderData: (previous) => (previous?.change.id === changeId ? previous : undefined),
  });

  const failure = query.error;
  const notFound = failure instanceof ChangeApiError && (failure.status === 404 || failure.status === 400);
  const loadedAt = query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null;

  return {
    detail: withdrawn ? undefined : query.data,
    loadedAt,
    loading: !withdrawn && query.isPending && Boolean(changeId),
    fetching: query.isFetching,
    notFound,
    error: !withdrawn && !notFound && query.isError ? failure : null,
    retry: () => { if (changeId) readByHand(query.refetch); },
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

export type OtherChangeApproverStatus = "unknown" | "has_other" | "none";

/**
 * Checks whether the workspace has another active operator holding workspace approval rights
 * besides `requesterMemberId`. Returns `"unknown"` while loading or when unavailable so
 * multi-operator safety defaults are preserved unless a sole-operator state is confirmed.
 */
export function useHasOtherChangeApprover(
  access: WorkspaceAccess,
  requesterMemberId: string | null,
  enabled: boolean,
): OtherChangeApproverStatus {
  const active = enabled
    && Boolean(requesterMemberId)
    && access.role === "operator"
    && access.workspaceId !== "demo";
  const queryKey = useMemo(
    () => (
      requesterMemberId
        ? changeKeys.approvers(access, requesterMemberId)
        : [...changeKeys.approversRoot(access), "none"] as const
    ),
    [access, requesterMemberId],
  );
  const query = useQuery<OtherChangeApproverStatus>({
    queryKey,
    enabled: active,
    staleTime: 60_000,
    queryFn: async ({ signal }): Promise<OtherChangeApproverStatus> => {
      try {
        const page = await listAssignmentMembers(
          {
            workspaceId: access.workspaceId,
            memberId: access.memberId,
            role: "operator",
            capability: "approval",
            reach: "workspace",
          },
          withRequestTimeout(signal),
        );
        if (!sameMemberScope(page.access, access)) return "unknown";
        const hasOther = page.memberIds.some((id) => id !== requesterMemberId) || page.nextAfter !== null;
        return hasOther ? "has_other" : "none";
      } catch (failure) {
        if (failure instanceof ApiError && failure.status === 401) throw failure;
        return "unknown";
      }
    },
  });
  return active ? (query.data ?? "unknown") : "unknown";
}

/** Targeted cache invalidations after a change mutation or import. */
export function useChangeMutationsSync(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const invalidateListAndRecord = useCallback((changeId?: string) => {
    void queryClient.invalidateQueries({ queryKey: changeKeys.lists(access) });
    if (changeId) {
      void queryClient.invalidateQueries({ queryKey: changeKeys.details(access, changeId) });
    }
    void queryClient.invalidateQueries({ queryKey: changeKeys.approversRoot(access) });
  }, [access, queryClient]);

  const invalidateApprovers = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: changeKeys.approversRoot(access) });
  }, [access, queryClient]);

  const invalidateSettings = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: changeKeys.settings(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: changeKeys.lists(access) });
  }, [access, queryClient]);

  return { invalidateListAndRecord, invalidateApprovers, invalidateSettings };
}
