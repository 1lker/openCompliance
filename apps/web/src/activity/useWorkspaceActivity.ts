import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { ActivityScopeError, listActivity, type ActivityEvent } from "./transport";

export type ActivityPageData = {
  events: ActivityEvent[];
  nextBefore: string | null;
};

/** Query keys of the workspace activity log, scoped to the signed-in session. */
export const activityKeys = {
  all: (access: WorkspaceAccess) => ["workspace-activity", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, before: string | null) => [...activityKeys.all(access), before] as const,
};

function isActivityScopeFailure(error: unknown): boolean {
  return error instanceof ActivityScopeError
    || (error instanceof ApiError && [401, 403, 404].includes(error.status));
}

/**
 * Workspace activity, one server page at a time (newest first). Page n reads before the cursor that ended
 * page n - 1, keeping the previous cursors so the user can move back and forward with Pagination. While
 * another page loads, and after a page fails, the last read page stays shown under the error Banner so
 * Retry and Pagination stay in reach. A scope failure (session mismatch, unreadable reply, 401/403/404)
 * withdraws every page of the session at once.
 */
export function useWorkspaceActivity(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
) {
  const queryClient = useQueryClient();
  const [cursors, setCursors] = useState<string[]>([]);
  const [unavailable, setUnavailable] = useState(false);

  const before = cursors.at(-1) ?? null;
  const family = activityKeys.all(access);
  const queryKey = activityKeys.page(access, before);

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => listActivity(access, before, signal),
    placeholderData: keepPreviousData,
    enabled: !unavailable,
  });

  const kept = useRef<{ data: ActivityPageData; at: number } | undefined>(undefined);
  if (!unavailable && query.data !== undefined && !query.isPlaceholderData) {
    kept.current = { data: query.data, at: query.dataUpdatedAt };
  }

  const familyRef = useRef(family);
  familyRef.current = family;

  const failure = query.error;
  useLayoutEffect(() => {
    if (unavailable || !failure || !isActivityScopeFailure(failure)) return;
    setUnavailable(true);
    kept.current = undefined;
    void queryClient.cancelQueries({ queryKey: familyRef.current });
    queryClient.removeQueries({ queryKey: familyRef.current });
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChange(failure);
    }
  }, [failure, onAccessChange, queryClient, unavailable]);

  const outOfScope = unavailable || (failure !== null && isActivityScopeFailure(failure));
  // A page that failed before it was ever read keeps the one read last.
  const shown = outOfScope
    ? undefined
    : query.data !== undefined
      ? { data: query.data, at: query.dataUpdatedAt }
      : query.isError
        ? kept.current
        : undefined;
  const current = outOfScope || query.isPlaceholderData ? undefined : query.data;
  const nextBefore = current?.nextBefore ?? null;
  const settled = !query.isPlaceholderData;
  const page = cursors.length + 1;
  const { isFetching, refetch } = query;

  /** Moves forward or back by page; ignored while another page is still in flight so a cursor is never reused. */
  const goTo = useCallback((target: number) => {
    if (!settled) return;
    if (target > page && nextBefore !== null) setCursors((existing) => [...existing, nextBefore]);
    else if (target < page) setCursors((existing) => existing.slice(0, Math.max(0, target - 1)));
  }, [nextBefore, page, settled]);

  const retry = useCallback(() => {
    if (!outOfScope && !isFetching) void refetch();
  }, [isFetching, outOfScope, refetch]);

  return {
    data: shown?.data,
    loadedAt: shown?.at,
    page,
    hasMore: nextBefore !== null,
    settled,
    isFetching,
    failure: outOfScope ? null : failure,
    unavailable: outOfScope,
    goTo,
    retry,
  };
}
