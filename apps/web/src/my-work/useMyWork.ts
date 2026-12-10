import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { myWorkKeys, myWorkQuery } from "./queries";
import {
  loadMyWorkPage,
  MyWorkScopeError,
  workItemKey,
  type MyWork,
  type WorkGroup,
  type WorkGroupKey,
  type WorkKind,
  type WorkScope,
} from "./transport";

export type MyWorkStatus = "loading" | "ready" | "error" | "unavailable";
/** Loading/error status of a single group's page request. */
export type GroupPageStatus = "ready" | "loading" | "error";

type PageCursorEntry = {
  cursor: string;
  startIndex: number;
};

type GroupPagingState = {
  /** Cursors that produced `shownGroup`; empty means page 1 (served by `GET /api/my-work`). */
  shownCursors: PageCursorEntry[];
  /** Cursors for the currently active or failed request; used by Retry. */
  requestedCursors: PageCursorEntry[];
  shownGroup: WorkGroup;
  status: GroupPageStatus;
};

export type GroupPageView = {
  page: number;
  startIndex: number;
  group: WorkGroup;
  status: GroupPageStatus;
};

const EMPTY_KINDS: readonly WorkKind[] = [];
const titleIdPrefix = "my-work-item-";

/** The element ID of a row's title link, so focus can move to the first row after a page change. */
export function workTitleId(rowKey: string): string {
  return `${titleIdPrefix}${rowKey}`;
}

function isUnavailable(failure: unknown): boolean {
  return failure instanceof MyWorkScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status));
}

/**
 * Loads the My work queue for the requested scope and kind filter, keeps the last good result for
 * the active scope and kind filter through a failed refresh, and manages per-group cursor
 * pagination.
 */
export function useMyWork({
  access,
  onAccessChange,
  scope = "mine",
  kinds = EMPTY_KINDS,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  scope?: WorkScope;
  kinds?: readonly WorkKind[];
}) {
  const queryClient = useQueryClient();
  const sessionPrefix = useMemo(() => myWorkKeys.all(access), [access]);
  const sessionHash = JSON.stringify(sessionPrefix);
  const queryKey = useMemo(() => myWorkKeys.queue(access, scope, kinds), [access, scope, kinds]);
  const filterHash = JSON.stringify(queryKey);

  const sessionPrefixRef = useRef(sessionPrefix);
  sessionPrefixRef.current = sessionPrefix;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const [unavailable, setUnavailable] = useState(false);
  const [groupPaging, setGroupPaging] = useState<Partial<Record<WorkGroupKey, GroupPagingState>>>({});
  const [focusRow, setFocusRow] = useState<string>();
  const kept = useRef<{ key: string; data: MyWork; at: number } | undefined>(undefined);
  const latest = useRef<MyWork | undefined>(undefined);
  const groupControllers = useRef(new Map<WorkGroupKey, AbortController>());
  const groupCache = useRef(new Map<string, WorkGroup>());

  const abortGroupRequests = useCallback(() => {
    groupControllers.current.forEach((controller) => controller.abort());
    groupControllers.current.clear();
  }, []);

  // Session, scope, or kind change clears kept rows immediately so another view's data never flashes.
  if (kept.current && kept.current.key !== filterHash) {
    kept.current = undefined;
  }

  useLayoutEffect(() => {
    setUnavailable(false);
    setGroupPaging({});
    groupCache.current.clear();
    return () => {
      abortGroupRequests();
    };
  }, [sessionHash, abortGroupRequests]);

  useLayoutEffect(() => {
    abortGroupRequests();
    setGroupPaging({});
    groupCache.current.clear();
  }, [filterHash, abortGroupRequests]);

  const query = useQuery({
    ...myWorkQuery(access, scope, kinds),
    enabled: !unavailable,
    refetchOnWindowFocus: false,
  });

  const withdraw = useCallback(() => {
    abortGroupRequests();
    kept.current = undefined;
    setUnavailable(true);
    setGroupPaging({});
    groupCache.current.clear();
    void queryClient.cancelQueries({ queryKey: sessionPrefixRef.current });
    queryClient.removeQueries({ queryKey: sessionPrefixRef.current });
  }, [abortGroupRequests, queryClient]);

  const failure = query.error;
  useLayoutEffect(() => {
    if (failure && isUnavailable(failure)) {
      withdraw();
    }
  }, [failure, withdraw]);

  const withdrawn = unavailable || (query.isError && isUnavailable(query.error));
  if (!withdrawn && query.data !== undefined) {
    kept.current = { key: filterHash, data: query.data, at: query.dataUpdatedAt };
  }

  const keptForFilter = kept.current?.key === filterHash ? kept.current : undefined;
  const data = withdrawn ? undefined : (query.data ?? keptForFilter?.data);
  const loadedAtMs = !withdrawn ? (query.data !== undefined ? query.dataUpdatedAt : keptForFilter?.at ?? 0) : 0;
  const loadedAt = loadedAtMs > 0 ? new Date(loadedAtMs).toISOString() : undefined;
  const status: MyWorkStatus = withdrawn
    ? "unavailable"
    : query.isFetching
      ? "loading"
      : query.isError
        ? "error"
        : data
          ? "ready"
          : "loading";

  useLayoutEffect(() => {
    latest.current = data;
  }, [data]);

  const isFetchingRef = useRef(query.isFetching);
  isFetchingRef.current = query.isFetching;
  const refetchRef = useRef(query.refetch);
  refetchRef.current = query.refetch;

  const load = useCallback((): Promise<void> => {
    abortGroupRequests();
    setGroupPaging({});
    groupCache.current.clear();
    return unavailable ? Promise.resolve() : refetchRef.current().then(() => undefined);
  }, [abortGroupRequests, unavailable]);

  const fetchGroupCursor = useCallback((
    key: WorkGroupKey,
    targetCursors: PageCursorEntry[],
    fallbackCursors: PageCursorEntry[],
    fallbackGroup: WorkGroup,
  ) => {
    const entry = targetCursors.at(-1);
    if (!entry) return;
    groupControllers.current.get(key)?.abort();
    const controller = new AbortController();
    groupControllers.current.set(key, controller);

    const cacheKey = `${key}:${entry.cursor}`;
    const cached = groupCache.current.get(cacheKey);

    setGroupPaging((current) => ({
      ...current,
      [key]: {
        shownCursors: cached ? targetCursors : fallbackCursors,
        requestedCursors: targetCursors,
        shownGroup: cached ?? fallbackGroup,
        status: "loading",
      },
    }));

    void loadMyWorkPage(access, key, entry.cursor, withRequestTimeout(controller.signal), { scope, kinds })
      .then(
        (page) => {
          if (controller.signal.aborted) return;
          groupCache.current.set(cacheKey, page.group);
          const first = page.group.items[0];
          setFocusRow(first ? workItemKey(first) : undefined);
          setGroupPaging((current) => ({
            ...current,
            [key]: {
              shownCursors: targetCursors,
              requestedCursors: targetCursors,
              shownGroup: page.group,
              status: "ready",
            },
          }));
        },
        (err: unknown) => {
          if (controller.signal.aborted) return;
          if (isUnavailable(err)) {
            withdraw();
            if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
              onAccessChangeRef.current(err);
            }
            return;
          }
          setGroupPaging((current) => ({
            ...current,
            [key]: {
              shownCursors: fallbackCursors,
              requestedCursors: targetCursors,
              shownGroup: fallbackGroup,
              status: "error",
            },
          }));
        },
      )
      .finally(() => {
        if (groupControllers.current.get(key) === controller) {
          groupControllers.current.delete(key);
        }
      });
  }, [access, kinds, scope, withdraw]);

  const goToGroupPage = useCallback((key: WorkGroupKey, targetPage: number) => {
    const root = latest.current;
    if (!root || isFetchingRef.current || targetPage < 1) return;
    const baseGroup = root.groups[key];
    const current = groupPaging[key];
    if (current?.status === "loading") return;

    const shownCursors = current?.shownCursors ?? [];
    const shownPage = shownCursors.length + 1;
    const shownGroup = current?.shownGroup ?? baseGroup;
    const shownStart = shownCursors.at(-1)?.startIndex ?? 1;

    if (targetPage === 1) {
      groupControllers.current.get(key)?.abort();
      groupControllers.current.delete(key);
      setGroupPaging((existing) => {
        if (!(key in existing)) return existing;
        const next = { ...existing };
        delete next[key];
        return next;
      });
      const first = baseGroup.items[0];
      if (first) setFocusRow(workItemKey(first));
      return;
    }

    if (targetPage > shownPage) {
      const nextCursor = shownGroup.nextCursor;
      if (!nextCursor) return;
      const nextEntry: PageCursorEntry = {
        cursor: nextCursor,
        startIndex: shownStart + shownGroup.items.length,
      };
      fetchGroupCursor(key, [...shownCursors, nextEntry], shownCursors, shownGroup);
      return;
    }

    if (targetPage < shownPage) {
      const targetCursors = shownCursors.slice(0, targetPage - 1);
      fetchGroupCursor(key, targetCursors, shownCursors, shownGroup);
    }
  }, [fetchGroupCursor, groupPaging]);

  const retryGroupPage = useCallback((key: WorkGroupKey) => {
    const root = latest.current;
    const current = groupPaging[key];
    if (!root || isFetchingRef.current || !current || current.status === "loading" || current.requestedCursors.length === 0) return;
    fetchGroupCursor(key, current.requestedCursors, current.shownCursors, current.shownGroup);
  }, [fetchGroupCursor, groupPaging]);

  const groupView = useCallback((key: WorkGroupKey): GroupPageView | undefined => {
    if (!data) return undefined;
    const current = groupPaging[key];
    if (!current) {
      return {
        page: 1,
        startIndex: 1,
        group: data.groups[key],
        status: "ready",
      };
    }
    return {
      page: current.shownCursors.length + 1,
      startIndex: current.shownCursors.at(-1)?.startIndex ?? 1,
      group: current.shownGroup,
      status: current.status,
    };
  }, [data, groupPaging]);

  useEffect(() => {
    const reload = () => {
      if (document.visibilityState === "visible") void load();
    };
    document.addEventListener("visibilitychange", reload);
    return () => document.removeEventListener("visibilitychange", reload);
  }, [load]);

  useEffect(() => {
    if (!focusRow) return;
    document.getElementById(workTitleId(focusRow))?.focus();
    setFocusRow(undefined);
  }, [data, groupPaging, focusRow]);

  return {
    data,
    loadedAt,
    status,
    isFetching: query.isFetching,
    groupView,
    goToGroupPage,
    retryGroupPage,
    retry: load,
  };
}
