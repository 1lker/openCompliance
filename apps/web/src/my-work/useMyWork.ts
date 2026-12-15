import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import type { ConnectorProvider } from "../connectors/transport";
import { sessionScopeKey } from "../shared/access";
import { readCatalog } from "../test-catalog/transport";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { withRequestTimeout } from "../shared/timeouts";
import { myWorkKeys, myWorkQuery } from "./queries";
import {
  loadMyWorkPage,
  MyWorkScopeError,
  workGroupKeys,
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

export type PageCursorEntry = {
  cursor: string;
  startIndex: number;
};

/** The pages the address names: for each group past its first page, the cursors that lead to it. */
export type GroupPages = Partial<Record<WorkGroupKey, readonly PageCursorEntry[]>>;

type GroupPagingState = {
  /** Cursors that produced `shownGroup`; empty means page 1 (served by `GET /api/my-work`). */
  shownCursors: PageCursorEntry[];
  /** Cursors for the currently active or failed request; used by Retry. */
  requestedCursors: PageCursorEntry[];
  shownGroup: WorkGroup;
  status: GroupPageStatus;
  /** The address named this page and nothing of it has been read yet. */
  isRestoring: boolean;
};

export type GroupPageView = {
  page: number;
  startIndex: number;
  group: WorkGroup;
  status: GroupPageStatus;
  /** The address names a later page of this group that has not been read yet; the rows shown are not that page. */
  isRestoring: boolean;
};

const EMPTY_KINDS: readonly WorkKind[] = [];
const NO_PAGES: GroupPages = {};

function sameCursors(left: readonly PageCursorEntry[], right: readonly PageCursorEntry[]): boolean {
  return left.length === right.length
    && left.every((entry, index) => entry.cursor === right[index]!.cursor && entry.startIndex === right[index]!.startIndex);
}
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
  pages = NO_PAGES,
  onPagesChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  scope?: WorkScope;
  kinds?: readonly WorkKind[];
  /** The later pages the address names. The address is the one place the page lives, so Back, reload and a refresh keep it. */
  pages?: GroupPages;
  /** Asks the screen to put the pages it names into the address. */
  onPagesChange?: (next: GroupPages) => void;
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

  const pagesKey = JSON.stringify(pages);
  const pagesRef = useRef(pages);
  pagesRef.current = pages;
  const onPagesChangeRef = useRef(onPagesChange);
  onPagesChangeRef.current = onPagesChange;
  const groupPagingRef = useRef(groupPaging);
  groupPagingRef.current = groupPaging;
  /** Groups whose page the member just changed: the first row of the new page takes focus once it is read. */
  const focusAfterLoad = useRef(new Set<WorkGroupKey>());
  /** The group whose page 1 is on its way back, so its first row takes focus once it shows. */
  const focusFirstOnReturn = useRef<WorkGroupKey | undefined>(undefined);

  const fetchGroupCursor = useCallback((
    key: WorkGroupKey,
    targetCursors: PageCursorEntry[],
    fallbackCursors: PageCursorEntry[],
    fallbackGroup: WorkGroup,
    isRestoring = false,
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
        isRestoring: isRestoring && !cached,
      },
    }));

    void loadMyWorkPage(access, key, entry.cursor, withRequestTimeout(controller.signal), { scope, kinds })
      .then(
        (page) => {
          if (controller.signal.aborted) return;
          groupCache.current.set(cacheKey, page.group);
          const first = page.group.items[0];
          if (focusAfterLoad.current.delete(key)) setFocusRow(first ? workItemKey(first) : undefined);
          setGroupPaging((current) => ({
            ...current,
            [key]: {
              shownCursors: targetCursors,
              requestedCursors: targetCursors,
              shownGroup: page.group,
              status: "ready",
              isRestoring: false,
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
          focusAfterLoad.current.delete(key);
          if (err instanceof ApiError && err.status === 400) {
            // An address that names a page the queue cannot place starts the group again on its first page.
            const { [key]: _dropped, ...rest } = pagesRef.current;
            setGroupPaging((current) => {
              const { [key]: _gone, ...others } = current;
              return others;
            });
            onPagesChangeRef.current?.(rest);
            return;
          }
          setGroupPaging((current) => ({
            ...current,
            [key]: {
              shownCursors: fallbackCursors,
              requestedCursors: targetCursors,
              shownGroup: fallbackGroup,
              status: "error",
              isRestoring: false,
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

  /** Reads the queue again and then each later page the address names, keeping the rows on screen until the new ones arrive. */
  const load = useCallback(async (): Promise<void> => {
    if (unavailable) return;
    groupCache.current.clear();
    await refetchRef.current();
    const root = latest.current;
    if (!root) return;
    for (const key of workGroupKeys) {
      const chain = pagesRef.current[key];
      if (!chain || chain.length === 0) continue;
      const current = groupPagingRef.current[key];
      fetchGroupCursor(
        key,
        [...chain],
        current?.shownCursors ?? [],
        current?.shownGroup ?? root.groups[key],
      );
    }
  }, [fetchGroupCursor, unavailable]);

  // The address is the single source of the pages: whatever it names is read, wherever the change came from (the member paging, Back, a reload).
  useEffect(() => {
    if (!data) return;
    for (const key of workGroupKeys) {
      const requested = pages[key] ?? [];
      const current = groupPagingRef.current[key];
      if (requested.length === 0) {
        if (current) {
          groupControllers.current.get(key)?.abort();
          groupControllers.current.delete(key);
          setGroupPaging((existing) => {
            const { [key]: _gone, ...others } = existing;
            return others;
          });
        }
        continue;
      }
      if (current && sameCursors(current.requestedCursors, requested)) continue;
      fetchGroupCursor(
        key,
        [...requested],
        current?.shownCursors ?? [],
        current?.shownGroup ?? data.groups[key],
        !current && !focusAfterLoad.current.has(key),
      );
    }
    // `pages` is read through `pagesKey`: a new object with the same cursors must not read again.
  }, [data, pagesKey, fetchGroupCursor]);

  const goToGroupPage = useCallback((key: WorkGroupKey, targetPage: number) => {
    const root = latest.current;
    if (!root || isFetchingRef.current || targetPage < 1 || !onPagesChangeRef.current) return;
    const baseGroup = root.groups[key];
    const current = groupPaging[key];
    if (current?.status === "loading") return;

    const shownCursors = current?.shownCursors ?? [];
    const shownPage = shownCursors.length + 1;
    const shownGroup = current?.shownGroup ?? baseGroup;
    const shownStart = shownCursors.at(-1)?.startIndex ?? 1;
    const { [key]: _current, ...others } = pagesRef.current;

    focusFirstOnReturn.current = undefined;
    if (targetPage === 1) {
      if (shownPage > 1) focusFirstOnReturn.current = key;
      onPagesChangeRef.current(others);
      return;
    }

    if (targetPage > shownPage) {
      const nextCursor = shownGroup.nextCursor;
      if (!nextCursor) return;
      const nextEntry: PageCursorEntry = {
        cursor: nextCursor,
        startIndex: shownStart + shownGroup.items.length,
      };
      focusAfterLoad.current.add(key);
      onPagesChangeRef.current({ ...others, [key]: [...shownCursors, nextEntry] });
      return;
    }

    if (targetPage < shownPage) {
      focusAfterLoad.current.add(key);
      onPagesChangeRef.current({ ...others, [key]: shownCursors.slice(0, targetPage - 1) });
    }
  }, [groupPaging]);

  const retryGroupPage = useCallback((key: WorkGroupKey) => {
    const root = latest.current;
    const current = groupPaging[key];
    if (!root || isFetchingRef.current || !current || current.status === "loading" || current.requestedCursors.length === 0) return;
    fetchGroupCursor(key, current.requestedCursors, current.shownCursors, current.shownGroup);
  }, [fetchGroupCursor, groupPaging]);

  const groupView = useCallback((key: WorkGroupKey): GroupPageView | undefined => {
    if (!data) return undefined;
    const current = groupPaging[key];
    const requested = pages[key] ?? [];
    if (!current) {
      return {
        page: 1,
        startIndex: 1,
        group: data.groups[key],
        status: "ready",
        isRestoring: requested.length > 0 && !focusAfterLoad.current.has(key),
      };
    }
    return {
      page: current.shownCursors.length + 1,
      startIndex: current.shownCursors.at(-1)?.startIndex ?? 1,
      group: current.shownGroup,
      status: current.status,
      isRestoring: current.isRestoring,
    };
    // `pages` is read through `pagesKey`.
  }, [data, groupPaging, pagesKey]);

  useEffect(() => {
    const reload = () => {
      if (document.visibilityState === "visible") void load();
    };
    document.addEventListener("visibilitychange", reload);
    return () => document.removeEventListener("visibilitychange", reload);
  }, [load]);

  // The queue's own rows are page 1: once the group shows them again, focus the first.
  useEffect(() => {
    const key = focusFirstOnReturn.current;
    if (!key || !data || groupPaging[key]) return;
    focusFirstOnReturn.current = undefined;
    const first = data.groups[key].items[0];
    if (first) setFocusRow(workItemKey(first));
  }, [data, groupPaging]);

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

type CheckAccount = {
  provider: ConnectorProvider;
  targetId: string;
  targetName: string;
};

/** Join by the recorded check, never by a repository label shared by unrelated providers. */
export function useCheckAccounts(access: WorkspaceAccess, enabled: boolean) {
  const allowed = enabled && access.role === "operator" && !lacksViewCapability(access, "tests");
  const catalog = useQuery({
    queryKey: ["work-check-accounts", ...sessionScopeKey(access)],
    enabled: allowed,
    queryFn: async ({ signal }) => {
      const { entries, unknown } = await readCatalog(access, withRequestTimeout(signal));
      const accounts = new Map<string, CheckAccount>();
      for (const { provider, scopes } of [...entries, ...unknown]) {
        if (!Object.hasOwn(providerDisplay, provider)) continue;
        for (const { checkId, targetId, targetName } of scopes) {
          if (checkId && targetId?.trim() && typeof targetName === "string") accounts.set(checkId, { provider, targetId, targetName });
        }
      }
      return accounts;
    },
  });
  return allowed && catalog.isSuccess ? catalog.data : undefined;
}
