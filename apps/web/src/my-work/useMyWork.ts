import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { withRequestTimeout } from "../shared/timeouts";
import { myWorkKeys, myWorkQuery } from "./queries";
import {
  appendPage,
  loadMyWorkPage,
  MyWorkScopeError,
  workItemKey,
  type MyWork,
  type WorkGroupKey,
} from "./transport";

export type MyWorkStatus = "loading" | "ready" | "error" | "unavailable";
/** A group whose next page is being fetched, or whose last fetch failed. */
export type MoreStatus = Partial<Record<WorkGroupKey, "loading" | "error">>;

const titleIdPrefix = "my-work-item-";

/** The element ID of a row's title link, so focus can move to the first row a page added. */
export function workTitleId(rowKey: string): string {
  return `${titleIdPrefix}${rowKey}`;
}

function isUnavailable(failure: unknown): boolean {
  return failure instanceof MyWorkScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status));
}

/** Loads the signed-in member's queue and keeps the last good result through a failed refresh. */
export function useMyWork({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const queryKey = useMemo(() => myWorkKeys.queue(access), [access]);
  const keyHash = JSON.stringify(queryKey);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  const [unavailable, setUnavailable] = useState(false);
  const [more, setMore] = useState<MoreStatus>({});
  const [focusRow, setFocusRow] = useState<string>();
  const latest = useRef<MyWork | undefined>(undefined);
  const pages = useRef(new Set<AbortController>());

  useLayoutEffect(() => {
    setUnavailable(false);
    setMore({});
    return () => {
      pages.current.forEach((controller) => controller.abort());
      pages.current.clear();
    };
  }, [keyHash]);

  const query = useQuery({
    ...myWorkQuery(access),
    enabled: !unavailable,
    refetchOnWindowFocus: false,
  });

  const withdraw = useCallback(() => {
    pages.current.forEach((controller) => controller.abort());
    pages.current.clear();
    setUnavailable(true);
    setMore({});
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
  }, [queryClient]);

  const failure = query.error;
  useLayoutEffect(() => {
    if (failure && isUnavailable(failure)) {
      withdraw();
    }
  }, [failure, withdraw]);

  const withdrawn = unavailable || (query.isError && isUnavailable(query.error));
  const data = withdrawn ? undefined : query.data;
  const loadedAt = !withdrawn && query.dataUpdatedAt > 0
    ? new Date(query.dataUpdatedAt).toISOString()
    : undefined;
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

  const refetchRef = useRef(query.refetch);
  refetchRef.current = query.refetch;

  const load = useCallback(() => {
    pages.current.forEach((controller) => controller.abort());
    pages.current.clear();
    setMore({});
    if (!unavailable) {
      void refetchRef.current();
    }
  }, [unavailable]);

  /** Adds the page of `key` that follows `cursor` to the group; a refresh in between discards it. */
  const loadMore = useCallback((key: WorkGroupKey, cursor: string) => {
    const controller = new AbortController();
    pages.current.add(controller);
    setMore((current) => ({ ...current, [key]: "loading" }));
    void loadMyWorkPage(access, key, cursor, withRequestTimeout(controller.signal))
      .then(
        (page) => {
          if (controller.signal.aborted) return;
          const known = new Set((latest.current?.groups[key].items ?? []).map(workItemKey));
          const first = page.group.items.find((item) => !known.has(workItemKey(item)));
          setFocusRow(first ? workItemKey(first) : undefined);
          queryClient.setQueryData<MyWork>(keyRef.current, (current) => current && appendPage(current, key, page));
          setMore((current) => ({ ...current, [key]: undefined }));
        },
        (err: unknown) => {
          if (controller.signal.aborted) return;
          if (isUnavailable(err)) {
            withdraw();
            if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
              onAccessChangeRef.current(err);
            }
          } else setMore((current) => ({ ...current, [key]: "error" }));
        },
      )
      .finally(() => pages.current.delete(controller));
  }, [access, queryClient, withdraw]);

  useEffect(() => {
    const reload = () => {
      if (document.visibilityState === "visible") load();
    };
    document.addEventListener("visibilitychange", reload);
    return () => document.removeEventListener("visibilitychange", reload);
  }, [load]);

  useEffect(() => {
    if (!focusRow) return;
    document.getElementById(workTitleId(focusRow))?.focus();
    setFocusRow(undefined);
  }, [data, focusRow]);

  return { data, loadedAt, status, more, loadMore, retry: load };
}
