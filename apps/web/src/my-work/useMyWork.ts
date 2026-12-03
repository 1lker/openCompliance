import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { bounded } from "../program-scope/useScopeRecords";
import {
  appendPage,
  loadMyWork,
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
  const [data, setData] = useState<MyWork>();
  const [loadedAt, setLoadedAt] = useState<string>();
  const [status, setStatus] = useState<MyWorkStatus>("loading");
  const [more, setMore] = useState<MoreStatus>({});
  const [focusRow, setFocusRow] = useState<string>();
  const latest = useRef<MyWork | undefined>(undefined);
  const pending = useRef<AbortController | null>(null);
  const pages = useRef(new Set<AbortController>());

  useLayoutEffect(() => {
    latest.current = data;
  }, [data]);

  const leave = useCallback((failure: unknown) => {
    setData(undefined);
    setStatus("unavailable");
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
      onAccessChange(failure);
    }
  }, [onAccessChange]);

  const load = useCallback(() => {
    pending.current?.abort();
    pages.current.forEach((controller) => controller.abort());
    pages.current.clear();
    const controller = new AbortController();
    pending.current = controller;
    const signal = controller.signal;
    setStatus("loading");
    setMore({});
    void loadMyWork(access, bounded(signal))
      .then(
        (next) => {
          if (signal.aborted) return;
          setData(next);
          setLoadedAt(new Date().toISOString());
          setStatus("ready");
        },
        (failure: unknown) => {
          if (signal.aborted) return;
          if (isUnavailable(failure)) leave(failure);
          else setStatus("error");
        },
      )
      .finally(() => {
        if (pending.current === controller) pending.current = null;
      });
  }, [access, leave]);

  /** Adds the page of `key` that follows `cursor` to the group; a refresh in between discards it. */
  const loadMore = useCallback((key: WorkGroupKey, cursor: string) => {
    const controller = new AbortController();
    pages.current.add(controller);
    setMore((current) => ({ ...current, [key]: "loading" }));
    void loadMyWorkPage(access, key, cursor, bounded(controller.signal))
      .then(
        (page) => {
          if (controller.signal.aborted) return;
          const known = new Set((latest.current?.groups[key].items ?? []).map(workItemKey));
          const first = page.group.items.find((item) => !known.has(workItemKey(item)));
          setFocusRow(first ? workItemKey(first) : undefined);
          setData((current) => current && appendPage(current, key, page));
          setMore((current) => ({ ...current, [key]: undefined }));
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          if (isUnavailable(failure)) leave(failure);
          else setMore((current) => ({ ...current, [key]: "error" }));
        },
      )
      .finally(() => pages.current.delete(controller));
  }, [access, leave]);

  useLayoutEffect(() => {
    load();
    return () => {
      pending.current?.abort();
      pages.current.forEach((controller) => controller.abort());
    };
  }, [load]);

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
