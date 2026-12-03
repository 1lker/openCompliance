import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { bounded } from "../program-scope/useScopeRecords";
import { loadMyWork, MyWorkScopeError, type MyWork } from "./transport";

export type MyWorkStatus = "loading" | "ready" | "error" | "unavailable";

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
  const pending = useRef<AbortController | null>(null);

  const load = useCallback(() => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    const signal = controller.signal;
    setStatus("loading");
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
          if (failure instanceof MyWorkScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))) {
            setData(undefined);
            setStatus("unavailable");
            if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
              onAccessChange(failure);
            }
          } else {
            setStatus("error");
          }
        },
      )
      .finally(() => {
        if (pending.current === controller) pending.current = null;
      });
  }, [access, onAccessChange]);

  useLayoutEffect(() => {
    load();
    return () => pending.current?.abort();
  }, [load]);

  useEffect(() => {
    const reload = () => {
      if (document.visibilityState === "visible") load();
    };
    document.addEventListener("visibilitychange", reload);
    return () => document.removeEventListener("visibilitychange", reload);
  }, [load]);

  return { data, loadedAt, status, retry: load };
}
