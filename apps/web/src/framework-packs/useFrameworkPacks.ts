import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";

export type LoadStatus = "loading" | "ready" | "error" | "unavailable";

/** A failure that means the workspace no longer allows this view, not a temporary fault. */
export function isScopeFailure(failure: unknown) {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && [401, 403, 404].includes(failure.status));
}

function useMedia(query: string) {
  const [matches, setMatches] = useState(() => window.matchMedia(query).matches);
  useLayoutEffect(() => {
    const media = window.matchMedia(query);
    const update = () => setMatches(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, [query]);
  return matches;
}

/** True below the width where the register table stacks its secondary columns under the name. */
export function useIsNarrow() {
  return useMedia("(max-width: 767px)");
}

/** True below the width where the app shell shows its rail, so a wide table has less room. */
export function useIsBelowWide() {
  return useMedia("(max-width: 1023px)");
}

/** Loads one framework-pack resource, keeping the last good result and its load time through a failed refresh. */
export function useFrameworkResource<T>(
  read: (signal: AbortSignal) => Promise<T>,
  onAccessChange: (error?: ApiError) => void,
) {
  const [data, setData] = useState<{ value: T; loadedAt: Date }>();
  const [status, setStatus] = useState<LoadStatus>("loading");
  const [failureCode, setFailureCode] = useState<string>();
  const lifetime = useRef<AbortController | null>(null);

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    lifetime.current?.abort();
    setData(undefined);
    setStatus("unavailable");
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  const load = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    setStatus("loading");
    try {
      const value = await read(bounded(signal));
      if (signal.aborted) return;
      setData({ value, loadedAt: new Date() });
      setFailureCode(undefined);
      setStatus("ready");
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      setFailureCode(failure instanceof ApiError && "code" in failure ? String(failure.code) : undefined);
      setStatus("error");
    }
  }, [read, rejectScope]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load();
    return () => controller.abort();
  }, [load]);

  return { data, status, failureCode, load, rejectScope, signal: () => lifetime.current?.signal };
}
