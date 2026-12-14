import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";

export type LoadStatus = "loading" | "ready" | "error" | "unavailable";

/** A failure that means the workspace no longer allows this view, not a temporary fault. */
export function isScopeFailure(failure: unknown) {
  return failure instanceof ControlScopeError
    || (failure instanceof ApiError && [401, 403, 404].includes(failure.status));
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
    const withdraw = () => {
      lifetime.current?.abort();
      setData(undefined);
      setStatus("unavailable");
    };
    // A refused save in an open drawer, such as Map control: it holds the refusal and what was chosen; the page stays.
    if (isAuthError(failure)) refuseUnlessDeferred(onAccessChange, failure, withdraw);
    else withdraw();
    return true;
  }, [onAccessChange]);

  const load = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    setStatus("loading");
    try {
      const value = await read(withRequestTimeout(signal));
      if (signal.aborted) return;
      setData({ value, loadedAt: new Date() });
      setFailureCode(undefined);
      setStatus("ready");
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      setFailureCode(apiErrorCode(failure));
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
