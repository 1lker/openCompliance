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
  /** The last read answered 404: the resource does not exist here, as opposed to a refused scope. */
  const [notFound, setNotFound] = useState(false);
  const lifetime = useRef<AbortController | null>(null);

  const withdraw = useCallback(() => {
    lifetime.current?.abort();
    setData(undefined);
    setStatus("unavailable");
  }, []);

  /** For a save: a refused save in an open drawer, such as Map control, holds the refusal and what was chosen; the page stays. */
  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    setNotFound(failure instanceof ApiError && failure.status === 404);
    if (isAuthError(failure)) refuseUnlessDeferred(onAccessChange, failure, withdraw);
    else withdraw();
    return true;
  }, [onAccessChange, withdraw]);

  /** For a read: a refused read withdraws the page, also behind an open drawer, so it never stays on loading. */
  const rejectRead = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    if (isAuthError(failure)) onAccessChange(failure);
    setNotFound(failure instanceof ApiError && failure.status === 404);
    withdraw();
    return true;
  }, [onAccessChange, withdraw]);

  const load = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    setStatus("loading");
    try {
      const value = await read(withRequestTimeout(signal));
      if (signal.aborted) return;
      setData({ value, loadedAt: new Date() });
      setFailureCode(undefined);
      setNotFound(false);
      setStatus("ready");
    } catch (failure) {
      if (signal.aborted || rejectRead(failure)) return;
      setFailureCode(apiErrorCode(failure));
      setStatus("error");
    }
  }, [read, rejectRead]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load();
    return () => controller.abort();
  }, [load]);

  return { data, status, failureCode, notFound: status === "unavailable" && notFound, load, rejectScope, signal: () => lifetime.current?.signal };
}
