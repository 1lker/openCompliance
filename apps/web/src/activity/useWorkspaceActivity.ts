import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ActivityScopeError, listActivity, type ActivityEvent } from "./transport";

type ActivityState =
  | { kind: "loading" | "error" | "unavailable" }
  | { kind: "ready"; events: ActivityEvent[]; nextBefore: string | null; paging: "idle" | "loading" | "error" };

export function useWorkspaceActivity(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [state, setState] = useState<ActivityState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const lifetime = useRef<AbortController | null>(null);
  const pagePending = useRef(false);

  const handleAccessFailure = useCallback((error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      setState({ kind: "unavailable" });
      onAccessChange(error);
      return true;
    }
    if (error instanceof ActivityScopeError || (error instanceof ApiError && error.status === 404)) {
      setState({ kind: "unavailable" });
      return true;
    }
    return false;
  }, [onAccessChange]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    pagePending.current = false;
    const { signal } = controller;
    void listActivity(access, null, signal).then(
      ({ events, nextBefore }) => {
        if (!signal.aborted) setState({ kind: "ready", events, nextBefore, paging: "idle" });
      },
      (error: unknown) => {
        if (!signal.aborted && !handleAccessFailure(error)) setState({ kind: "error" });
      },
    );
    return () => controller.abort();
  }, [access, attempt, handleAccessFailure]);

  function retry() {
    setState({ kind: "loading" });
    setAttempt((current) => current + 1);
  }

  async function loadOlder() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pagePending.current || state.kind !== "ready" || !state.nextBefore) return;
    pagePending.current = true;
    setState({ ...state, paging: "loading" });
    try {
      const { events, nextBefore } = await listActivity(access, state.nextBefore, signal);
      if (!signal.aborted) setState({ kind: "ready", events: [...state.events, ...events], nextBefore, paging: "idle" });
    } catch (error) {
      if (!signal.aborted && !handleAccessFailure(error)) setState({ ...state, paging: "error" });
    } finally {
      if (!signal.aborted) pagePending.current = false;
    }
  }

  return { state, loadOlder, retry };
}
