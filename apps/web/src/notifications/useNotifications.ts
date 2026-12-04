import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { listDeliveries, sendTest, type DeliveryStatus, type NotificationLog } from "./transport";

export type NotificationsState =
  | { kind: "loading"; last?: Loaded }
  | { kind: "ready"; loaded: Loaded }
  | { kind: "error"; last?: Loaded }
  | { kind: "unavailable" };

export type Loaded = NotificationLog & { loadedAt: string };
export type TestResult = { kind: "queued" } | { kind: "failed"; message: string } | null;

const NOT_CONFIGURED = 409;

function lastOf(state: NotificationsState) {
  return state.kind === "ready" ? state.loaded : state.kind === "unavailable" ? undefined : state.last;
}

export function useNotifications(
  access: WorkspaceAccess | undefined,
  sessionKey: string | number | undefined,
  onAccessChange: (error?: ApiError) => void,
) {
  const [state, setState] = useState<NotificationsState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [sending, setSending] = useState(false);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [testResult, setTestResult] = useState<TestResult>(null);
  const [status, setStatus] = useState<DeliveryStatus | null>(null);
  const scope = useRef<string | null>(null);

  const fail = useCallback((error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      setState({ kind: "unavailable" });
      onAccessChange(error);
    } else if (error instanceof ControlScopeError || (error instanceof ApiError && error.status === 404)) {
      setState({ kind: "unavailable" });
    } else {
      setState((current) => ({ kind: "error", last: lastOf(current) }));
    }
  }, [onAccessChange]);

  useEffect(() => {
    if (!access) {
      scope.current = null;
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    // The log is kept only for the same member in the same session: scope changes clear it.
    const scopeKey = `${access.workspaceId}:${access.memberId}:${access.role}:${sessionKey}`;
    const sameScope = scope.current === scopeKey;
    scope.current = scopeKey;
    setState((current) => ({ kind: "loading", last: sameScope ? lastOf(current) : undefined }));
    void listDeliveries(access, { after: null, status }, signal).then(
      (log) => {
        if (!signal.aborted) setState({ kind: "ready", loaded: { ...log, loadedAt: new Date().toISOString() } });
      },
      (error: unknown) => {
        if (!signal.aborted) fail(error);
      },
    );
    return () => controller.abort();
  }, [access, sessionKey, attempt, status, fail]);

  const refresh = useCallback(() => setAttempt((current) => current + 1), []);

  const send = useCallback(() => {
    if (!access) return;
    setSending(true);
    setTestResult(null);
    void sendTest(access, new AbortController().signal).then(
      (log) => {
        // The reply lists every status, so the filter is cleared to match it.
        setStatus(null);
        setState({ kind: "ready", loaded: { ...log, loadedAt: new Date().toISOString() } });
        setTestResult({ kind: "queued" });
      },
      (error: unknown) => {
        if (error instanceof ApiError && error.status === NOT_CONFIGURED) {
          setTestResult({ kind: "failed", message: "Set up email or a webhook on the server first." });
        } else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          fail(error);
        } else {
          setTestResult({ kind: "failed", message: "The test message could not be queued. Try again." });
        }
      },
    ).finally(() => setSending(false));
  }, [access, fail]);

  const loadOlder = useCallback(() => {
    const current = state.kind === "ready" ? state.loaded : undefined;
    if (!access || !current?.nextAfter) return;
    setLoadingOlder(true);
    void listDeliveries(access, { after: current.nextAfter, status }, new AbortController().signal).then(
      (older) => setState({
        kind: "ready",
        loaded: { ...current, deliveries: [...current.deliveries, ...older.deliveries], nextAfter: older.nextAfter },
      }),
      fail,
    ).finally(() => setLoadingOlder(false));
  }, [access, state, status, fail]);

  const clearTestResult = useCallback(() => setTestResult(null), []);
  return {
    state, refresh, send, sending, testResult, clearTestResult, loadOlder, loadingOlder, status, setStatus,
  };
}

export type NotificationsController = ReturnType<typeof useNotifications>;
