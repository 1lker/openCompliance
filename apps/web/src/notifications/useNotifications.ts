import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { notificationsHref, notificationsSearch, parseNotificationsRoute } from "./route";
import { listDeliveries, sendTest, type DeliveryStatus, type NotificationLog } from "./transport";

export type NotificationsState =
  | { kind: "loading"; last?: Loaded }
  | { kind: "ready"; loaded: Loaded }
  | { kind: "error"; last?: Loaded }
  | { kind: "unavailable" };

export type Loaded = NotificationLog & {
  loadedAt: string;
  status: DeliveryStatus | null;
  after: string | null;
};

export type TestResult =
  | { kind: "queued" }
  | { kind: "failed"; message: string; retryable: boolean }
  | null;

type PageTrail = {
  key: string;
  /** Maps a page's `after` cursor to the `after` cursor of the page before it (`null` is page 1). */
  parentOf: Record<string, string | null>;
};

const NOT_CONFIGURED = 409;

function lastOf(state: NotificationsState) {
  return state.kind === "ready" ? state.loaded : state.kind === "unavailable" ? undefined : state.last;
}

/** Resolves the current page number and previous-page cursor from visited cursors; falls back to page 1 after reload. */
function resolvePage(after: string | null, parentOf: Record<string, string | null>) {
  if (after === null) return { pageNumber: 1, previousAfter: null };
  if (!Object.hasOwn(parentOf, after)) return { pageNumber: 2, previousAfter: null };
  const seen = new Set<string>([after]);
  let depth = 1;
  let cursor: string | null = parentOf[after] ?? null;
  while (cursor !== null && !seen.has(cursor)) {
    seen.add(cursor);
    depth += 1;
    if (!Object.hasOwn(parentOf, cursor)) {
      depth += 1;
      break;
    }
    cursor = parentOf[cursor] ?? null;
  }
  return { pageNumber: depth + 1, previousAfter: parentOf[after] ?? null };
}

export function useNotifications(
  access: WorkspaceAccess | undefined,
  sessionKey: string | number | undefined,
  onAccessChange: (error?: ApiError) => void,
) {
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const route = access ? parseNotificationsRoute(search) : { status: null, after: null };
  const { status, after } = route;

  const [state, setState] = useState<NotificationsState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [sending, setSending] = useState(false);
  const [testResult, setTestResult] = useState<TestResult>(null);
  const [trail, setTrail] = useState<PageTrail>({ key: "", parentOf: {} });
  const scope = useRef<string | null>(null);
  const sendAbort = useRef<AbortController | null>(null);

  const scopeKey = access ? `${access.workspaceId}:${access.memberId}:${access.role}:${sessionKey}` : "";
  const trailKey = access ? `${scopeKey}:${status ?? ""}` : "";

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
      sendAbort.current?.abort();
      sendAbort.current = null;
      return;
    }
    const controller = new AbortController();
    const { signal } = controller;
    // The log is kept only for the same member in the same session: scope changes clear it.
    const sameScope = scope.current === scopeKey;
    scope.current = scopeKey;
    setState((current) => ({ kind: "loading", last: sameScope ? lastOf(current) : undefined }));
    void listDeliveries(access, { after, status }, signal).then(
      (log) => {
        if (signal.aborted) return;
        if (log.nextAfter && log.nextAfter !== after) {
          const nextCursor = log.nextAfter;
          setTrail((current) => {
            const parentOf = current.key === trailKey ? current.parentOf : {};
            if (Object.hasOwn(parentOf, nextCursor) && parentOf[nextCursor] === after) return current;
            return { key: trailKey, parentOf: { ...parentOf, [nextCursor]: after } };
          });
        }
        setState({
          kind: "ready",
          loaded: { ...log, loadedAt: new Date().toISOString(), status, after },
        });
      },
      (error: unknown) => {
        if (!signal.aborted) fail(error);
      },
    );
    return () => controller.abort();
  }, [access, scopeKey, trailKey, attempt, status, after, fail]);

  useEffect(() => () => {
    sendAbort.current?.abort();
  }, []);

  const refresh = useCallback(() => setAttempt((current) => current + 1), []);

  const setStatus = useCallback((nextStatus: DeliveryStatus | null) => {
    onNavigateSearch(notificationsSearch({ status: nextStatus, after: null }), { replace: true });
  }, [onNavigateSearch]);

  const send = useCallback(() => {
    if (!access) return;
    sendAbort.current?.abort();
    const controller = new AbortController();
    sendAbort.current = controller;
    setSending(true);
    setTestResult(null);
    void sendTest(access, controller.signal).then(
      (log) => {
        if (controller.signal.aborted) return;
        // The reply lists every status from page 1, so the URL filter and cursor clear to match it.
        if (log.nextAfter) {
          const resetKey = `${scopeKey}:`;
          setTrail({ key: resetKey, parentOf: { [log.nextAfter]: null } });
        }
        setState({
          kind: "ready",
          loaded: { ...log, loadedAt: new Date().toISOString(), status: null, after: null },
        });
        setTestResult({ kind: "queued" });
        if (status !== null || after !== null) {
          onNavigateSearch(notificationsSearch({ status: null, after: null }), { replace: true });
        }
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && error.status === NOT_CONFIGURED) {
          setTestResult({ kind: "failed", message: "Set up email or a webhook on the server first.", retryable: false });
        } else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          fail(error);
        } else {
          setTestResult({ kind: "failed", message: "The test message could not be queued. Try again.", retryable: true });
        }
      },
    ).finally(() => {
      if (sendAbort.current === controller) {
        sendAbort.current = null;
        setSending(false);
      }
    });
  }, [access, scopeKey, status, after, onNavigateSearch, fail]);

  const clearTestResult = useCallback(() => setTestResult(null), []);

  const shown = lastOf(state);
  const samePage = shown !== undefined && shown.status === status && shown.after === after;
  const nextAfter = samePage ? shown.nextAfter : null;
  const parentOf = trail.key === trailKey ? trail.parentOf : {};
  const { pageNumber, previousAfter } = resolvePage(after, parentOf);

  const firstPageHref = notificationsHref({ status, after: null });
  const getPageHref = useCallback((target: number) => {
    if (target <= 1) return notificationsHref({ status, after: null });
    if (target < pageNumber) return notificationsHref({ status, after: previousAfter });
    return notificationsHref({ status, after: nextAfter });
  }, [status, pageNumber, previousAfter, nextAfter]);

  return {
    access,
    state,
    refresh,
    send,
    sending,
    testResult,
    clearTestResult,
    status,
    after,
    nextAfter,
    pageNumber,
    firstPageHref,
    getPageHref,
    setStatus,
  };
}

export type NotificationsController = ReturnType<typeof useNotifications>;
