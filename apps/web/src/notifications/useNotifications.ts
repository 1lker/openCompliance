import { i18n } from "../i18n";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { notificationsHref, notificationsSearch, parseNotificationsRoute } from "./route";
import { listDeliveries, sendTest, type DeliveryStatus, type NotificationLog, type NotificationSettings } from "./transport";

const t = i18n.getFixedT(null, "shell-home");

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
  | { kind: "queued"; settings: NotificationSettings | null }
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
  const { status, after, q, destination } = route;

  const [state, setState] = useState<NotificationsState>({ kind: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [sending, setSending] = useState(false);
  const [testResult, setTestResult] = useState<TestResult>(null);
  const [trail, setTrail] = useState<PageTrail>({ key: "", parentOf: {} });
  const scope = useRef<string | null>(null);
  const loadAbort = useRef<AbortController | null>(null);
  const sendAbort = useRef<AbortController | null>(null);
  const skipLoad = useRef<{ scopeKey: string; attempt: number } | null>(null);
  const routeRef = useRef(route);
  routeRef.current = route;
  const attemptRef = useRef(attempt);
  attemptRef.current = attempt;

  const scopeKey = access ? `${access.workspaceId}:${access.memberId}:${access.role}:${sessionKey}` : "";
  const trailKey = access ? `${scopeKey}:${status ?? ""}` : "";

  const fail = useCallback((error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      setState({ kind: "unavailable" });
      setTestResult(null);
      onAccessChange(error);
    } else if (error instanceof ControlScopeError || (error instanceof ApiError && error.status === 404)) {
      setState({ kind: "unavailable" });
      setTestResult(null);
    } else {
      setState((current) => ({ kind: "error", last: lastOf(current) }));
    }
  }, [onAccessChange]);

  useEffect(() => {
    const skipped = skipLoad.current;
    skipLoad.current = null;
    if (!access) {
      scope.current = null;
      loadAbort.current?.abort();
      loadAbort.current = null;
      sendAbort.current?.abort();
      sendAbort.current = null;
      setSending(false);
      setTestResult(null);
      return;
    }
    // The log is kept only for the same member in the same session: scope changes clear it.
    const sameScope = scope.current === scopeKey;
    if (!sameScope) {
      if (sendAbort.current) {
        sendAbort.current.abort();
        sendAbort.current = null;
        setSending(false);
      }
      setTestResult(null);
    }
    scope.current = scopeKey;
    if (
      sameScope
      && skipped !== null
      && skipped.scopeKey === scopeKey
      && skipped.attempt === attempt
      && status === null
      && after === null
    ) {
      return;
    }
    const controller = new AbortController();
    loadAbort.current = controller;
    const { signal } = controller;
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
    return () => {
      controller.abort();
      if (loadAbort.current === controller) loadAbort.current = null;
    };
  }, [access, scopeKey, trailKey, attempt, status, after, fail]);

  useEffect(() => () => {
    sendAbort.current?.abort();
  }, []);

  const refresh = useCallback(() => {
    setTestResult(null);
    setAttempt((current) => current + 1);
  }, []);

  const setStatus = useCallback((nextStatus: DeliveryStatus | null) => {
    onNavigateSearch(notificationsSearch({ q, destination, status: nextStatus, after: null }), { replace: true });
  }, [onNavigateSearch, q, destination]);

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
        loadAbort.current?.abort();
        loadAbort.current = null;
        // The reply lists every status from page 1, so the URL filter and cursor clear to match it.
        const resetKey = `${scopeKey}:`;
        setTrail({ key: resetKey, parentOf: log.nextAfter ? { [log.nextAfter]: null } : {} });
        setState({
          kind: "ready",
          loaded: { ...log, loadedAt: new Date().toISOString(), status: null, after: null },
        });
        setTestResult({ kind: "queued", settings: log.settings });
        if (routeRef.current.status !== null || routeRef.current.after !== null) {
          skipLoad.current = { scopeKey, attempt: attemptRef.current };
          onNavigateSearch(notificationsSearch({ ...routeRef.current, status: null, after: null }), { replace: true });
        }
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (error instanceof ApiError && error.status === NOT_CONFIGURED) {
          setTestResult({ kind: "failed", message: t("notifications.setUpEmailOrAWebhook"), retryable: false });
        } else if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
          fail(error);
        } else {
          setTestResult({ kind: "failed", message: t("notifications.theTestMessageCouldNotBe"), retryable: true });
        }
      },
    ).finally(() => {
      if (sendAbort.current === controller) {
        sendAbort.current = null;
        setSending(false);
      }
    });
  }, [access, scopeKey, onNavigateSearch, fail]);

  const clearTestResult = useCallback(() => setTestResult(null), []);

  const shown = lastOf(state);
  const samePage = shown !== undefined && shown.status === status && shown.after === after;
  const nextAfter = samePage ? shown.nextAfter : null;
  const parentOf = trail.key === trailKey ? trail.parentOf : {};
  const { pageNumber, previousAfter } = resolvePage(after, parentOf);

  const firstPageHref = notificationsHref({ q, destination, status, after: null });
  const getPageHref = useCallback((target: number) => {
    if (target <= 1) return notificationsHref({ q, destination, status, after: null });
    if (target < pageNumber) return notificationsHref({ q, destination, status, after: previousAfter });
    return notificationsHref({ q, destination, status, after: nextAfter });
  }, [q, destination, status, pageNumber, previousAfter, nextAfter]);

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
    q,
    firstPageHref,
    getPageHref,
    setStatus,
  };
}

export type NotificationsController = ReturnType<typeof useNotifications>;
