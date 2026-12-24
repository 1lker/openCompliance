import { QueryClient, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { ApiError, isExampleReadOnlyError, isRecordLevelForbiddenError, isServerBusyError } from "../shared/apiError";
import { sessionScopeKey } from "../shared/access";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";
import { isSessionEndHeld, onSessionEndReleased } from "../ui/overlay/formAuthGuard";

export { sessionScopeKey };

/** The answers that usually pass on their own: the API restarting behind a proxy, or a gateway timing out. */
const TRANSIENT_STATUSES: ReadonlySet<number> = new Set([502, 503, 504]);

/** A read that never reached the server (`fetch` rejects with a `TypeError`), or one a gateway could not answer. */
export function isTransientFailure(error: unknown): boolean {
  return error instanceof TypeError || (error instanceof ApiError && TRANSIENT_STATUSES.has(error.status));
}

/**
 * Whether a write that failed may still have been saved: its answer never arrived (a network failure, a time limit, a
 * gateway) or could not be read. A server that was too busy says so itself, and it saved nothing.
 */
export function isOutcomeUnknown(error: unknown): boolean {
  return !(error instanceof ApiError) || (isTransientFailure(error) && !isServerBusyError(error));
}

/**
 * Whether a write may have been saved after one more failed try with the same request ID. Once an answer got lost, a
 * server that was too busy for the next try says nothing about the first; only a refusal (4xx, but not "too many
 * requests") settles it.
 */
export function isOutcomeStillUnknown(error: unknown, before: boolean): boolean {
  if (isOutcomeUnknown(error)) return true;
  return before && error instanceof ApiError && (error.status >= 500 || error.status === 429);
}

const isSessionEnd = (error: unknown): error is ApiError => error instanceof ApiError && error.status === 401;

/** Resolves once a form that was kept for the sign-in is released, or after the session's own interval at the latest. */
function sessionAnswered(signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const settle = (finish: () => void) => {
      window.clearTimeout(timer);
      stopWaiting();
      signal.removeEventListener("abort", abort);
      finish();
    };
    const abort = () => settle(() => reject(signal.reason));
    const timer = window.setTimeout(() => settle(resolve), REVALIDATE_INTERVAL_MS);
    const stopWaiting = onSessionEndReleased(() => settle(resolve));
    signal.addEventListener("abort", abort);
    if (signal.aborted) abort();
  });
}

/**
 * Its reads wait, instead of failing, while the session has ended and an open form with typed input is kept for the
 * sign-in: a screen that shows its refusal takes the form away. Each is read again as soon as the member is back.
 */
class WorkspaceQueryClient extends QueryClient {
  /** Tells the session that a waiting read found it ended. */
  onSessionEnd: ((error: ApiError) => void) | undefined;

  override defaultQueryOptions: QueryClient["defaultQueryOptions"] = (options) => {
    const defaulted = super.defaultQueryOptions(options);
    const { queryFn } = defaulted;
    if (options._defaulted || typeof queryFn !== "function") return defaulted;
    return {
      ...defaulted,
      queryFn: async (context) => {
        for (;;) {
          try {
            return await queryFn(context);
          } catch (error) {
            if (!isSessionEnd(error) || !isSessionEndHeld()) throw error;
            if (context.meta?.shellBackground !== true) this.onSessionEnd?.(error);
            await sessionAnswered(context.signal);
          }
        }
      },
    };
  };
}

/**
 * The workspace's one QueryClient. A read that failed on the way (a network error, or 502, 503 or 504) is read
 * once more, after the library's default delay; any other failure, a 4xx or a 500, shows the screen's failure
 * banner at once, and its Retry reads again (DESIGN.md 4.5). Writes are never repeated on their own.
 *
 * Every request is sent also while the browser says that it is offline: by default the library holds it back without
 * a word, so a save would load for as long as the connection is away, and a server on the member's own network, which
 * may answer without the internet, would never be asked.
 */
export function createWorkspaceQueryClient() {
  return new WorkspaceQueryClient({
    defaultOptions: {
      queries: {
        retry: (failureCount, error) => failureCount < 1 && isTransientFailure(error),
        networkMode: "always",
        refetchOnReconnect: true,
      },
      mutations: { networkMode: "always" },
    },
  });
}

/**
 * Sends a 401 from any query or mutation through the session-expiry path and a 403 through the session's one
 * refusal path (except a refusal that is not about the member's access: a record-level audit refusal, or the public
 * example refusing a change), and drops cached data whenever the signed-in workspace, member, role or presets change.
 */
export function useQuerySessionScope(sessionKey: string | undefined, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const previousSessionKey = useRef(sessionKey);

  useEffect(() => {
    if (previousSessionKey.current === sessionKey) return;
    previousSessionKey.current = sessionKey;
    // By now the screens of the previous scope have unmounted, so their queries are inactive, and a
    // screen rendered with the new scope has already started its read. Removing that active query
    // would cancel the read and leave the screen waiting for an answer that never comes.
    queryClient.removeQueries({ type: "inactive" });
  }, [queryClient, sessionKey]);

  useEffect(() => {
    const expire = (error: unknown) => {
      if (
        error instanceof ApiError
        && (error.status === 401 || (error.status === 403 && !isRecordLevelForbiddenError(error) && !isExampleReadOnlyError(error)))
      ) {
        onAccessChangeRef.current(error);
      }
    };
    if (queryClient instanceof WorkspaceQueryClient) queryClient.onSessionEnd = expire;
    const stopQueries = queryClient.getQueryCache().subscribe((event) => {
      if (event.type === "updated" && event.action.type === "error") {
        const isBackgroundOnly = event.query.observers.length > 0
          ? event.query.observers.every((observer) => observer.options.meta?.shellBackground === true)
          : event.query.meta?.shellBackground === true;
        if (isBackgroundOnly) return;
        expire(event.action.error);
      }
    });
    const stopMutations = queryClient.getMutationCache().subscribe((event) => {
      if (event.type === "updated" && event.action.type === "error") expire(event.action.error);
    });
    return () => {
      if (queryClient instanceof WorkspaceQueryClient) queryClient.onSessionEnd = undefined;
      stopQueries();
      stopMutations();
    };
  }, [queryClient]);
}
