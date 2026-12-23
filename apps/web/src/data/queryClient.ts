import { QueryClient, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { ApiError, isExampleReadOnlyError, isRecordLevelForbiddenError, isServerBusyError } from "../shared/apiError";
import { sessionScopeKey } from "../shared/access";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";
import { isSessionEndHeld } from "../ui/overlay/formAuthGuard";

export { sessionScopeKey };

/** The answers that usually pass on their own: the API restarting behind a proxy, or a gateway timing out. */
const TRANSIENT_STATUSES: ReadonlySet<number> = new Set([502, 503, 504]);

/** A read that never reached the server (`fetch` rejects with a `TypeError`), or one a gateway could not answer. */
export function isTransientFailure(error: unknown): boolean {
  return error instanceof TypeError || (error instanceof ApiError && TRANSIENT_STATUSES.has(error.status));
}

/**
 * Whether a read waits for the sign-in: the session ended while an open form held typed input, so the page is hidden
 * until the same member is back. A read that failed instead would let its screen take the form away.
 */
export function isWaitingForSignIn(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401 && isSessionEndHeld();
}

/** The library's own delay before another try: a second, doubled each time, up to half a minute. */
const FIRST_RETRY_DELAY_MS = 1_000;
const MAX_RETRY_DELAY_MS = 30_000;

/** A read that waits for the sign-in asks again as often as the session is read. */
const retryDelay = (failureCount: number, error: unknown) =>
  isWaitingForSignIn(error) ? REVALIDATE_INTERVAL_MS : Math.min(FIRST_RETRY_DELAY_MS * 2 ** failureCount, MAX_RETRY_DELAY_MS);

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

/**
 * The workspace's one QueryClient. A read that failed on the way (a network error, or 502, 503 or 504) is read
 * once more, after the library's default delay; any other failure, a 4xx or a 500, shows the screen's failure
 * banner at once, and its Retry reads again (DESIGN.md 4.5). A 401 waits while a form is kept for the sign-in. Writes are never repeated on their own.
 */
export function createWorkspaceQueryClient() {
  return new QueryClient({
    defaultOptions: {
      queries: {
        retry: (failureCount, error) => isWaitingForSignIn(error) || (failureCount < 1 && isTransientFailure(error)),
        retryDelay,
      },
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
    const stopQueries = queryClient.getQueryCache().subscribe((event) => {
      // A read that waits for the sign-in only reports a failed try, and the session still has to learn of it.
      if (event.type === "updated" && (event.action.type === "error"
        || (event.action.type === "failed" && isWaitingForSignIn(event.action.error)))) {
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
      stopQueries();
      stopMutations();
    };
  }, [queryClient]);
}
