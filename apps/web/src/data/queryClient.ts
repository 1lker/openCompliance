import { QueryClient, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";

/** The answers that usually pass on their own: the API restarting behind a proxy, or a gateway timing out. */
const TRANSIENT_STATUSES: ReadonlySet<number> = new Set([502, 503, 504]);

/** A read that never reached the server (`fetch` rejects with a `TypeError`), or one a gateway could not answer. */
export function isTransientFailure(error: unknown): boolean {
  return error instanceof TypeError || (error instanceof ApiError && TRANSIENT_STATUSES.has(error.status));
}

/**
 * The workspace's one QueryClient. A read that failed on the way (a network error, or 502, 503 or 504) is read
 * once more, after the library's default delay; any other failure, a 4xx or a 500, shows the screen's failure
 * banner at once, and its Retry reads again (DESIGN.md 4.5). Writes are never repeated on their own.
 */
export function createWorkspaceQueryClient() {
  return new QueryClient({
    defaultOptions: { queries: { retry: (failureCount, error) => failureCount < 1 && isTransientFailure(error) } },
  });
}

/**
 * The session scope every query key includes, so cached data never crosses workspaces, members,
 * roles or presets: a member whose presets change reads again with what they now hold.
 */
export function sessionScopeKey(access: WorkspaceAccess) {
  const presets = (access.presets ?? []).join(",");
  const capabilities = (access.capabilities ?? []).map((grant) => `${grant.capability}:${grant.reach}`).join(",");
  return [access.workspaceId, access.memberId, access.role, presets, capabilities] as const;
}

/**
 * Sends a 401 from any query or mutation through the session-expiry path and a 403 through the session's one
 * refusal path, and drops cached data whenever the signed-in workspace, member, role or presets change.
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
      if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChangeRef.current(error);
    };
    const stopQueries = queryClient.getQueryCache().subscribe((event) => {
      if (event.type === "updated" && event.action.type === "error") expire(event.action.error);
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
