import { QueryClient, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";

/**
 * The workspace's one QueryClient. A failed read is never repeated on its own: the screen shows its failure
 * banner as soon as the read fails, and its Retry reads again (DESIGN.md 4.5). Library defaults apply otherwise.
 */
export function createWorkspaceQueryClient() {
  return new QueryClient({ defaultOptions: { queries: { retry: false } } });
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
 * Sends a 401 from any query or mutation through the session-expiry path, and drops
 * cached data whenever the signed-in workspace, member, role or presets change.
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
      if (error instanceof ApiError && error.status === 401) onAccessChangeRef.current(error);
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
