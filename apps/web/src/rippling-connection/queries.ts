import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadRipplingConnection } from "./transport";

/** Query keys of the Rippling connection, all scoped to the signed-in session. */
export const ripplingConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["rippling-connection", ...sessionScopeKey(access)] as const,
  joinersAndLeavers: (access: WorkspaceAccess, from: string, to: string) =>
    ["rippling-joiners-and-leavers", ...sessionScopeKey(access), from, to] as const,
};

/** The Rippling connection, read again while a run holds the lease so its result appears when it ends. */
export function ripplingConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: ripplingConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadRipplingConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
