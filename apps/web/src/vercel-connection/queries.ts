import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadVercelConnection } from "./transport";

/** Query keys of the Vercel connection, all scoped to the signed-in session. */
export const vercelConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["vercel-connection", ...sessionScopeKey(access)] as const,
};

/** The Vercel connection, read again while a run holds the lease so its result appears when it ends. */
export function vercelConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: vercelConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadVercelConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
