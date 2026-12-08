import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadNetlifyConnection } from "./transport";

/** Query keys of the Netlify connection, all scoped to the signed-in session. */
export const netlifyConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["netlify-connection", ...sessionScopeKey(access)] as const,
};

/** The Netlify connection, read again while a run holds the lease so its result appears when it ends. */
export function netlifyConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: netlifyConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadNetlifyConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
