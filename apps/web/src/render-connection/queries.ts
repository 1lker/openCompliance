import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadRenderConnection, type RenderConnection } from "./transport";

/** Query keys of the Render connection, scoped to the signed-in session. */
export const renderConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["render-connection", ...sessionScopeKey(access)] as const,
};

/** While a run holds the lease the connection is read again, so its results appear when it ends. */
export function renderRunRefetchInterval(connection: RenderConnection | undefined): number | false {
  return connection?.running ? REVALIDATE_INTERVAL_MS : false;
}

export function renderConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: renderConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadRenderConnection(access, signal),
    refetchInterval: (query) => renderRunRefetchInterval(query.state.data),
  });
}
