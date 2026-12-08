import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadDigitaloceanConnection } from "./transport";

/** Query keys for the DigitalOcean connection, scoped to the signed-in session. */
export const digitaloceanConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["digitalocean-connection", ...sessionScopeKey(access)] as const,
};

/** Loads the DigitalOcean connection and polls while a run holds the schedule lease. */
export function digitaloceanConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: digitaloceanConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadDigitaloceanConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
