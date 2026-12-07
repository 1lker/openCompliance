import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadCloudflareConnection } from "./transport";

/** Query keys of the Cloudflare connection, all scoped to the signed-in session. */
export const cloudflareConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["cloudflare-connection", ...sessionScopeKey(access)] as const,
};

/** The Cloudflare connection, read again while a run holds the lease so its result appears when it ends. */
export function cloudflareConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: cloudflareConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadCloudflareConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
