import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { readCatalog } from "../test-catalog/transport";
import { loadCloudflareConnection } from "./transport";

/** Query keys of the Cloudflare connection, all scoped to the signed-in session. */
export const cloudflareConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["cloudflare-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["cloudflare-tests", ...sessionScopeKey(access)] as const,
};

/** The Cloudflare connection, read again while a run holds the lease so its result appears when it ends. */
export function cloudflareConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: cloudflareConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadCloudflareConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to list every Cloudflare test with its latest recorded result. */
export function cloudflareTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: cloudflareConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
