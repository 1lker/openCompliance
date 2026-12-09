import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { readCatalog } from "../test-catalog/transport";
import { loadKandjiConnection } from "./transport";

/** Query keys of the Kandji (Iru) connection, all scoped to the signed-in session. */
export const kandjiConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["kandji-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["kandji-tests", ...sessionScopeKey(access)] as const,
};

/** The Kandji (Iru) connection, read again while a run holds the lease so its result appears when it ends. */
export function kandjiConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: kandjiConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadKandjiConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve the Kandji (Iru) test's latest check link and catalog state. */
export function kandjiTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: kandjiConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
