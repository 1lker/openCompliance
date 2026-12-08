import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { readCatalog } from "../test-catalog/transport";
import { loadJamfProConnection } from "./transport";

/** Query keys of the Jamf Pro connection, all scoped to the signed-in session. */
export const jamfProConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["jamf-pro-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["jamf-pro-tests", ...sessionScopeKey(access)] as const,
};

/** The Jamf Pro connection, read again while a run holds the lease so its result appears when it ends. */
export function jamfProConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: jamfProConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadJamfProConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve each Jamf Pro test's latest check link and catalog state. */
export function jamfProTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: jamfProConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
