import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { readCatalog } from "../test-catalog/transport";
import { loadMicrosoftDefenderEndpointConnection } from "./transport";

/** Query keys of the Microsoft Defender for Endpoint connection, all scoped to the signed-in session. */
export const microsoftDefenderEndpointConnectionKeys = {
  connection: (access: WorkspaceAccess) =>
    ["microsoft-defender-endpoint-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) =>
    ["microsoft-defender-endpoint-tests", ...sessionScopeKey(access)] as const,
};

/** The Microsoft Defender for Endpoint connection, read again while a run holds the lease. */
export function microsoftDefenderEndpointConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: microsoftDefenderEndpointConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadMicrosoftDefenderEndpointConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve the test's latest title, history, and check links. */
export function microsoftDefenderEndpointTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: microsoftDefenderEndpointConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
