import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { readCatalog } from "../test-catalog/transport";
import { readDatadogConnection } from "./transport";

/** Query keys of the Datadog connection, scoped to the signed-in session. */
export const datadogConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["datadog-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["datadog-tests", ...sessionScopeKey(access)] as const,
};

/** The Datadog connection, polled while a run holds the schedule lease so results appear when it ends. */
export function datadogConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: datadogConnectionKeys.connection(access),
    queryFn: ({ signal }) => readDatadogConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve the Datadog rule title and latest check link. */
export function datadogTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: datadogConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
