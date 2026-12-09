import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { readCatalog } from "../test-catalog/transport";
import { loadLinearConnection } from "./transport";

/** Query keys of the Linear connection, scoped to the signed-in session. */
export const linearConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["linear-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["linear-tests", ...sessionScopeKey(access)] as const,
};

/** The Linear connection, polled while a run holds the schedule lease so results appear when it ends. */
export function linearConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: linearConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadLinearConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve the Linear rule title and latest check link. */
export function linearTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: linearConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
