import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { readCatalog } from "../test-catalog/transport";
import { loadOnePasswordConnection } from "./transport";

/** Query keys of the 1Password connection, scoped to the signed-in session. */
export const onePasswordConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["onepassword-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["onepassword-tests", ...sessionScopeKey(access)] as const,
};

/** The 1Password connection, polled while a run holds the schedule lease so results appear when it ends. */
export function onePasswordConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: onePasswordConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadOnePasswordConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve the 1Password rule title and latest check link. */
export function onePasswordTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: onePasswordConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
