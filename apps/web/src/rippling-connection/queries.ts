import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { readCatalog } from "../test-catalog/transport";
import { loadRipplingConnection } from "./transport";

/** Query keys of the Rippling connection, all scoped to the signed-in session. */
export const ripplingConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["rippling-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["rippling-tests", ...sessionScopeKey(access)] as const,
  /** A period's joiners and leavers, from the roster read at `asOf`: a newer roster is a new read. */
  joinersAndLeavers: (access: WorkspaceAccess, asOf: string, from: string, to: string) =>
    ["rippling-joiners-and-leavers", ...sessionScopeKey(access), asOf, from, to] as const,
};

/** The Rippling connection, read again while a run holds the lease so its result appears when it ends. */
export function ripplingConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: ripplingConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadRipplingConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to list every test that runs on or reads Rippling with its latest result. */
export function ripplingTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: ripplingConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
