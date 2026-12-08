import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { readCatalog } from "../test-catalog/transport";
import { loadIntuneConnection } from "./transport";

/** Query keys of the Microsoft Intune connection, all scoped to the signed-in session. */
export const intuneConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["intune-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["intune-tests", ...sessionScopeKey(access)] as const,
};

/** The Microsoft Intune connection, read again while a run holds the lease so its result appears when it ends. */
export function intuneConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: intuneConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadIntuneConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve each Microsoft Intune test's latest check link and history. */
export function intuneTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: intuneConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
