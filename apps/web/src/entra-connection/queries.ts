import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { readCatalog } from "../test-catalog/transport";
import type { EntraConnection } from "./transport";

/** Query keys of the Microsoft Entra ID connection, all scoped to the signed-in session. */
export const entraConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["entra-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["entra-tests", ...sessionScopeKey(access)] as const,
};

/** While a run holds the lease the connection is read again, so its result appears when it ends. */
export function entraRunRefetchInterval(connection: EntraConnection | undefined): number | false {
  return connection?.lastRun?.running ? REVALIDATE_INTERVAL_MS : false;
}

/** The workspace test catalog, used to list every Microsoft Entra ID and Microsoft 365 test on this tenant. */
export function entraTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: entraConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, withRequestTimeout(signal)),
    enabled,
    retry: false,
  });
}
