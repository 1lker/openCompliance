import { keepPreviousData, queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { readCatalog } from "../test-catalog/transport";
import type { OktaConnection } from "./transport";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";

/** Query keys of the Okta connection, all scoped to the signed-in session. */
export const oktaConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["okta-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess, checkId: string | null) => ["okta-tests", ...sessionScopeKey(access), checkId] as const,
};

/** While a run holds the lease the connection is read again, so its result appears when it ends. */
export function oktaRunRefetchInterval(connection: OktaConnection | undefined): number | false {
  return connection?.running ? REVALIDATE_INTERVAL_MS : false;
}

/** The workspace test catalog, which holds the result of every Okta test. A new run reads it again. */
export function oktaTestsQuery(access: WorkspaceAccess, connection: OktaConnection | undefined) {
  return queryOptions({
    queryKey: oktaConnectionKeys.tests(access, connection?.latestRun?.checkId ?? null),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled: connection?.configured ?? false,
    placeholderData: keepPreviousData,
  });
}
