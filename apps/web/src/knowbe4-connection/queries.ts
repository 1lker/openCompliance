import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { readCatalog } from "../test-catalog/transport";
import { loadKnowBe4Connection } from "./transport";

/** Query keys of the KnowBe4 connection, scoped to the signed-in session. */
export const knowBe4ConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["knowbe4-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["knowbe4-tests", ...sessionScopeKey(access)] as const,
};

/** The KnowBe4 connection, polled while a run holds the schedule lease so results appear when it ends. */
export function knowBe4ConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: knowBe4ConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadKnowBe4Connection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve the KnowBe4 rule title and latest check link. */
export function knowBe4TestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: knowBe4ConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
