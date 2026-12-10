import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { fetchSnykConnection } from "./transport";

/** Query keys of the Snyk connection, scoped to the signed-in session. */
export const snykConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["snyk-connection", ...sessionScopeKey(access)] as const,
};

/** The Snyk connection, polled while a run holds the lease so completed results appear automatically. */
export function snykConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: snykConnectionKeys.connection(access),
    queryFn: ({ signal }) => fetchSnykConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
