import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { sessionScopeKey } from "../shared/access";
import { readCatalog } from "../test-catalog/transport";
import { loadJiraConnection } from "./transport";

/** Query keys of the Jira Cloud connection, scoped to the signed-in session. */
export const jiraConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["jira-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["jira-tests", ...sessionScopeKey(access)] as const,
};

/** The Jira Cloud connection, polled while a run holds the schedule lease so results appear when it ends. */
export function jiraConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: jiraConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadJiraConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve the Jira Cloud rule title and latest check link. */
export function jiraTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: jiraConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
