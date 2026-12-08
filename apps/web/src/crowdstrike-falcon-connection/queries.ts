import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { readCatalog } from "../test-catalog/transport";
import { loadCrowdStrikeFalconConnection } from "./transport";

/** Query keys of the CrowdStrike Falcon connection, scoped to the signed-in session. */
export const crowdStrikeFalconConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["crowdstrike-falcon-connection", ...sessionScopeKey(access)] as const,
  tests: (access: WorkspaceAccess) => ["crowdstrike-falcon-tests", ...sessionScopeKey(access)] as const,
};

/** The CrowdStrike Falcon connection, polled while a run holds the schedule lease so results appear when it ends. */
export function crowdStrikeFalconConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: crowdStrikeFalconConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadCrowdStrikeFalconConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}

/** The workspace test catalog, used to resolve the Falcon rule title and latest check link. */
export function crowdStrikeFalconTestsQuery(access: WorkspaceAccess, enabled: boolean) {
  return queryOptions({
    queryKey: crowdStrikeFalconConnectionKeys.tests(access),
    queryFn: ({ signal }) => readCatalog(access, signal),
    enabled,
    retry: false,
  });
}
