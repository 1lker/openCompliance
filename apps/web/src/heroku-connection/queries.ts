import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadHerokuConnection } from "./transport";

/** Query keys of the Heroku connection, all scoped to the signed-in session. */
export const herokuConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["heroku-connection", ...sessionScopeKey(access)] as const,
};

/** Reads the Heroku connection and polls while a run holds the schedule lease. */
export function herokuConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: herokuConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadHerokuConnection(access, signal),
    refetchInterval: (query) => (query.state.data?.running ? REVALIDATE_INTERVAL_MS : false),
  });
}
