import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { readSlackConnection } from "./transport";

/** Query keys of the Slack connection, scoped to the signed-in session. */
export const slackConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["slack-connection", ...sessionScopeKey(access)] as const,
};

/** The Slack connection: whether the server sets it up for the workspace, its health and the latest run. */
export function slackConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: slackConnectionKeys.connection(access),
    queryFn: ({ signal }) => readSlackConnection(signal),
  });
}
