import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of the Slack connection, scoped to the signed-in session. */
export const slackConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["slack-connection", ...sessionScopeKey(access)] as const,
};
