import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of the AWS connection, all scoped to the signed-in session. */
export const awsConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["aws-connection", ...sessionScopeKey(access)] as const,
};
