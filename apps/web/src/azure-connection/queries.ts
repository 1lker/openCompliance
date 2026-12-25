import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** Query keys of the Azure connection, all scoped to the signed-in session. */
export const azureConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["azure-connection", ...sessionScopeKey(access)] as const,
  foundSubscriptions: (access: WorkspaceAccess) => ["azure-found-subscriptions", ...sessionScopeKey(access)] as const,
};
