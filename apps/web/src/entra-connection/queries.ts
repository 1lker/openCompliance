import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import type { EntraConnection } from "./transport";

/** Query keys of the Microsoft Entra ID connection, all scoped to the signed-in session. */
export const entraConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["entra-connection", ...sessionScopeKey(access)] as const,
};

/** While a run holds the lease the connection is read again, so its result appears when it ends. */
export function entraRunRefetchInterval(connection: EntraConnection | undefined): number | false {
  return connection?.lastRun?.running ? REVALIDATE_INTERVAL_MS : false;
}
