import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import type { OktaConnection } from "./transport";

/** Query keys of the Okta connection, all scoped to the signed-in session. */
export const oktaConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["okta-connection", ...sessionScopeKey(access)] as const,
};

/** While a run holds the lease the connection is read again, so its result appears when it ends. */
export function oktaRunRefetchInterval(connection: OktaConnection | undefined): number | false {
  return connection?.running ? REVALIDATE_INTERVAL_MS : false;
}
