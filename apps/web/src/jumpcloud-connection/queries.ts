import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REVALIDATE_INTERVAL_MS } from "../google-workspace/useGoogleWorkspaceConnector";
import { loadJumpcloudConnection, type JumpcloudConnection } from "./transport";

/** Query keys of the JumpCloud connection, scoped to the signed-in session. */
export const jumpcloudConnectionKeys = {
  connection: (access: WorkspaceAccess) => ["jumpcloud-connection", ...sessionScopeKey(access)] as const,
};

/** While a run holds the lease the connection is read again, so its result appears when it ends. */
export function jumpcloudRunRefetchInterval(connection: JumpcloudConnection | undefined): number | false {
  return connection?.connection?.running ? REVALIDATE_INTERVAL_MS : false;
}

export function jumpcloudConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: jumpcloudConnectionKeys.connection(access),
    queryFn: ({ signal }) => loadJumpcloudConnection(signal),
    refetchInterval: (current) => jumpcloudRunRefetchInterval(current.state.data),
  });
}
