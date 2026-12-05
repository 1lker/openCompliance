import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { readConnection } from "./transport";

/** Query keys of the Google Cloud connection, all scoped to the signed-in session. */
export const googleCloudKeys = {
  all: (access: WorkspaceAccess) => ["google-cloud", ...sessionScopeKey(access)] as const,
  connection: (access: WorkspaceAccess) => [...googleCloudKeys.all(access), "connection"] as const,
};

/** The Google Cloud connection: whether the server sets it up for the workspace, its health and its results. */
export function googleCloudConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: googleCloudKeys.connection(access),
    queryFn: ({ signal }) => readConnection(access, signal),
  });
}
