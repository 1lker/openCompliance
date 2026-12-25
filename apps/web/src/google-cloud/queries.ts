import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { findResources, readConnection } from "./transport";

/** Query keys of the Google Cloud connection, all scoped to the signed-in session. */
export const googleCloudKeys = {
  all: (access: WorkspaceAccess) => ["google-cloud", ...sessionScopeKey(access)] as const,
  connection: (access: WorkspaceAccess) => [...googleCloudKeys.all(access), "connection"] as const,
  resources: (access: WorkspaceAccess) => [...googleCloudKeys.all(access), "resources"] as const,
};

/** The Google Cloud connection: whether the server sets it up for the workspace, its health and its results. */
export function googleCloudConnectionQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: googleCloudKeys.connection(access),
    queryFn: ({ signal }) => readConnection(access, signal),
  });
}

/** What Google lists in the organization, read each time the picker opens: the read is long, so nothing repeats it on its own. */
export function googleCloudResourcesQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: googleCloudKeys.resources(access),
    queryFn: ({ signal }) => findResources(access, signal),
    staleTime: Infinity,
    gcTime: 0,
    retry: false,
  });
}
