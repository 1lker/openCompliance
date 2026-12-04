import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of the Google Cloud connection, all scoped to the signed-in session. */
export const googleCloudKeys = {
  all: (access: WorkspaceAccess) => ["google-cloud", ...sessionScopeKey(access)] as const,
  connection: (access: WorkspaceAccess) => [...googleCloudKeys.all(access), "connection"] as const,
};
