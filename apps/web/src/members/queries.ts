import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of the workspace's member directory, one server page at a time, scoped to the signed-in session. */
export const memberKeys = {
  all: (access: WorkspaceAccess) => ["members", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, after: string | null) => [...memberKeys.all(access), after] as const,
};
