import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** Query keys of the workspace's member directory, one server page at a time, scoped to the signed-in session. */
export const memberKeys = {
  all: (access: WorkspaceAccess) => ["members", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess, search: string) => [...memberKeys.all(access), search] as const,
  page: (access: WorkspaceAccess, search: string, after: string | null) =>
    [...memberKeys.list(access, search), after] as const,
};
