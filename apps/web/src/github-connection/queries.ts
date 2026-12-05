import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of the GitHub connection screen, all scoped to the signed-in session. */
export const githubConnectionKeys = {
  all: (access: WorkspaceAccess) => ["github-connection", ...sessionScopeKey(access)] as const,
  settingsTests: (access: WorkspaceAccess) => [...githubConnectionKeys.all(access), "settings-tests"] as const,
};
