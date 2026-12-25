import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { readCatalog } from "../test-catalog/transport";

/** Query keys of the GitHub connection screen, all scoped to the signed-in session. */
export const githubConnectionKeys = {
  all: (access: WorkspaceAccess) => ["github-connection", ...sessionScopeKey(access)] as const,
  catalog: (access: WorkspaceAccess) => [...githubConnectionKeys.all(access), "test-catalog"] as const,
  emergencyChanges: (access: WorkspaceAccess) => [...githubConnectionKeys.all(access), "emergency-changes"] as const,
  settingsTests: (access: WorkspaceAccess) => [...githubConnectionKeys.all(access), "settings-tests"] as const,
  /** Whether the run started at `startedAt` is still under way. */
  running: (access: WorkspaceAccess, startedAt: number) => [...githubConnectionKeys.all(access), "running", startedAt] as const,
};

/** GitHub's tests with their latest results, the change approvals included, which the settings tests leave out. */
export function githubCatalogQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: githubConnectionKeys.catalog(access),
    queryFn: ({ signal }) => readCatalog(access, withRequestTimeout(signal)),
    retry: false,
  });
}
