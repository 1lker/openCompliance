import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys for platform migrations, all scoped to the signed-in session. */
export const migrationKeys = {
  all: (access: WorkspaceAccess) => ["migrations", ...sessionScopeKey(access)] as const,
  list: (access: WorkspaceAccess) => [...migrationKeys.all(access), "list"] as const,
  report: (access: WorkspaceAccess, importId: string) => [...migrationKeys.all(access), "report", importId] as const,
};
