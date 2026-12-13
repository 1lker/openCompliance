import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** Query keys of the evidence register, scoped to the signed-in session. */
export const evidenceRegisterKeys = {
  all: (access: WorkspaceAccess) => ["evidence-register", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, query: string) => [...evidenceRegisterKeys.all(access), query] as const,
};
