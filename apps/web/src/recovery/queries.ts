import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** Query keys for installation identity, scoped to the signed-in session. */
export const installationIdentityKeys = {
  all: (access: WorkspaceAccess) => ["installation-identity", ...sessionScopeKey(access)] as const,
};

/** Query keys for workspace restore drills, scoped to the signed-in session. */
export const restoreDrillKeys = {
  all: (access: WorkspaceAccess) => ["restore-drills", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, before: string | null) => [...restoreDrillKeys.all(access), before] as const,
  detail: (access: WorkspaceAccess, drillId: string) => [...restoreDrillKeys.all(access), "detail", drillId] as const,
};
