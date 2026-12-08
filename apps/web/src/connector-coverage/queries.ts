import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

/** Query keys of the connector coverage view, all scoped to the signed-in session. */
export const connectorCoverageKeys = {
  all: (access: WorkspaceAccess) => ["connector-coverage", ...sessionScopeKey(access)] as const,
  view: (access: WorkspaceAccess) => [...connectorCoverageKeys.all(access), "view"] as const,
};
