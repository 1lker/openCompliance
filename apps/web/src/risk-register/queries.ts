import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of the risk register, all scoped to the signed-in session. */
export const riskRegisterKeys = {
  all: (access: WorkspaceAccess) => ["risk-register", ...sessionScopeKey(access)] as const,
  risks: (access: WorkspaceAccess) => [...riskRegisterKeys.all(access), "risks"] as const,
  detail: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risks(access), riskId, "detail"] as const,
  revisions: (access: WorkspaceAccess, riskId: string) => [...riskRegisterKeys.risks(access), riskId, "revisions"] as const,
  treatmentControls: (access: WorkspaceAccess, riskId: string) =>
    [...riskRegisterKeys.risks(access), riskId, "treatment-controls"] as const,
};
