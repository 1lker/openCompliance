import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";

export const assessmentKeys = {
  pages: (access: WorkspaceAccess, kind: "dpia" | "transfer") =>
    ["privacy-versions", ...sessionScopeKey(access), kind] as const,
  options: (access: WorkspaceAccess) => ["assessment-options", ...sessionScopeKey(access)] as const,
};
