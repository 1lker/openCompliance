import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of audit engagements, all scoped to the signed-in session. */
export const auditEngagementKeys = {
  all: (access: WorkspaceAccess) => ["audit-engagements", ...sessionScopeKey(access)] as const,
  continuity: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "continuity"] as const,
};

/**
 * Keys of the register lists the create drawer offers, one per register, so a change to one
 * register refreshes only its own list.
 */
export const assuranceChoiceKeys = {
  frameworkPacks: (access: WorkspaceAccess) => ["framework-packs", ...sessionScopeKey(access)] as const,
  scopeEntries: (access: WorkspaceAccess) => ["program-scope", ...sessionScopeKey(access), "entries"] as const,
  policies: (access: WorkspaceAccess) => ["policies", ...sessionScopeKey(access)] as const,
};
