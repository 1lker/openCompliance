import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of audit engagements, all scoped to the signed-in session. */
export const auditEngagementKeys = {
  all: (access: WorkspaceAccess) => ["audit-engagements", ...sessionScopeKey(access)] as const,
  continuity: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "continuity"] as const,
};

/**
 * Keys of the register lists the create drawer offers, every page in one entry. Each sits under
 * its register's own prefix, so a change to one register refreshes only its own list, and ends
 * in "choices" so it never shares a key with the register's paged list.
 */
export const assuranceChoiceKeys = {
  frameworkPacks: (access: WorkspaceAccess) => ["framework-packs", ...sessionScopeKey(access), "choices"] as const,
  scopeEntries: (access: WorkspaceAccess) => ["program-scope", ...sessionScopeKey(access), "choices"] as const,
  policies: (access: WorkspaceAccess) => ["policies", ...sessionScopeKey(access), "choices"] as const,
};
