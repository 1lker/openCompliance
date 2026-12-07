import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";

/** Query keys of audit engagements, all scoped to the signed-in session. */
export const auditEngagementKeys = {
  all: (access: WorkspaceAccess) => ["audit-engagements", ...sessionScopeKey(access)] as const,
  continuity: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "continuity"] as const,
};

/** An engagement's period: its first UTC day and the first day after it, as ISO dates. */
export type EngagementPeriod = { from: string; until: string };

/**
 * Keys of the register lists the create drawer offers, each read on its own. Each sits under its
 * register's own prefix, so a change to one register refreshes only its own list, and ends in
 * "choices" so it never shares a key with the register's own list.
 */
export const assuranceChoiceKeys = {
  frameworkPacks: (access: WorkspaceAccess) => ["framework-packs", ...sessionScopeKey(access), "choices"] as const,
  scopeEntries: (access: WorkspaceAccess, period: EngagementPeriod | undefined) =>
    ["program-scope", ...sessionScopeKey(access), period?.from ?? null, period?.until ?? null, "choices"] as const,
  policies: (access: WorkspaceAccess) => ["policies", ...sessionScopeKey(access), "choices"] as const,
  risks: (access: WorkspaceAccess) => ["risk-register", ...sessionScopeKey(access), "choices"] as const,
  internalAudits: (access: WorkspaceAccess) => ["internal-audits", ...sessionScopeKey(access), "choices"] as const,
  managementReviews: (access: WorkspaceAccess) => ["management-reviews", ...sessionScopeKey(access), "choices"] as const,
  nonconformities: (access: WorkspaceAccess) => ["nonconformities", ...sessionScopeKey(access), "choices"] as const,
};
