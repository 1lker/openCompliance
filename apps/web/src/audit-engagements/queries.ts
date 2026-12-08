import type { CheckStatus, WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import type { EvidenceCandidateFilterKind } from "./candidatesTransport";

/** Query keys of audit engagements, all scoped to the signed-in session. */
export const auditEngagementKeys = {
  all: (access: WorkspaceAccess) => ["audit-engagements", ...sessionScopeKey(access)] as const,
  continuity: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "continuity"] as const,
};

/** TanStack Query keys for the unified engagement evidence candidate catalog. */
export const engagementCandidateKeys = {
  all: (access: WorkspaceAccess) => ["audit-engagements", ...sessionScopeKey(access), "evidence-candidates"] as const,
  page: (
    access: WorkspaceAccess,
    params: {
      search: string;
      kinds: readonly EvidenceCandidateFilterKind[];
      results: readonly CheckStatus[];
    },
  ) => [
    ...engagementCandidateKeys.all(access),
    params.search.trim(),
    [...new Set(params.kinds)].sort().join(","),
    [...new Set(params.results)].sort().join(","),
  ] as const,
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
};
