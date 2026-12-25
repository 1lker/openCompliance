import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import type { CheckStatus, WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import type { EvidenceCandidateFilterKind } from "./candidatesTransport";
import {
  getAuditEngagementIso27001Soa,
  getAuditEngagementRiskSnapshot,
  removeEngagementIso27001Soa,
  removeEngagementRiskSnapshot,
  selectEngagementIso27001Soa,
  selectEngagementRiskSnapshot,
} from "./iso27001Transport";

/** Query keys of audit engagements, all scoped to the signed-in session. */
export const auditEngagementKeys = {
  all: (access: WorkspaceAccess) => ["audit-engagements", ...sessionScopeKey(access)] as const,
  switcher: (access: WorkspaceAccess, search: string) =>
    [...auditEngagementKeys.all(access), "record-switcher", search] as const,
  continuity: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "continuity"] as const,
  carryOver: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "carry-over"] as const,
  populations: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "populations"] as const,
  population: (access: WorkspaceAccess, engagementId: string, populationId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "populations", populationId] as const,
  phases: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "phases"] as const,
  requests: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "requests"] as const,
  request: (access: WorkspaceAccess, engagementId: string, requestId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "requests", requestId] as const,
  /** Starter request lists read the workspace's evidence, not one engagement. */
  starterLists: (access: WorkspaceAccess) => ["audit-request-lists", ...sessionScopeKey(access)] as const,
  starterList: (access: WorkspaceAccess, listId: string) =>
    ["audit-request-lists", ...sessionScopeKey(access), listId] as const,
  iso27001Soa: (access: WorkspaceAccess, engagementId: string, soaVersionId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "iso27001-soa", soaVersionId] as const,
  responsibilities: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "responsibilities"] as const,
  riskSnapshot: (access: WorkspaceAccess, engagementId: string, snapshotId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "risk-snapshot", snapshotId] as const,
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
  iso27001SoaVersions: (access: WorkspaceAccess) => ["iso27001-isms", ...sessionScopeKey(access), "soa-choices"] as const,
  riskSnapshots: (access: WorkspaceAccess) => ["risk-register", ...sessionScopeKey(access), "snapshot-choices"] as const,
};

/** Invalidates only the active session's ISO 27001 ISMS readiness queries (e.g. after engagement selection or feedback changes). */
export function invalidateIso27001ReadinessForEngagement(queryClient: QueryClient, access: WorkspaceAccess) {
  return queryClient.invalidateQueries({ queryKey: ["iso27001-isms", ...sessionScopeKey(access), "readiness"] });
}

export function useEngagementIso27001Soa(
  access: WorkspaceAccess,
  engagementId: string,
  soaVersionId: string | null,
  enabled: boolean,
) {
  return useQuery({
    queryKey: auditEngagementKeys.iso27001Soa(access, engagementId, soaVersionId ?? ""),
    queryFn: ({ signal }) => getAuditEngagementIso27001Soa(access, engagementId, signal),
    enabled: enabled && Boolean(soaVersionId),
  });
}

export function useEngagementRiskSnapshot(
  access: WorkspaceAccess,
  engagementId: string,
  snapshotId: string | null,
  enabled: boolean,
) {
  return useQuery({
    queryKey: auditEngagementKeys.riskSnapshot(access, engagementId, snapshotId ?? ""),
    queryFn: ({ signal }) => getAuditEngagementRiskSnapshot(access, engagementId, snapshotId!, signal),
    enabled: enabled && Boolean(snapshotId),
  });
}

export function useSelectEngagementIso27001Soa(access: WorkspaceAccess, engagementId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ soaVersionId, signal }: { soaVersionId: string; signal?: AbortSignal }) =>
      selectEngagementIso27001Soa(
        engagementId,
        access,
        soaVersionId,
        signal,
      ),
    onSuccess: () => {
      void invalidateIso27001ReadinessForEngagement(queryClient, access);
    },
  });
}

export function useRemoveEngagementIso27001Soa(access: WorkspaceAccess, engagementId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ signal }: { signal?: AbortSignal }) => removeEngagementIso27001Soa(engagementId, signal),
    onSuccess: () => {
      void invalidateIso27001ReadinessForEngagement(queryClient, access);
    },
  });
}

export function useSelectEngagementRiskSnapshot(access: WorkspaceAccess, engagementId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ snapshotId, signal }: { snapshotId: string; signal?: AbortSignal }) =>
      selectEngagementRiskSnapshot(
        engagementId,
        access,
        snapshotId,
        signal,
      ),
    onSuccess: () => {
      void invalidateIso27001ReadinessForEngagement(queryClient, access);
    },
  });
}

export function useRemoveEngagementRiskSnapshot(access: WorkspaceAccess, engagementId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ snapshotId, signal }: { snapshotId: string; signal?: AbortSignal }) =>
      removeEngagementRiskSnapshot(engagementId, snapshotId, signal),
    onSuccess: () => {
      void invalidateIso27001ReadinessForEngagement(queryClient, access);
    },
  });
}
