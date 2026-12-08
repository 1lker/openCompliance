import { useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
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
  continuity: (access: WorkspaceAccess, engagementId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "continuity"] as const,
  iso27001Soa: (access: WorkspaceAccess, engagementId: string, soaVersionId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "iso27001-soa", soaVersionId] as const,
  riskSnapshot: (access: WorkspaceAccess, engagementId: string, snapshotId: string) =>
    [...auditEngagementKeys.all(access), engagementId, "risk-snapshot", snapshotId] as const,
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
    queryFn: ({ signal }) => getAuditEngagementIso27001Soa(access, engagementId, withRequestTimeout(signal)),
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
    queryFn: ({ signal }) => getAuditEngagementRiskSnapshot(access, engagementId, snapshotId!, withRequestTimeout(signal)),
    enabled: enabled && Boolean(snapshotId),
  });
}

export function useSelectEngagementIso27001Soa(access: WorkspaceAccess, engagementId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ soaVersionId, signal }: { soaVersionId: string; signal?: AbortSignal }) =>
      selectEngagementIso27001Soa(
        engagementId,
        { workspaceId: access.workspaceId, memberId: access.memberId },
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
        { workspaceId: access.workspaceId, memberId: access.memberId },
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
