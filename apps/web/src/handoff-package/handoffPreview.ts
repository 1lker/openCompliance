import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { getAuditEngagement } from "../audit-engagements/transport";
import type { AuditEngagementDetail } from "../audit-engagements/types";
import { ControlScopeError } from "../controls/transport";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";

export type HandoffContentItem = {
  key: string;
  label: string;
  count: number;
};

export type HandoffWithheldBreakdown = {
  withdrawn: number;
  tombstoned: number;
  awaitingRedaction: number;
};

export type HandoffPreviewSummary = {
  /** Included item types with count > 0, in canonical package order. */
  items: HandoffContentItem[];
  /** Total included items across `items`. */
  includedTotal: number;
  /** Included checks + document versions exported as redacted derivatives. */
  redactedCount: number;
  /** Selected records whose original payload/bytes are withheld (withdrawn + tombstoned + awaitingRedaction). */
  withheldCount: number;
  withheldBreakdown: HandoffWithheldBreakdown;
};

/**
 * Summarizes the contents that `POST /api/audit-engagements/{id}/export` will include, redact, or
 * withhold from the already-hydrated `AuditEngagementDetail` payload.
 */
export function summarizeHandoffContents(detail: AuditEngagementDetail): HandoffPreviewSummary {
  let includedChecks = 0;
  let includedReports = 0;
  let includedDocuments = 0;
  let redactedCount = 0;
  let withdrawn = 0;
  let tombstoned = 0;
  let awaitingRedaction = 0;

  for (const selection of detail.selections) {
    if (selection.kind === "check") {
      if (selection.withdrawnAt) {
        withdrawn += 1;
      } else if (selection.tombstonedAt && !selection.redacted) {
        tombstoned += 1;
      } else if (selection.redactionMissing) {
        awaitingRedaction += 1;
      } else {
        includedChecks += 1;
        if (selection.redacted) redactedCount += 1;
      }
    } else if (selection.withdrawnAt) {
      withdrawn += 1;
    } else {
      includedReports += 1;
    }
  }

  for (const doc of detail.documentVersions ?? []) {
    if (doc.withdrawnAt) {
      withdrawn += 1;
    } else if (doc.tombstonedAt && !doc.redacted) {
      tombstoned += 1;
    } else if (doc.redactionMissing) {
      awaitingRedaction += 1;
    } else {
      includedDocuments += 1;
      if (doc.redacted) redactedCount += 1;
    }
  }

  const candidates: readonly HandoffContentItem[] = [
    { key: "checks", label: "Checks", count: includedChecks },
    { key: "reports", label: "External reports", count: includedReports },
    { key: "documents", label: "Document versions", count: includedDocuments },
    { key: "manualEvidence", label: "Manual evidence", count: detail.manualEvidenceSelections?.length ?? 0 },
    { key: "prowlerEvidence", label: "Prowler evidence", count: detail.prowlerEvidence?.length ?? 0 },
    { key: "policies", label: "Policy versions", count: detail.policies?.length ?? 0 },
    { key: "policyRosters", label: "Policy rosters", count: detail.policyRosters?.length ?? 0 },
    { key: "risks", label: "Risks", count: detail.risks?.length ?? 0 },
    { key: "riskSnapshots", label: "Risk snapshots", count: detail.riskSnapshots?.length ?? 0 },
    { key: "iso27001Soa", label: "ISO 27001 Statement of Applicability", count: detail.iso27001Soa ? 1 : 0 },
    { key: "applicabilityStatement", label: "Applicability statement", count: detail.applicabilityStatement ? 1 : 0 },
    { key: "githubWindowSample", label: "GitHub collection window", count: detail.githubWindowSample ? 1 : 0 },
    { key: "internalAudits", label: "Internal audits", count: detail.internalAudits?.length ?? 0 },
    { key: "managementReviews", label: "Management reviews", count: detail.managementReviews?.length ?? 0 },
    { key: "nonconformities", label: "Corrective actions", count: detail.nonconformities?.length ?? 0 },
    { key: "scopeEntries", label: "Program scope", count: detail.engagement.scopeEntries?.length ?? 0 },
    { key: "auditTeam", label: "Audit team", count: detail.reviewers?.length ?? 0 },
  ];

  const items = candidates.filter((item) => item.count > 0);
  const includedTotal = items.reduce((sum, item) => sum + item.count, 0);
  const withheldCount = withdrawn + tombstoned + awaitingRedaction;

  return {
    items,
    includedTotal,
    redactedCount,
    withheldCount,
    withheldBreakdown: { withdrawn, tombstoned, awaitingRedaction },
  };
}

/** Formats non-zero withheld reasons for display beside the withheld count, or `null` when zero. */
export function formatWithheldDetail(breakdown: HandoffWithheldBreakdown): string | null {
  const parts: string[] = [];
  if (breakdown.withdrawn > 0) parts.push(`${breakdown.withdrawn} withdrawn`);
  if (breakdown.tombstoned > 0) parts.push(`${breakdown.tombstoned} deleted under retention`);
  if (breakdown.awaitingRedaction > 0) parts.push(`${breakdown.awaitingRedaction} awaiting redaction`);
  return parts.length > 0 ? parts.join(", ") : null;
}

/** Session-scoped TanStack Query keys for the handoff preview fallback read. */
export const handoffPreviewKeys = {
  detail: (access: WorkspaceAccess, engagementId: string) =>
    ["audit-engagements", ...sessionScopeKey(access), engagementId, "handoff-preview"] as const,
};

export type HandoffPreviewDetailState = {
  detail: AuditEngagementDetail | undefined;
  isLoading: boolean;
  isError: boolean;
  isRetrying: boolean;
  retry: () => void;
};

/**
 * Provides a scope-verified `AuditEngagementDetail` for the handoff preview. Uses the caller's
 * already-loaded detail when it matches the engagement and active member scope (zero extra reads),
 * falling back to a fresh session-scoped TanStack Query read while the panel is open.
 */
export function useHandoffPreviewDetail({
  access,
  engagementId,
  isOpen,
  propDetail,
  onMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  isOpen: boolean;
  propDetail?: AuditEngagementDetail;
  onMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}): HandoffPreviewDetailState {
  const queryClient = useQueryClient();
  const scopedPropDetail = propDetail
    && propDetail.engagement.id === engagementId
    && sameMemberScope(propDetail.access, access)
    ? propDetail
    : undefined;
  const hasScopedPropDetail = scopedPropDetail !== undefined;
  const fallbackActive = isOpen && !hasScopedPropDetail;

  const [openEpoch, setOpenEpoch] = useState(0);
  const [scopeWorkspaceId, scopeMemberId, scopeRole, scopePresets, scopeCapabilities] = sessionScopeKey(access);
  const baseQueryKey = handoffPreviewKeys.detail(access, engagementId);
  const baseQueryKeyRef = useRef(baseQueryKey);
  baseQueryKeyRef.current = baseQueryKey;
  const lastActiveKeyRef = useRef<ReturnType<typeof handoffPreviewKeys.detail> | null>(null);

  useEffect(() => {
    if (!fallbackActive) {
      queryClient.removeQueries({ queryKey: baseQueryKeyRef.current });
      if (lastActiveKeyRef.current) {
        queryClient.removeQueries({ queryKey: lastActiveKeyRef.current });
        lastActiveKeyRef.current = null;
        setOpenEpoch((value) => value + 1);
      }
      return;
    }
    lastActiveKeyRef.current = baseQueryKeyRef.current;
  }, [
    queryClient,
    scopeWorkspaceId,
    scopeMemberId,
    scopeRole,
    scopePresets,
    scopeCapabilities,
    engagementId,
    fallbackActive,
  ]);

  const query = useQuery({
    queryKey: [...baseQueryKey, openEpoch] as const,
    queryFn: async ({ signal }) => {
      const loaded = await getAuditEngagement(engagementId, withRequestTimeout(signal));
      if (!sameMemberScope(loaded.access, access)) throw new ControlScopeError();
      return loaded;
    },
    enabled: fallbackActive,
    staleTime: 0,
    gcTime: 0,
  });

  const onMissingRef = useRef(onMissing);
  onMissingRef.current = onMissing;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const activeError = fallbackActive ? query.error : null;

  useEffect(() => {
    if (!fallbackActive || !activeError) return;
    if (activeError instanceof ControlScopeError) {
      onAuthFailureRef.current();
      return;
    }
    if (isNotFoundError(activeError)) {
      onMissingRef.current();
    }
    // 401/403 ApiError responses are routed once by useQuerySessionScope on the shared QueryClient.
  }, [activeError, fallbackActive, openEpoch, query.errorUpdatedAt]);

  const fallbackDetail = fallbackActive
    && query.data
    && query.data.engagement.id === engagementId
    && sameMemberScope(query.data.access, access)
    ? query.data
    : undefined;
  const effectiveDetail = scopedPropDetail ?? fallbackDetail;

  const hasLoadError = fallbackActive
    && query.isError
    && !(query.error instanceof ControlScopeError)
    && !isAuthError(query.error)
    && !isNotFoundError(query.error);

  return {
    detail: effectiveDetail,
    isLoading: !effectiveDetail && !hasLoadError,
    isError: !effectiveDetail && hasLoadError,
    isRetrying: fallbackActive && query.isFetching,
    retry: () => {
      void query.refetch();
    },
  };
}
