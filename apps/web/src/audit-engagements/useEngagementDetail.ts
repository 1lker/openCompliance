import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { isReviewerInspectableSelection, selectionKey, selectionMatches } from "./helpers";
import {
  getAuditEngagement,
  readAuditCheckRevision,
  readAuditExternalReport,
  revokeAuditEngagement,
} from "./transport";
import {
  EngagementApiError,
  type AuditCheckEvidence,
  type AuditEngagementDetail,
  type AuditReportEvidence,
  type AuditSelection,
} from "./types";

const DETAIL_CACHE_MAX = 10;
const detailCache = new Map<string, AuditEngagementDetail>();

function detailScopePrefix(access: Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">): string {
  return `${access.workspaceId}\0${access.memberId}\0${access.role}\0`;
}

function detailCacheKey(access: Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, engagementId: string): string {
  return `${detailScopePrefix(access)}${engagementId}`;
}

function pruneOtherScopes(access: Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">) {
  const prefix = detailScopePrefix(access);
  for (const key of detailCache.keys()) {
    if (!key.startsWith(prefix)) detailCache.delete(key);
  }
}

function setCachedEngagementDetail(access: WorkspaceAccess, detail: AuditEngagementDetail) {
  pruneOtherScopes(access);
  const key = detailCacheKey(access, detail.engagement.id);
  detailCache.delete(key);
  detailCache.set(key, detail);
  while (detailCache.size > DETAIL_CACHE_MAX) {
    const oldest = detailCache.keys().next().value;
    if (oldest === undefined) break;
    detailCache.delete(oldest);
  }
}

function deleteCachedEngagementDetail(access: WorkspaceAccess, engagementId: string) {
  detailCache.delete(detailCacheKey(access, engagementId));
}

/** Returns the last loaded detail for this engagement within the active session scope, if cached. */
export function getCachedEngagementDetail(
  access: WorkspaceAccess,
  engagementId: string,
): AuditEngagementDetail | undefined {
  return detailCache.get(detailCacheKey(access, engagementId));
}

/** Owns engagement detail loading, pinned evidence reads and revocation. */
export function useEngagementDetail({
  access,
  engagementId,
  requestedItem,
  detailRefreshNonce,
  onRevoked,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  requestedItem?: AuditSelection | "invalid";
  detailRefreshNonce: number;
  onRevoked: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [detail, setDetail] = useState<AuditEngagementDetail>();
  const [detailLoadedAt, setDetailLoadedAt] = useState<string>();
  const [detailLoading, setDetailLoading] = useState(true);
  const [detailError, setDetailError] = useState("");
  const [detailStale, setDetailStale] = useState(false);
  const [detailMissing, setDetailMissing] = useState(false);

  const [checkEvidence, setCheckEvidence] = useState<AuditCheckEvidence>();
  const [reportEvidence, setReportEvidence] = useState<AuditReportEvidence>();
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState("");

  const [localRefresh, setLocalRefresh] = useState(0);
  const [evidenceRetry, setEvidenceRetry] = useState(0);

  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeError, setRevokeError] = useState("");


  const controllerRef = useRef<AbortController | null>(null);
  const activeRevokeRef = useRef<AbortSignal | null>(null);
  const hasDetailRef = useRef(false);
  const probedMissingKeyRef = useRef<string | undefined>(undefined);
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;
  const onEngagementMissingRef = useRef(onEngagementMissing);
  onEngagementMissingRef.current = onEngagementMissing;

  useEffect(() => {
    pruneOtherScopes({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      role: access.role,
    });
    hasDetailRef.current = false;
    probedMissingKeyRef.current = undefined;
    setDetail(undefined);
    setDetailLoadedAt(undefined);
    setDetailLoading(true);
    setDetailError("");
    setDetailStale(false);
    setDetailMissing(false);
    setCheckEvidence(undefined);
    setReportEvidence(undefined);
    setEvidenceError("");
    activeRevokeRef.current = null;
    setRevokeOpen(false);
    setRevokeBusy(false);
    setRevokeError("");
  }, [access.memberId, access.role, access.workspaceId, engagementId]);

  useEffect(() => {
    const controller = new AbortController();
    controllerRef.current = controller;
    setDetailLoading(!hasDetailRef.current);
    setDetailError("");
    setDetailStale(false);
    setDetailMissing(false);

    void getAuditEngagement(
      engagementId,
      withRequestTimeout(controller.signal),
    ).then(
      (nextDetail) => {
        if (controller.signal.aborted) return;
        if (!sameMemberScope(nextDetail.access, access)) {
          detailCache.clear();
          onAuthFailureRef.current();
          return;
        }
        hasDetailRef.current = true;
        setCachedEngagementDetail(access, nextDetail);
        setDetail(nextDetail);
        setDetailLoadedAt(new Date().toISOString());
        setDetailLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ControlScopeError) {
          deleteCachedEngagementDetail(access, engagementId);
          hasDetailRef.current = false;
          setDetail(undefined);
          onAuthFailureRef.current();
          return;
        }
        if (isAuthError(failure)) {
          detailCache.clear();
          onAuthFailureRef.current(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          deleteCachedEngagementDetail(access, engagementId);
          hasDetailRef.current = false;
          setDetail(undefined);
          setDetailLoading(false);
          setDetailMissing(true);
          onEngagementMissingRef.current();
          return;
        }
        setDetailLoading(false);
        if (hasDetailRef.current) {
          setDetailStale(true);
        } else {
          setDetailError("Could not load this audit engagement.");
        }
      },
    );

    return () => controller.abort();
  }, [access, detailRefreshNonce, engagementId, localRefresh]);

  const activeSelection = useMemo(() => {
    if (!detail || requestedItem === "invalid") return undefined;
    if (requestedItem) {
      return detail.selections.find((entry) => selectionMatches(entry, requestedItem));
    }
    if (access.role === "reviewer") {
      return detail.selections.find(isReviewerInspectableSelection) ?? detail.selections[0];
    }
    return detail.selections[0];
  }, [access.role, detail, requestedItem]);

  const isInvalidItem = Boolean(
    detail && (requestedItem === "invalid" || (requestedItem !== undefined && activeSelection === undefined)),
  );
  const hasDetail = Boolean(detail);
  const activeSelectionKey = activeSelection ? selectionKey(activeSelection) : undefined;
  const activeWithdrawnAt = activeSelection?.withdrawnAt ?? null;
  const activeRedactionId = activeSelection?.kind === "check" ? (activeSelection.redaction?.id ?? null) : null;
  const activeRedactionMissing = activeSelection?.kind === "check" ? Boolean(activeSelection.redactionMissing) : false;
  const activeTombstonedAt = activeSelection?.kind === "check" ? (activeSelection.tombstonedAt ?? null) : null;
  const activeSelectionRef = useRef(activeSelection);
  activeSelectionRef.current = activeSelection;

  useEffect(() => {
    const currentSelection = activeSelectionRef.current;
    setCheckEvidence(undefined);
    setReportEvidence(undefined);
    setEvidenceError("");
    if (!hasDetail || !currentSelection || !activeSelectionKey) {
      setEvidenceLoading(false);
      return;
    }
    // Withdrawn, missing-redaction, or tombstoned selections are rendered from selection metadata
    // without issuing a doomed 403/409 read.
    if (
      currentSelection.withdrawnAt
      || (currentSelection.kind === "check" && currentSelection.redactionMissing)
      || (currentSelection.kind === "check" && currentSelection.tombstonedAt && !currentSelection.redacted)
    ) {
      setEvidenceLoading(false);
      return;
    }

    const controller = new AbortController();
    setEvidenceLoading(true);
    const signal = withRequestTimeout(controller.signal);

    const request = currentSelection.kind === "check"
      ? readAuditCheckRevision(
          engagementId,
          currentSelection.checkId,
          currentSelection.evidenceRevisionDigest,
          signal,
        ).then((response) => {
          if (controller.signal.aborted) return;
          if (!sameMemberScope(response.access, access)) {
            detailCache.clear();
            onAuthFailureRef.current();
            return;
          }
          probedMissingKeyRef.current = undefined;
          setCheckEvidence(response);
          setEvidenceLoading(false);
        })
      : readAuditExternalReport(
          engagementId,
          currentSelection.findingId,
          currentSelection.reportId,
          signal,
        ).then((response) => {
          if (controller.signal.aborted) return;
          if (!sameMemberScope(response.access, access)) {
            detailCache.clear();
            onAuthFailureRef.current();
            return;
          }
          probedMissingKeyRef.current = undefined;
          setReportEvidence(response);
          setEvidenceLoading(false);
        });

    void request.catch((failure: unknown) => {
      if (controller.signal.aborted) return;
      if (failure instanceof EngagementApiError) {
        if (failure.code === "audit_record_withdrawn") {
          setEvidenceLoading(false);
          setEvidenceError("Access to this record has been withdrawn.");
          setLocalRefresh((v) => v + 1);
          return;
        }
        if (failure.code === "unredacted_export_restricted") {
          setEvidenceLoading(false);
          setEvidenceError("This engagement restricts connector check receipts to redacted derivatives, and no redacted derivative is available for this check yet.");
          return;
        }
        if (failure.code === "evidence_tombstoned") {
          setEvidenceLoading(false);
          setEvidenceError("The original check receipt was deleted under retention; its digest tombstone remains recorded.");
          return;
        }
      }
      if (isAuthError(failure)) {
        detailCache.clear();
        onAuthFailureRef.current(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        setEvidenceLoading(false);
        setEvidenceError(
          currentSelection.kind === "check"
            ? "This pinned check revision is no longer available."
            : "This pinned external report is no longer available.",
        );
        if (probedMissingKeyRef.current !== activeSelectionKey) {
          probedMissingKeyRef.current = activeSelectionKey;
          setLocalRefresh((v) => v + 1);
        }
        return;
      }
      setEvidenceLoading(false);
      setEvidenceError(
        currentSelection.kind === "check"
          ? "Could not load pinned check evidence."
          : "Could not load pinned external report.",
      );
    });

    return () => controller.abort();
  }, [
    access,
    activeRedactionId,
    activeRedactionMissing,
    activeSelectionKey,
    activeTombstonedAt,
    activeWithdrawnAt,
    engagementId,
    evidenceRetry,
    hasDetail,
  ]);

  const refreshDetail = useCallback(() => setLocalRefresh((v) => v + 1), []);
  const retryEvidence = useCallback(() => {
    probedMissingKeyRef.current = undefined;
    setEvidenceRetry((v) => v + 1);
  }, []);

  const clearRevokeError = useCallback(() => setRevokeError(""), []);

  const confirmRevoke = useCallback(async (): Promise<boolean> => {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || activeRevokeRef.current !== null) return false;
    activeRevokeRef.current = signal;
    setRevokeBusy(true);
    setRevokeError("");
    try {
      const updated = await revokeAuditEngagement(
        engagementId,
        { workspaceId: access.workspaceId, memberId: access.memberId },
        withRequestTimeout(signal),
      );
      if (signal.aborted) return false;
      setRevokeOpen(false);
      setRevokeError("");
      setDetail((prev) => {
        if (!prev) return prev;
        const next = { ...prev, engagement: updated };
        setCachedEngagementDetail(access, next);
        return next;
      });
      onRevoked();
      return true;
    } catch (failure: unknown) {
      if (signal.aborted) return false;
      if (isAuthError(failure)) {
        setRevokeOpen(false);
        detailCache.clear();
        onAuthFailure(failure);
        return false;
      }
      setRevokeError("Could not revoke engagement access. Nothing was changed. Try again.");
      return false;
    } finally {
      if (activeRevokeRef.current === signal) {
        activeRevokeRef.current = null;
        setRevokeBusy(false);
      }
    }
  }, [access, engagementId, onAuthFailure, onRevoked]);

  return {
    detail,
    detailLoadedAt,
    detailLoading,
    detailError,
    detailStale,
    detailMissing,
    activeSelection,
    isInvalidItem,
    checkEvidence,
    reportEvidence,
    evidenceLoading,
    evidenceError,
    revokeOpen,
    setRevokeOpen,
    revokeBusy,
    revokeError,
    clearRevokeError,
    refreshDetail,
    retryEvidence,
    confirmRevoke,
  };
}
