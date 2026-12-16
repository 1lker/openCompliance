import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useRef, useState } from "react";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { loadReviewedEvidenceRevision } from "./transport";
import type {
  ConfirmedReview404,
  ReviewedEvidenceReceipt,
  ReviewNotFoundScope,
  SnapshotState,
} from "./types";

export function useReviewSnapshots({
  checkId,
  scopeToken,
  confirmed404,
  revalidateSession,
  triggerScopeRecheck,
}: {
  checkId: string;
  scopeToken?: string;
  confirmed404?: ConfirmedReview404;
  revalidateSession: (fallbackError?: ApiError, callerSignal?: AbortSignal) => Promise<boolean>;
  triggerScopeRecheck: (scope: ReviewNotFoundScope) => void;
}) {
  const { t } = useTranslation("audit-review");
  const initialSnapshot = (): SnapshotState | undefined =>
    confirmed404?.kind === "snapshot"
      ? {
          kind: "error",
          digest: confirmed404.digest,
          message: t("thisHistoricalEvidenceSnapshotIsNotRetainedFor"),
        }
      : undefined;
  const effectiveToken = scopeToken ?? checkId;
  const [activeToken, setActiveToken] = useState(effectiveToken);
  const [snapshot, setSnapshot] = useState<SnapshotState | undefined>(initialSnapshot);
  const [loadedReceipts, setLoadedReceipts] = useState<Record<string, ReviewedEvidenceReceipt>>({});

  const lastSnapshotTriggerRef = useRef<HTMLButtonElement | null>(null);
  const receiptCacheRef = useRef<Map<string, ReviewedEvidenceReceipt>>(new Map());
  const snapshotAbortRef = useRef<AbortController | undefined>(undefined);

  if (activeToken !== effectiveToken) {
    setActiveToken(effectiveToken);
    setSnapshot(initialSnapshot());
    setLoadedReceipts({});
  }

  useEffect(() => {
    receiptCacheRef.current.clear();
    lastSnapshotTriggerRef.current = null;
    return () => snapshotAbortRef.current?.abort();
  }, [effectiveToken]);

  const clearActiveSnapshot = useCallback(() => {
    snapshotAbortRef.current?.abort();
    setSnapshot(undefined);
  }, []);

  const clearAllSnapshots = useCallback(() => {
    snapshotAbortRef.current?.abort();
    setSnapshot(undefined);
    receiptCacheRef.current.clear();
    setLoadedReceipts({});
  }, []);

  const fetchSnapshot = useCallback(async (digest: string, recheck = false) => {
    snapshotAbortRef.current?.abort();
    if (recheck) {
      receiptCacheRef.current.delete(digest);
      setLoadedReceipts((current) => {
        const remaining = { ...current };
        delete remaining[digest];
        return remaining;
      });
    }
    const cached = receiptCacheRef.current.get(digest);
    if (cached) {
      setLoadedReceipts((current) => (current[digest] === cached ? current : { ...current, [digest]: cached }));
      setSnapshot({ kind: "ready", receipt: cached });
      return;
    }
    const controller = new AbortController();
    snapshotAbortRef.current = controller;
    setSnapshot({ kind: "loading", digest });
    try {
      const receipt = await loadReviewedEvidenceRevision(
        checkId,
        digest,
        withRequestTimeout(controller.signal),
      );
      if (controller.signal.aborted) return;
      receiptCacheRef.current.set(digest, receipt);
      setLoadedReceipts((current) => ({ ...current, [digest]: receipt }));
      setSnapshot({ kind: "ready", receipt });
    } catch (error) {
      if (controller.signal.aborted) return;
      if (isAuthError(error)) {
        const redirected = await revalidateSession(error, controller.signal);
        if (redirected || controller.signal.aborted) return;
      }
      if (isNotFoundError(error)) {
        triggerScopeRecheck({ kind: "snapshot", digest });
        return;
      }
      setSnapshot({
        kind: "error",
        digest,
        message: auditText("theArchivedEvidenceSnapshotCouldNotBeRetrieved"),
      });
    } finally {
      if (snapshotAbortRef.current === controller) snapshotAbortRef.current = undefined;
    }
  }, [checkId, revalidateSession, triggerScopeRecheck]);

  const inspectedDigest =
    snapshot?.kind === "ready" ? snapshot.receipt.evidenceRevisionDigest : snapshot?.digest;

  const toggleSnapshot = useCallback((digest: string, trigger: HTMLButtonElement | null) => {
    if (inspectedDigest === digest) {
      snapshotAbortRef.current?.abort();
      setSnapshot(undefined);
      window.requestAnimationFrame(() => (trigger ?? lastSnapshotTriggerRef.current)?.focus());
      return;
    }
    lastSnapshotTriggerRef.current = trigger;
    void fetchSnapshot(digest);
  }, [fetchSnapshot, inspectedDigest]);

  const closeSnapshot = useCallback(() => {
    snapshotAbortRef.current?.abort();
    setSnapshot(undefined);
    window.requestAnimationFrame(() => lastSnapshotTriggerRef.current?.focus());
  }, []);

  return {
    snapshot,
    loadedReceipts,
    inspectedDigest,
    clearActiveSnapshot,
    clearAllSnapshots,
    toggleSnapshot,
    closeSnapshot,
    retrySnapshot: (digest: string, recheck = false) => void fetchSnapshot(digest, recheck),
  };
}
