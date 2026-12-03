import { useCallback, useEffect, useRef, useState } from "react";
import { loadReviewedEvidenceRevision } from "./transport";
import {
  ReviewApiError,
  type ConfirmedReview404,
  type ReviewedEvidenceReceipt,
  type ReviewNotFoundScope,
  type SnapshotState,
} from "./types";

export function useReviewSnapshots({
  checkId,
  confirmed404,
  revalidateSession,
  triggerScopeRecheck,
}: {
  checkId: string;
  confirmed404?: ConfirmedReview404;
  revalidateSession: (fallbackError?: ReviewApiError, callerSignal?: AbortSignal) => Promise<boolean>;
  triggerScopeRecheck: (scope: ReviewNotFoundScope) => void;
}) {
  const [snapshot, setSnapshot] = useState<SnapshotState | undefined>(() =>
    confirmed404?.kind === "snapshot"
      ? {
          kind: "error",
          digest: confirmed404.digest,
          message: "This historical evidence snapshot is not retained for the selected revision.",
        }
      : undefined,
  );
  const [loadedReceipts, setLoadedReceipts] = useState<Record<string, ReviewedEvidenceReceipt>>({});

  const lastSnapshotTriggerRef = useRef<HTMLButtonElement | null>(null);
  const receiptCacheRef = useRef<Map<string, ReviewedEvidenceReceipt>>(new Map());
  const snapshotAbortRef = useRef<AbortController | undefined>(undefined);

  useEffect(() => () => snapshotAbortRef.current?.abort(), []);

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
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (controller.signal.aborted) return;
      receiptCacheRef.current.set(digest, receipt);
      setLoadedReceipts((current) => ({ ...current, [digest]: receipt }));
      setSnapshot({ kind: "ready", receipt });
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof ReviewApiError && (error.status === 401 || error.status === 403)) {
        const redirected = await revalidateSession(error, controller.signal);
        if (redirected || controller.signal.aborted) return;
      }
      if (error instanceof ReviewApiError && error.status === 404) {
        triggerScopeRecheck({ kind: "snapshot", digest });
        return;
      }
      setSnapshot({
        kind: "error",
        digest,
        message: "The archived evidence snapshot could not be retrieved or verified.",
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
