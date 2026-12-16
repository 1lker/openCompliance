import { translate } from "../i18n/auditEngagements";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { sameMemberScope } from "../shared/access";
import { isAuthError, isNotFoundError, type ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { getAuditEngagementFollowUp, listAuditEngagementFeedback } from "./transport";
import type { AuditFeedbackEvent, AuditFeedbackThread, FollowUpTurnState } from "./types";

/** Owns the engagement feedback ledger pagination and refresh lifecycle. */
export function useEngagementFeedbackLedger({
  access,
  engagementId,
  enabled,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  enabled: boolean;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [entries, setEntries] = useState<AuditFeedbackEvent[]>([]);
  const [followUpStates, setFollowUpStates] = useState<Record<string, FollowUpTurnState>>({});
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState("");
  const [refreshNonce, setRefreshNonce] = useState(0);

  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setEntries([]);
    setFollowUpStates({});
    setNextBefore(null);
    setLoading(true);
    setError("");
  }, [access.memberId, access.role, access.workspaceId, engagementId]);

  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(true);
    setError("");

    void listAuditEngagementFeedback(
      engagementId,
      undefined,
      withRequestTimeout(controller.signal),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (!sameMemberScope(page.access, access)) {
          onAuthFailure();
          return;
        }
        setEntries(page.entries);
        setFollowUpStates(page.followUpStates ?? {});
        setNextBefore(page.nextBefore ?? null);
        setLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          setLoading(false);
          onEngagementMissing();
          return;
        }
        setLoading(false);
        setError(translate("couldNotLoadReviewerFeedback"));
      },
    );

    return () => controller.abort();
  }, [access, enabled, engagementId, onAuthFailure, onEngagementMissing, refreshNonce]);

  const refreshLedger = useCallback(() => setRefreshNonce((value) => value + 1), []);

  const loadOlderFeedback = useCallback(async () => {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || !nextBefore || loadingMore) return;
    setLoadingMore(true);
    setError("");
    try {
      const page = await listAuditEngagementFeedback(
        engagementId,
        nextBefore,
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      if (!sameMemberScope(page.access, access)) {
        onAuthFailure();
        return;
      }
      setEntries((prev) => [
        ...prev,
        ...page.entries.filter((entry) => !prev.some((existing) => existing.id === entry.id)),
      ]);
      if (page.followUpStates) {
        setFollowUpStates((prev) => ({ ...prev, ...page.followUpStates }));
      }
      setNextBefore(page.nextBefore ?? null);
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      setError(translate("couldNotLoadOlderFeedbackEntries"));
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  }, [access, engagementId, loadingMore, nextBefore, onAuthFailure, onEngagementMissing]);

  return {
    entries,
    followUpStates,
    nextBefore,
    loading,
    loadingMore,
    error,
    refreshNonce,
    refreshLedger,
    loadOlderFeedback,
  };
}

/** Owns a single follow-up thread fetch, cursor pagination, and resolution state sync. */
export function useFollowUpThread({
  access,
  engagementId,
  followUpId,
  refreshNonce,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  followUpId: string;
  refreshNonce: number;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [thread, setThread] = useState<AuditFeedbackThread>();
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [notFound, setNotFound] = useState(false);
  const [error, setError] = useState("");
  const [localRefresh, setLocalRefresh] = useState(0);
  const [replyRetired, setReplyRetired] = useState(false);
  const [resolveRetired, setResolveRetired] = useState(false);

  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setThread(undefined);
    setLoading(true);
    setNotFound(false);
    setError("");
    setReplyRetired(false);
    setResolveRetired(false);
  }, [engagementId, followUpId]);

  useEffect(() => {
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(true);
    setError("");
    setNotFound(false);

    void getAuditEngagementFollowUp(
      engagementId,
      followUpId,
      undefined,
      withRequestTimeout(controller.signal),
    ).then(
      (nextThread) => {
        if (controller.signal.aborted) return;
        if (!sameMemberScope(nextThread.access, access)) {
          onAuthFailure();
          return;
        }
        setThread(nextThread);
        setLoading(false);
        setReplyRetired(nextThread.resolved);
        setResolveRetired(nextThread.resolved);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          setLoading(false);
          setNotFound(true);
          return;
        }
        setLoading(false);
        setError(translate("couldNotLoadFollowUpThread"));
      },
    );

    return () => controller.abort();
  }, [access, engagementId, followUpId, localRefresh, onAuthFailure, refreshNonce]);

  const refreshThread = useCallback(() => setLocalRefresh((value) => value + 1), []);

  const markResolvedLocally = useCallback(() => {
    setReplyRetired(true);
    setResolveRetired(true);
    setThread((prev) => (prev ? { ...prev, resolved: true, turnState: "resolved" } : prev));
  }, []);

  const loadOlderReplies = useCallback(async () => {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || !thread?.nextBefore || loadingMore) return;
    setLoadingMore(true);
    setError("");
    try {
      const page = await getAuditEngagementFollowUp(
        engagementId,
        followUpId,
        thread.nextBefore,
        withRequestTimeout(signal),
      );
      if (signal.aborted) return;
      if (!sameMemberScope(page.access, access)) {
        onAuthFailure();
        return;
      }
      setThread((prev) =>
        prev
          ? {
              ...page,
              entries: [
                ...prev.entries,
                ...page.entries.filter((entry) => !prev.entries.some((existing) => existing.id === entry.id)),
              ],
            }
          : page,
      );
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      setError(translate("couldNotLoadOlderThreadReplies"));
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  }, [access, engagementId, followUpId, loadingMore, onAuthFailure, onEngagementMissing, thread?.nextBefore]);

  return {
    signal: controllerRef.current?.signal,
    thread,
    loading,
    loadingMore,
    notFound,
    error,
    replyRetired,
    setReplyRetired,
    resolveRetired,
    setResolveRetired,
    refreshThread,
    markResolvedLocally,
    loadOlderReplies,
  };
}
