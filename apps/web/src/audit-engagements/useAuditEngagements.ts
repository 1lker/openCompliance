import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, sameAccess } from "./helpers";
import { listAuditEngagements } from "./transport";
import type { AuditEngagement } from "./types";

/** Owns the engagements list lifecycle, cursor pagination, and access-scope clearing. */
export function useAuditEngagements({
  access,
  verifyingNavigation,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  verifyingNavigation: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [engagements, setEngagements] = useState<AuditEngagement[]>([]);
  const [nextAfter, setNextAfter] = useState<string | null>(null);
  const [loadedAt, setLoadedAt] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [stale, setStale] = useState(false);
  const [unavailableForRole, setUnavailableForRole] = useState(access.role === "tester");
  const [errorMessage, setErrorMessage] = useState("");
  const [attempt, setAttempt] = useState(0);

  const controllerRef = useRef<AbortController | null>(null);
  const hasLoadedRef = useRef(false);

  const clearListState = useCallback(() => {
    hasLoadedRef.current = false;
    setEngagements([]);
    setNextAfter(null);
    setLoadedAt(undefined);
    setLoadingMore(false);
    setStale(false);
    setErrorMessage("");
  }, []);

  const handleAuthFailure = useCallback(
    (error?: ApiError) => {
      clearListState();
      onAccessChange(error);
    },
    [clearListState, onAccessChange],
  );

  useEffect(() => {
    clearListState();
    setLoading(true);
    setUnavailableForRole(access.role === "tester");
  }, [access.memberId, access.role, access.workspaceId, clearListState]);

  useLayoutEffect(() => {
    if (!verifyingNavigation) return;
    controllerRef.current?.abort();
    // Operators can read every engagement in their workspace, including revoked ones.
    if (access.role === "operator") {
      setLoadingMore(false);
      return;
    }
    clearListState();
    setLoading(true);
  }, [access.role, clearListState, verifyingNavigation]);

  useEffect(() => {
    if (verifyingNavigation) return;
    if (access.role === "tester") {
      setLoading(false);
      setUnavailableForRole(true);
      return;
    }

    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(!hasLoadedRef.current);
    setErrorMessage("");
    setStale(false);
    setUnavailableForRole(false);

    void listAuditEngagements(
      undefined,
      AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (!sameAccess(page.access, access)) {
          handleAuthFailure();
          return;
        }
        hasLoadedRef.current = true;
        setEngagements(page.engagements);
        setNextAfter(page.nextAfter ?? null);
        setLoadedAt(new Date().toISOString());
        setLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          handleAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          clearListState();
          setLoading(false);
          setUnavailableForRole(true);
          return;
        }
        setLoading(false);
        if (hasLoadedRef.current) {
          setStale(true);
        } else {
          setErrorMessage("Could not load audit engagements.");
        }
      },
    );

    return () => controller.abort();
  }, [access, attempt, clearListState, handleAuthFailure, verifyingNavigation]);

  const reloadEngagements = useCallback(() => {
    setAttempt((value) => value + 1);
  }, []);

  const prependEngagement = useCallback((created: AuditEngagement) => {
    hasLoadedRef.current = true;
    setEngagements((prev) => [created, ...prev.filter((item) => item.id !== created.id)]);
  }, []);

  const removeStaleEngagement = useCallback((missingId: string) => {
    setEngagements((prev) => {
      if (!prev.some((item) => item.id === missingId)) return prev;
      setAttempt((value) => value + 1);
      return prev.filter((item) => item.id !== missingId);
    });
  }, []);

  const loadMoreEngagements = useCallback(async () => {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || !nextAfter || loadingMore) return;
    setLoadingMore(true);
    setErrorMessage("");
    try {
      const page = await listAuditEngagements(
        nextAfter,
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      if (!sameAccess(page.access, access)) {
        handleAuthFailure();
        return;
      }
      setEngagements((prev) => [
        ...prev,
        ...page.engagements.filter((item) => !prev.some((existing) => existing.id === item.id)),
      ]);
      setNextAfter(page.nextAfter ?? null);
      setLoadedAt(new Date().toISOString());
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        handleAuthFailure(failure);
        return;
      }
      setErrorMessage("Could not load additional engagements.");
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  }, [access, handleAuthFailure, loadingMore, nextAfter]);

  const knownReviewers = useMemo(() => {
    const unique = new Set<string>();
    for (const engagement of engagements) {
      if (engagement.reviewerMemberId !== access.memberId) {
        unique.add(engagement.reviewerMemberId);
      }
    }
    return [...unique];
  }, [access.memberId, engagements]);

  return {
    engagements,
    nextAfter,
    loadedAt,
    loading,
    loadingMore,
    stale,
    unavailableForRole,
    errorMessage,
    knownReviewers,
    reloadEngagements,
    prependEngagement,
    removeStaleEngagement,
    loadMoreEngagements,
    handleAuthFailure,
  };
}
