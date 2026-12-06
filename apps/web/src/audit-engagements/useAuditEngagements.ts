import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { isAuthError, isNotFoundError, sameAccess } from "./helpers";
import { listAuditEngagements } from "./transport";
import type { AuditEngagement } from "./types";

/** Owns the engagements list lifecycle, cursor-paged navigation, and access-scope clearing. */
export function useAuditEngagements({
  access,
  verifyingNavigation,
  enabled = true,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  verifyingNavigation: boolean;
  enabled?: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [engagements, setEngagements] = useState<AuditEngagement[]>([]);
  const [cursors, setCursors] = useState<string[]>([]);
  const [nextAfter, setNextAfter] = useState<string | null>(null);
  const [loadedAt, setLoadedAt] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [loadingPage, setLoadingPage] = useState(false);
  const [stale, setStale] = useState(false);
  const [unavailableForRole, setUnavailableForRole] = useState(access.role === "tester");
  const [errorMessage, setErrorMessage] = useState("");
  const [attempt, setAttempt] = useState(0);

  const controllerRef = useRef<AbortController | null>(null);
  const hasLoadedRef = useRef(false);

  const clearListState = useCallback(() => {
    hasLoadedRef.current = false;
    setEngagements([]);
    setCursors([]);
    setNextAfter(null);
    setLoadedAt(undefined);
    setLoadingPage(false);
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
      setLoadingPage(false);
      return;
    }
    clearListState();
    setLoading(true);
  }, [access.role, clearListState, verifyingNavigation]);

  const after = cursors.at(-1);

  useEffect(() => {
    if (!enabled || verifyingNavigation) return;
    if (access.role === "tester") {
      setLoading(false);
      setLoadingPage(false);
      setUnavailableForRole(true);
      return;
    }

    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(!hasLoadedRef.current);
    setLoadingPage(hasLoadedRef.current);
    setErrorMessage("");
    setStale(false);
    setUnavailableForRole(false);

    void listAuditEngagements(
      after,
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
        setLoadingPage(false);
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
        setLoadingPage(false);
        if (hasLoadedRef.current) {
          setStale(true);
        } else {
          setErrorMessage("Could not load audit engagements.");
        }
      },
    );

    return () => controller.abort();
  }, [access, after, attempt, clearListState, enabled, handleAuthFailure, verifyingNavigation]);

  const reloadEngagements = useCallback(() => {
    setAttempt((value) => value + 1);
  }, []);

  const prependEngagement = useCallback((created: AuditEngagement) => {
    hasLoadedRef.current = true;
    setCursors([]);
    setEngagements((prev) => [created, ...prev.filter((item) => item.id !== created.id)]);
  }, []);

  const removeStaleEngagement = useCallback((missingId: string) => {
    setEngagements((prev) => {
      if (!prev.some((item) => item.id === missingId)) return prev;
      setAttempt((value) => value + 1);
      return prev.filter((item) => item.id !== missingId);
    });
  }, []);

  const page = cursors.length + 1;
  const hasMore = nextAfter !== null;

  const goToPage = useCallback((target: number) => {
    if (loadingPage) return;
    if (target > cursors.length + 1 && nextAfter) {
      setCursors((prev) => [...prev, nextAfter]);
    } else if (target < cursors.length + 1) {
      setCursors((prev) => prev.slice(0, Math.max(0, target - 1)));
    }
  }, [cursors.length, loadingPage, nextAfter]);

  return {
    engagements,
    page,
    hasMore,
    loadedAt,
    loading,
    loadingPage,
    stale,
    unavailableForRole,
    errorMessage,
    reloadEngagements,
    prependEngagement,
    removeStaleEngagement,
    goToPage,
    handleAuthFailure,
  };
}
