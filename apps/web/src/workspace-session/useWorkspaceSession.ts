import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, loadChecks, type WorkspaceAccess } from "../api";
import { useWorkspaceSignOut } from "../EvidenceAccess";
import {
  accessFailure,
  isRoleRestricted,
  resolveConfirmedReview404,
  sameAccess,
  selectWorkspaceChecks,
} from "./selectors";
import { monitorSession } from "./sessionMonitor";
import type { PendingSessionDenial, WorkspaceState, WorkspaceView } from "./types";
import { useReviewScopeState } from "./useReviewScopeState";
import { useSessionViewAccess } from "./useSessionViewAccess";
import { useWorkspaceNavigation } from "./useWorkspaceNavigation";

export function useWorkspaceSession() {
  const [state, setState] = useState<WorkspaceState>({ kind: "loading" });
  const [access, setAccess] = useState<WorkspaceAccess>();
  const [sessionResolved, setSessionResolved] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [verifiedNavRevision, setVerifiedNavRevision] = useState(0);
  const [sessionGateActive, setSessionGateActive] = useState(false);

  const accessRef = useRef(access);
  accessRef.current = access;
  const sessionGateActiveRef = useRef(false);
  const scopeRevision = useRef(0);
  const authClock = useRef(0);
  const latestStartedChecksSeqRef = useRef(0);
  const inFlightChecksSeq = useRef(0);
  const inFlightChecksControllerRef = useRef<AbortController | undefined>(undefined);
  const confirmedChecksSeq = useRef(0);
  const latestSession200SeqRef = useRef(0);
  const minGateChecksSeqRef = useRef(0);
  const pendingSessionDenialRef = useRef<PendingSessionDenial | undefined>(undefined);
  const verifiedNavRevisionRef = useRef(verifiedNavRevision);
  verifiedNavRevisionRef.current = verifiedNavRevision;

  const updateSessionGate = useCallback((active: boolean) => {
    sessionGateActiveRef.current = active;
    setSessionGateActive(active);
  }, []);

  const hasProtectedScope = access !== undefined
    || (state.kind === "ready" && state.evidence.access != null);

  const handleCrossBoundaryProtectedNav = useCallback(() => {
    setState((current) => current.kind === "loading" ? current : { kind: "loading" });
  }, []);

  const handleUnauthenticatedViewChange = useCallback(() => {
    setState((current) =>
      current.kind === "denied" || current.kind === "error" ? { kind: "loading" } : current,
    );
  }, []);

  const {
    search,
    view,
    checkView,
    sessionView,
    protectedView,
    navRevision,
    navRevisionRef,
    bumpNavRevision,
    restoreSelectionFocus,
    clearSelectionFocus,
    navigate,
    onNavigateSearch,
    selectCheck,
  } = useWorkspaceNavigation(
    hasProtectedScope,
    handleCrossBoundaryProtectedNav,
    handleUnauthenticatedViewChange,
  );

  const {
    reviewedByCheckId,
    verifiedReview404,
    clearReviewedCheckMap,
    clearReviewScope,
    syncReviewedEvidence,
    handleReviewNotFound,
  } = useReviewScopeState(access, bumpNavRevision);

  const verifyingNavigation = protectedView && (
    (checkView && state.kind === "ready" && hasProtectedScope)
    || (sessionView && state.kind === "session_ready" && access !== undefined)
  ) && verifiedNavRevision !== navRevision;
  const hideProtectedContent = (checkView && verifyingNavigation)
    || (checkView && state.kind === "ready" && hasProtectedScope && sessionGateActive);

  const resetScopeWatermarks = useCallback(() => {
    scopeRevision.current += 1;
    inFlightChecksControllerRef.current?.abort();
    inFlightChecksControllerRef.current = undefined;
    inFlightChecksSeq.current = 0;
    latestStartedChecksSeqRef.current = authClock.current;
    confirmedChecksSeq.current = 0;
    latestSession200SeqRef.current = 0;
    minGateChecksSeqRef.current = authClock.current + 1;
    pendingSessionDenialRef.current = undefined;
    updateSessionGate(false);
  }, [updateSessionGate]);

  const discardScope = useCallback((nextState: WorkspaceState) => {
    resetScopeWatermarks();
    clearReviewScope();
    setAccess(undefined);
    setSessionResolved(true);
    setVerifiedNavRevision(navRevisionRef.current);
    setState(nextState);
  }, [clearReviewScope, navRevisionRef, resetScopeWatermarks]);

  const refresh = useCallback(() => {
    setState((current) =>
      current.kind === "ready" || current.kind === "session_ready" ? current : { kind: "loading" },
    );
    setAttempt((value) => value + 1);
  }, []);

  const endSession = useCallback(() => discardScope({ kind: "sign_in" }), [discardScope]);
  const sessionKey = access
    ? JSON.stringify([access.workspaceId, access.memberId, access.role])
    : undefined;
  const signOutState = useWorkspaceSignOut(endSession, sessionKey);

  const onFailure = useCallback((error: unknown) => {
    const failure = accessFailure(error);
    if (failure.kind === "sign_in" || failure.kind === "denied") {
      discardScope(failure);
    } else {
      setSessionResolved(true);
      setState((current) =>
        current.kind === "ready" || current.kind === "session_ready"
          ? { ...current, stale: true }
          : failure,
      );
    }
  }, [discardScope]);

  const onAccessChange = useCallback((error?: ApiError) => {
    if (error) onFailure(error);
    else {
      discardScope({ kind: "loading" });
      setAttempt((value) => value + 1);
    }
  }, [discardScope, onFailure]);

  useEffect(() => {
    if (!checkView) {
      if (pendingSessionDenialRef.current) {
        const pending = pendingSessionDenialRef.current;
        pendingSessionDenialRef.current = undefined;
        updateSessionGate(false);
        pending.apply();
      } else if (sessionGateActiveRef.current) {
        updateSessionGate(false);
        clearReviewScope();
        setState((current) => current.kind === "ready" ? { kind: "loading" } : current);
      }
      return;
    }
    const controller = new AbortController();
    const revision = scopeRevision.current;
    const startedNav = navRevision;
    const requestSeq = ++authClock.current;
    latestStartedChecksSeqRef.current = requestSeq;
    inFlightChecksSeq.current = requestSeq;
    inFlightChecksControllerRef.current = controller;
    const active = () => !controller.signal.aborted && revision === scopeRevision.current;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);

    void loadChecks(signal).then(
      (evidence) => {
        if (inFlightChecksSeq.current === requestSeq) {
          inFlightChecksSeq.current = 0;
          inFlightChecksControllerRef.current = undefined;
        }
        if (
          !active()
          || requestSeq < minGateChecksSeqRef.current
          || requestSeq < latestStartedChecksSeqRef.current
        ) {
          return;
        }
        if (evidence.access != null) {
          confirmedChecksSeq.current = Math.max(confirmedChecksSeq.current, requestSeq);
          pendingSessionDenialRef.current = undefined;
          updateSessionGate(false);
        } else if (pendingSessionDenialRef.current) {
          const pending = pendingSessionDenialRef.current;
          pendingSessionDenialRef.current = undefined;
          updateSessionGate(false);
          pending.apply();
          return;
        } else if (sessionGateActiveRef.current) {
          updateSessionGate(false);
        }
        clearReviewedCheckMap();
        setAccess((current) =>
          current && evidence.access && sameAccess(current, evidence.access)
            ? current
            : evidence.access ?? undefined,
        );
        setSessionResolved(true);
        setVerifiedNavRevision((current) => Math.max(current, startedNav));
        setState({ kind: "ready", evidence, loadedAt: new Date().toISOString() });
      },
      (error: unknown) => {
        if (inFlightChecksSeq.current === requestSeq) {
          inFlightChecksSeq.current = 0;
          inFlightChecksControllerRef.current = undefined;
        }
        if (
          !active()
          || requestSeq < minGateChecksSeqRef.current
          || requestSeq < latestStartedChecksSeqRef.current
        ) {
          return;
        }
        const failure = accessFailure(error);
        if (failure.kind === "sign_in" || failure.kind === "denied") {
          discardScope(failure);
        } else if (pendingSessionDenialRef.current) {
          const pending = pendingSessionDenialRef.current;
          pendingSessionDenialRef.current = undefined;
          updateSessionGate(false);
          pending.apply();
        } else if (sessionGateActiveRef.current) {
          updateSessionGate(false);
          clearReviewScope();
          setSessionResolved(true);
          setState(failure);
        } else {
          setSessionResolved(true);
          setState((current) =>
            current.kind === "ready" && verifiedNavRevisionRef.current >= startedNav
              ? { ...current, stale: true }
              : failure,
          );
        }
      },
    );

    return () => {
      controller.abort();
      if (inFlightChecksSeq.current === requestSeq) {
        inFlightChecksSeq.current = 0;
        inFlightChecksControllerRef.current = undefined;
      }
    };
  }, [checkView, attempt, navRevision, clearReviewScope, clearReviewedCheckMap, discardScope, updateSessionGate]);

  useSessionViewAccess({
    sessionView,
    attempt,
    navRevision,
    scopeRevision,
    authClock,
    latestSession200SeqRef,
    accessRef,
    verifiedNavRevisionRef,
    discardScope,
    setAccess,
    setSessionResolved,
    setVerifiedNavRevision,
    setState,
  });

  useEffect(() => {
    if (protectedView && !access) return;
    const revision = scopeRevision.current;
    const supersedePreSessionChecks = () => {
      minGateChecksSeqRef.current = Math.max(
        minGateChecksSeqRef.current,
        latestSession200SeqRef.current + 1,
      );
      if (inFlightChecksSeq.current < minGateChecksSeqRef.current) {
        inFlightChecksControllerRef.current?.abort();
        inFlightChecksControllerRef.current = undefined;
        inFlightChecksSeq.current = 0;
        setAttempt((value) => value + 1);
      }
    };

    return monitorSession(
      () => ++authClock.current,
      (activeSeq) => activeSeq < confirmedChecksSeq.current || activeSeq < inFlightChecksSeq.current,
      (next, sessionSeq) => {
        if (revision !== scopeRevision.current || sessionSeq < confirmedChecksSeq.current) return;
        if (access && sameAccess(access, next)) {
          latestSession200SeqRef.current = Math.max(latestSession200SeqRef.current, sessionSeq);
          setSessionResolved(true);
          if (pendingSessionDenialRef.current && pendingSessionDenialRef.current.seq < sessionSeq) {
            pendingSessionDenialRef.current = undefined;
          }
          if (sessionGateActiveRef.current) supersedePreSessionChecks();
          return;
        }
        const applySwitch = () => {
          resetScopeWatermarks();
          clearReviewScope();
          setAccess(next);
          setSessionResolved(true);
          setState({ kind: "loading" });
          setAttempt((value) => value + 1);
        };
        if (inFlightChecksSeq.current > sessionSeq) {
          if (!pendingSessionDenialRef.current || sessionSeq >= pendingSessionDenialRef.current.seq) {
            pendingSessionDenialRef.current = { seq: sessionSeq, apply: applySwitch };
          }
          updateSessionGate(true);
          return;
        }
        applySwitch();
      },
      (error, sessionSeq) => {
        if (revision !== scopeRevision.current || sessionSeq < confirmedChecksSeq.current) return;
        if (!protectedView && !access) {
          setSessionResolved(true);
          return;
        }
        if (error instanceof ApiError && (error.status === 401 || error.status === 403 || error.status === 404)) {
          if (sessionSeq < latestSession200SeqRef.current) {
            if (confirmedChecksSeq.current <= latestSession200SeqRef.current) {
              updateSessionGate(true);
              supersedePreSessionChecks();
            }
            return;
          }
          const applyDenial = error.status === 404
            ? () => {
              discardScope({ kind: "loading" });
              setAttempt((value) => value + 1);
            }
            : () => discardScope(accessFailure(error));
          if (inFlightChecksSeq.current > sessionSeq) {
            if (!pendingSessionDenialRef.current || sessionSeq >= pendingSessionDenialRef.current.seq) {
              pendingSessionDenialRef.current = { seq: sessionSeq, apply: applyDenial };
            }
            updateSessionGate(true);
            return;
          }
          applyDenial();
          return;
        }
        if (inFlightChecksSeq.current <= sessionSeq && sessionSeq >= latestSession200SeqRef.current) {
          onFailure(error);
        }
      },
      !protectedView,
    );
  }, [protectedView, access, clearReviewScope, discardScope, onFailure, resetScopeWatermarks, updateSessionGate]);

  const needsTesterHomeRedirect = access?.role === "tester" && search === "";
  useEffect(() => {
    if (needsTesterHomeRedirect) {
      onNavigateSearch("?view=findings", { replace: true });
    }
  }, [needsTesterHomeRedirect, onNavigateSearch]);

  const { checks, requestedId, requested, selected } = selectWorkspaceChecks(
    state,
    reviewedByCheckId,
    view,
    search,
  );
  const confirmedReview404 = resolveConfirmedReview404(
    verifiedReview404,
    access,
    selected,
    navRevision,
  );

  useEffect(() => {
    if (
      restoreSelectionFocus
      && !verifyingNavigation
      && !hideProtectedContent
      && state.kind !== "loading"
      && (view !== "evidence" || !selected)
    ) {
      clearSelectionFocus();
    }
  }, [clearSelectionFocus, restoreSelectionFocus, verifyingNavigation, hideProtectedContent, state.kind, view, selected]);

  const shellView: WorkspaceView = needsTesterHomeRedirect ? "findings" : view;
  const roleRestricted = isRoleRestricted(access, view);

  return {
    search,
    view,
    shellView,
    checkView,
    protectedView,
    roleRestricted,
    needsTesterHomeRedirect,
    state,
    access,
    sessionResolved,
    sessionKey,
    signOutState,
    verifyingNavigation,
    hideProtectedContent,
    checks,
    requestedId,
    requested,
    selected,
    confirmedReview404,
    restoreSelectionFocus,
    clearSelectionFocus,
    refresh,
    endSession,
    navigate,
    onNavigateSearch,
    selectCheck,
    syncReviewedEvidence,
    handleReviewNotFound,
    onAccessChange,
  };
}
