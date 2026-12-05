import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, loadSession, type WorkspaceAccess } from "../api";
import { useWorkspaceSignOut } from "../EvidenceAccess";
import { isEvidenceDocumentsRoute } from "../evidence-documents/route";
import { isFocusedExceptionRoute } from "../evidence/exceptionRoute";
import { withoutPageCursor } from "../evidence/route";
import {
  accessFailure,
  hasProtectedStateScope,
  isCheckView,
  isDataViewReady,
  isProtectedView,
  isReadyWorkspaceState,
  isRouteRestricted,
  isSessionView,
  resolveConfirmedReview404,
  selectWorkspaceChecks,
} from "./selectors";
import type { PendingSessionDenial, WorkspaceState, WorkspaceView } from "./types";
import { useDataViewLifecycle } from "./useDataViewLifecycle";
import { useReviewScopeState } from "./useReviewScopeState";
import { useSignInLanding } from "./useSignInLanding";
import { useSessionViewAccess } from "./useSessionViewAccess";
import { useWorkspaceNavigation } from "./useWorkspaceNavigation";

/** Connector views a participant may open by address: each answers View unavailable instead of falling back to their own views. */
const participantRestrictedViews = ["google-workspace", "slack", "aws", "okta"] as const;
export type ParticipantRestrictedView = (typeof participantRestrictedViews)[number];

export function isParticipantRestrictedView(view: string): view is ParticipantRestrictedView {
  return (participantRestrictedViews as readonly string[]).includes(view);
}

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
  const latestStartedDataSeqRef = useRef(0);
  const inFlightDataSeq = useRef(0);
  const inFlightDataControllerRef = useRef<AbortController | undefined>(undefined);
  const confirmedDataSeq = useRef(0);
  const latestSession200SeqRef = useRef(0);
  const minGateDataSeqRef = useRef(0);
  const pendingSessionDenialRef = useRef<PendingSessionDenial | undefined>(undefined);
  const verifiedNavRevisionRef = useRef(verifiedNavRevision);
  verifiedNavRevisionRef.current = verifiedNavRevision;

  const updateSessionGate = useCallback((active: boolean) => {
    sessionGateActiveRef.current = active;
    setSessionGateActive(active);
  }, []);

  const hasProtectedScope = hasProtectedStateScope(access, state);

  const handleCrossBoundaryProtectedNav = useCallback(() => {
    setState((current) => current.kind === "loading" ? current : { kind: "loading" });
  }, []);

  const handleUnauthenticatedViewChange = useCallback(() => {
    setState((current) =>
      current.kind === "denied"
      || current.kind === "error"
      || current.kind === "overview_ready"
      || current.kind === "ready"
        ? { kind: "loading" }
        : current,
    );
  }, []);

  const {
    search,
    view: requestedView,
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
  const participant = access?.role === "participant";
  const participantConnectorRestricted = participant && isParticipantRestrictedView(requestedView);
  const view = participant && !participantConnectorRestricted
    ? (requestedView === "my-work" ? "my-work" : "assigned-policies")
    : requestedView;
  const focusedException = view === "evidence" && isFocusedExceptionRoute(search);
  const evidenceDocuments = view === "evidence" && isEvidenceDocumentsRoute(search);
  const evidenceSessionRoute = focusedException || evidenceDocuments;
  const checkView = isCheckView(view) && !evidenceSessionRoute;
  const sessionView = isSessionView(view) || evidenceSessionRoute;
  const protectedView = isProtectedView(view);

  const {
    reviewedByCheckId,
    verifiedReview404,
    clearReviewedCheckMap,
    clearReviewScope,
    syncReviewedEvidence,
    handleReviewNotFound,
  } = useReviewScopeState(access, bumpNavRevision);

  const dataViewReady = isDataViewReady(view, state);
  const verifyingNavigation = protectedView && (
    (checkView && dataViewReady && hasProtectedScope && verifiedNavRevision !== navRevision)
    || (sessionView && state.kind === "session_ready" && access !== undefined && verifiedNavRevision !== navRevision)
  );
  const hasReadyDataForAnotherView = protectedView && isReadyWorkspaceState(state)
    && (checkView ? !dataViewReady : state.kind !== "session_ready");
  const hideProtectedContent = hasReadyDataForAnotherView || (checkView && (
    verifyingNavigation || (dataViewReady && hasProtectedScope && sessionGateActive)
  ));

  const resetScopeWatermarks = useCallback(() => {
    scopeRevision.current += 1;
    inFlightDataControllerRef.current?.abort();
    inFlightDataControllerRef.current = undefined;
    inFlightDataSeq.current = 0;
    latestStartedDataSeqRef.current = authClock.current;
    confirmedDataSeq.current = 0;
    latestSession200SeqRef.current = 0;
    minGateDataSeqRef.current = authClock.current + 1;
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
    setState((current) => isReadyWorkspaceState(current) ? current : { kind: "loading" });
    setAttempt((value) => value + 1);
  }, []);

  const endSession = useCallback(() => discardScope({ kind: "sign_in" }), [discardScope]);
  const sessionKey = access
    ? JSON.stringify([access.workspaceId, access.memberId, access.role])
    : undefined;
  const signOutState = useWorkspaceSignOut(endSession, sessionKey);

  const onFailure = useCallback((error: unknown) => {
    const failure = accessFailure(error);
    // A reviewer refused mid-use may have had their audit access end: the session answer says why.
    if (failure.kind === "sign_in" && accessRef.current?.role === "reviewer") void loadSession().catch(() => undefined);
    if (failure.kind === "sign_in" || failure.kind === "denied") {
      discardScope(failure);
    } else {
      setSessionResolved(true);
      setState((current) =>
        isReadyWorkspaceState(current) ? { ...current, stale: true } : failure,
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

  const searchRef = useRef(search);
  searchRef.current = search;

  const { signedIn, land: landAfterSignIn, consumeLanding } = useSignInLanding({
    access,
    searchRef,
    onNavigateSearch,
    refresh,
  });
  const dropInvalidEvidenceCursor = useCallback(
    () => onNavigateSearch(withoutPageCursor(searchRef.current), { replace: true }),
    [onNavigateSearch],
  );

  useDataViewLifecycle({
    view,
    evidenceSearch: view === "evidence" ? search : "",
    checkView,
    protectedView,
    attempt,
    navRevision,
    access,
    accessRef,
    scopeRevision,
    authClock,
    latestStartedDataSeqRef,
    inFlightDataSeq,
    inFlightDataControllerRef,
    confirmedDataSeq,
    latestSession200SeqRef,
    minGateDataSeqRef,
    pendingSessionDenialRef,
    sessionGateActiveRef,
    verifiedNavRevisionRef,
    updateSessionGate,
    resetScopeWatermarks,
    clearReviewedCheckMap,
    clearReviewScope,
    discardScope,
    onFailure,
    onInvalidEvidenceCursor: dropInvalidEvidenceCursor,
    landAfterSignIn,
    setAccess,
    setSessionResolved,
    setVerifiedNavRevision,
    setState,
    setAttempt,
  });

  useSessionViewAccess({
    sessionView,
    attempt,
    navRevision,
    scopeRevision,
    authClock,
    latestSession200SeqRef,
    accessRef,
    verifiedNavRevisionRef,
    consumeLanding,
    discardScope,
    setAccess,
    setSessionResolved,
    setVerifiedNavRevision,
    setState,
  });

  const needsTesterHomeRedirect = access?.role === "tester" && search === "";
  useEffect(() => {
    if (needsTesterHomeRedirect) {
      onNavigateSearch("?view=findings", { replace: true });
    }
  }, [needsTesterHomeRedirect, onNavigateSearch]);

  useEffect(() => {
    if (
      participant
      && !participantConnectorRestricted
      && search !== "?view=assigned-policies"
      && search !== "?view=my-work"
    ) {
      onNavigateSearch("?view=assigned-policies", { replace: true });
    }
  }, [participant, participantConnectorRestricted, search, onNavigateSearch]);

  const overview = state.kind === "overview_ready" ? state.overview : undefined;
  const { checks, nextCursor, requested, selected, openingId, unavailable } = selectWorkspaceChecks(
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
  const roleRestricted = isRouteRestricted(access, view, evidenceSessionRoute);

  return {
    search,
    view,
    focusedException,
    evidenceDocuments,
    shellView,
    checkView,
    protectedView,
    roleRestricted,
    needsTesterHomeRedirect,
    state,
    overview,
    access,
    sessionResolved,
    sessionKey,
    signOutState,
    verifyingNavigation,
    hideProtectedContent,
    checks,
    nextCursor,
    requested,
    selected,
    openingId,
    unavailable,
    confirmedReview404,
    restoreSelectionFocus,
    clearSelectionFocus,
    refresh,
    signedIn,
    endSession,
    navigate,
    onNavigateSearch,
    selectCheck,
    syncReviewedEvidence,
    handleReviewNotFound,
    onAccessChange,
  };
}
