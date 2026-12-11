import { useCallback, useEffect, useRef, useState } from "react";
import { loadSession, type WorkspaceAccess } from "../api";
import { sameAccess, sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { useWorkspaceSignOut } from "../EvidenceAccess";
import { isEvidenceDocumentsRoute } from "../evidence-documents/route";
import { isEvidenceRequestsRoute } from "../evidence-register/route";
import { isFocusedExceptionRoute } from "../evidence/exceptionRoute";
import { withoutPageCursor } from "../evidence/route";
import { viewPaths, viewSearchForLocation } from "../routes/paths";
import {
  accessFailure,
  hasProtectedStateScope,
  isCheckView,
  isDataViewReady,
  isProtectedView,
  isReadyWorkspaceState,
  isRoleRestricted,
  isRouteRestricted,
  isSessionView,
  parseView,
  resolveConfirmedReview404,
  roleStartView,
  selectWorkspaceChecks,
} from "./selectors";
import type { PendingSessionDenial, ViewRefusal, WorkspaceState, WorkspaceView } from "./types";
import { useDataViewLifecycle } from "./useDataViewLifecycle";
import { useReviewScopeState } from "./useReviewScopeState";
import { useSignInLanding } from "./useSignInLanding";
import { useSessionViewAccess } from "./useSessionViewAccess";
import { accessScope, useWorkspaceNavigation } from "./useWorkspaceNavigation";

const EMPTY_PARAMS: ReadonlySet<string> = new Set();

/**
 * Per-view allowlist of list-only search parameters. Any parameter outside this set (including
 * record, detail, peek, tab, create-drawer, OAuth return, or future parameters) defaults to
 * blocking behind session verification until `/api/session` confirms access.
 */
const LIST_ONLY_PARAMS: Partial<Record<WorkspaceView, ReadonlySet<string>>> = {
  "evidence-retention": new Set(["tab", "evidenceClass", "status"]),
  engagements: new Set(["after"]),
  findings: new Set(["q", "status", "after"]),
  "internal-audits": new Set(["section", "status", "source", "q", "before", "page"]),
  controls: new Set(["evidence", "owner", "review", "q", "applicability", "sort", "page"]),
  "program-scope": new Set(["show"]),
  incidents: new Set(["q", "kind", "severity", "state", "mode", "before"]),
  activity: new Set(["q", "actor", "recordType", "recordId", "kind", "from", "to", "reads", "before"]),
  "my-work": new Set(["scope", "kind", "urgency"]),
  vendors: new Set(["list", "q", "status", "tier", "owner", "before"]),
  changes: new Set(["q", "from", "to", "state", "type", "category", "source", "after", "page"]),
  notifications: new Set(["status", "after"]),
  tests: new Set(["q", "provider", "status", "framework", "page"]),
  "prowler-scans": new Set(["after", "page"]),
  "processing-activities": new Set([
    "q",
    "role",
    "status",
    "reviewState",
    "dpiaStatus",
    "missingLegalBasis",
    "missingRetention",
    "before",
    "page",
  ]),
  "data-subject-requests": new Set(["q", "queueState", "requestType", "verificationStatus", "outcome", "before"]),
  vulnerabilities: new Set([
    "q",
    "status",
    "severity",
    "source",
    "timeliness",
    "scopeId",
    "ownerMemberId",
    "foundFrom",
    "foundTo",
    "before",
    "page",
  ]),
  "trust-center": new Set(["status"]),
};

const EVIDENCE_DOCUMENTS_LIST_PARAMS: ReadonlySet<string> = new Set(["section"]);
const EVIDENCE_REQUESTS_LIST_PARAMS: ReadonlySet<string> = new Set([
  "section",
  "state",
  "owner",
  "framework",
  "control",
  "afterDueOn",
  "afterControlId",
  "afterId",
]);

function allowedListParams(targetView: WorkspaceView, targetSearch: string): ReadonlySet<string> {
  if (targetView === "evidence") {
    if (isEvidenceDocumentsRoute(targetSearch)) return EVIDENCE_DOCUMENTS_LIST_PARAMS;
    if (isEvidenceRequestsRoute(targetSearch)) return EVIDENCE_REQUESTS_LIST_PARAMS;
    return EMPTY_PARAMS;
  }
  return LIST_ONLY_PARAMS[targetView] ?? EMPTY_PARAMS;
}

function isTopLevelListAddress(targetPathname: string, targetSearch: string, targetView: WorkspaceView): boolean {
  const normalizedPath = targetPathname.length > 1 ? targetPathname.replace(/\/+$/, "") : targetPathname;
  if (normalizedPath !== viewPaths[targetView]) return false;
  const allowed = allowedListParams(targetView, targetSearch);
  const params = new URLSearchParams(targetSearch);
  for (const key of params.keys()) {
    if (key === "view") continue;
    if (!allowed.has(key)) return false;
  }
  return true;
}

export function useWorkspaceSession() {
  const [state, setState] = useState<WorkspaceState>({ kind: "loading" });
  const [access, setAccess] = useState<WorkspaceAccess>();
  const [sessionResolved, setSessionResolved] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [verifiedNavRevision, setVerifiedNavRevision] = useState(0);
  const [sessionGateActive, setSessionGateActive] = useState(false);
  const [refusal, setRefusal] = useState<ViewRefusal>();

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
  const refusalRef = useRef<ViewRefusal | undefined>(undefined);
  const verifiedNavRevisionRef = useRef(verifiedNavRevision);
  verifiedNavRevisionRef.current = verifiedNavRevision;
  /** Session-view scopes already confirmed by `/api/session` for the current session key. */
  const verifiedSessionScopesRef = useRef<Set<string>>(new Set());
  const sameScopeGateRef = useRef(false);

  const updateSessionGate = useCallback((active: boolean) => {
    sessionGateActiveRef.current = active;
    setSessionGateActive(active);
  }, []);

  const hasProtectedScope = hasProtectedStateScope(access, state);

  const needsSessionGate = useCallback((
    currentAccess: WorkspaceAccess | undefined,
    targetPathname: string,
    targetSearch: string,
    targetNotFound: boolean,
  ): boolean => {
    if (!currentAccess) return true;
    const targetView = parseView(targetSearch);
    const targetFocusedException = !targetNotFound && targetView === "evidence" && isFocusedExceptionRoute(targetSearch);
    const targetEvidenceDocuments = !targetNotFound && targetView === "evidence" && isEvidenceDocumentsRoute(targetSearch);
    const targetEvidenceRequests = !targetNotFound && targetView === "evidence" && isEvidenceRequestsRoute(targetSearch);
    const targetEvidenceSession = targetFocusedException || targetEvidenceDocuments || targetEvidenceRequests;
    if (!targetNotFound && isCheckView(targetView) && !targetEvidenceSession) return true;
    if (targetNotFound) return true;
    if (!isTopLevelListAddress(targetPathname, targetSearch, targetView)) return true;
    if (isRouteRestricted(currentAccess, targetView, targetEvidenceSession, targetEvidenceRequests, targetEvidenceDocuments)) {
      return true;
    }
    // External and non-operator roles always block behind session verification before mounting cached registers.
    if (currentAccess.role !== "operator") return true;
    const scope = accessScope(targetSearch);
    return !verifiedSessionScopesRef.current.has(`${JSON.stringify(sessionScopeKey(currentAccess))}\0${scope}`);
  }, []);

  const canSkipSessionGate = useCallback(
    (targetPathname: string, targetSearch: string, targetNotFound: boolean) =>
      !needsSessionGate(accessRef.current, targetPathname, targetSearch, targetNotFound),
    [needsSessionGate],
  );

  const handleCrossBoundaryProtectedNav = useCallback((nextPathname: string, nextSearch: string, nextNotFound: boolean) => {
    sameScopeGateRef.current = false;
    if (needsSessionGate(accessRef.current, nextPathname, nextSearch, nextNotFound)) {
      setState((current) => current.kind === "loading" ? current : { kind: "loading" });
      return;
    }
    setState((current) => (
      isReadyWorkspaceState(current)
        ? { kind: "session_ready", loadedAt: current.loadedAt }
        : { kind: "loading" }
    ));
  }, [needsSessionGate]);

  const handleSameScopeProtectedNav = useCallback(() => {
    sameScopeGateRef.current = true;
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

  const sessionKey = access ? JSON.stringify(sessionScopeKey(access)) : undefined;
  const prevSessionKeyRef = useRef(sessionKey);
  if (prevSessionKeyRef.current !== sessionKey) {
    const previous = prevSessionKeyRef.current;
    prevSessionKeyRef.current = sessionKey;
    if (previous !== undefined || sessionKey === undefined) {
      for (const entry of verifiedSessionScopesRef.current) {
        if (!sessionKey || !entry.startsWith(`${sessionKey}\0`)) {
          verifiedSessionScopesRef.current.delete(entry);
        }
      }
    }
  }

  const recordVerifiedSessionScope = useCallback((confirmed: WorkspaceAccess, scopeName: string) => {
    verifiedSessionScopesRef.current.add(`${JSON.stringify(sessionScopeKey(confirmed))}\0${scopeName}`);
  }, []);

  const {
    pathname,
    search,
    view: requestedView,
    notFound,
    notFoundRef,
    locationHref,
    navRevision,
    navRevisionRef,
    bumpNavRevision,
    restoreSelectionFocus,
    clearSelectionFocus,
    arrivalOrigin,
    arrivalBack,
    clearArrival,
    navigate,
    onNavigateSearch,
    selectCheck,
  } = useWorkspaceNavigation(
    hasProtectedScope,
    handleCrossBoundaryProtectedNav,
    handleSameScopeProtectedNav,
    handleUnauthenticatedViewChange,
    canSkipSessionGate,
    access,
    { sessionScope: sessionKey, sessionResolved },
  );
  const view = requestedView;
  const focusedException = !notFound && view === "evidence" && isFocusedExceptionRoute(search);
  const evidenceDocuments = !notFound && view === "evidence" && isEvidenceDocumentsRoute(search);
  const evidenceRequests = !notFound && view === "evidence" && isEvidenceRequestsRoute(search);
  const evidenceSessionRoute = focusedException || evidenceDocuments || evidenceRequests;
  const checkView = !notFound && isCheckView(view) && !evidenceSessionRoute;
  const sessionView = notFound || isSessionView(view) || evidenceSessionRoute;
  const protectedView = notFound || isProtectedView(view);

  const {
    reviewedByCheckId,
    verifiedReview404,
    clearReviewedCheckMap,
    clearReviewScope,
    syncReviewedEvidence,
    handleReviewNotFound,
  } = useReviewScopeState(access, bumpNavRevision);

  const dataViewReady = isDataViewReady(view, state);
  const sessionScopeName = notFound ? "not-found" : accessScope(search);
  const sessionNavGated = sessionView && (
    (sameScopeGateRef.current && verifiedNavRevision !== navRevision)
    || needsSessionGate(access, pathname, search, notFound)
  );
  const verifyingNavigation = protectedView && (
    (checkView && dataViewReady && hasProtectedScope && verifiedNavRevision !== navRevision)
    || (sessionNavGated && state.kind === "session_ready" && access !== undefined && verifiedNavRevision !== navRevision)
  );
  const hasReadyDataForAnotherView = protectedView && isReadyWorkspaceState(state)
    && (checkView ? !dataViewReady : (sessionNavGated && state.kind !== "session_ready"));
  const hideProtectedContent = hasReadyDataForAnotherView || (checkView && (
    verifyingNavigation || (dataViewReady && hasProtectedScope && sessionGateActive)
  ));

  // A refusal answers for the session scope it was given in: when that scope is reset, discarded or changes, it goes.
  const clearRefusal = useCallback(() => {
    refusalRef.current = undefined;
    setRefusal(undefined);
  }, []);

  const resetScopeWatermarks = useCallback(() => {
    clearRefusal();
    sameScopeGateRef.current = false;
    verifiedSessionScopesRef.current.clear();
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
  }, [clearRefusal, updateSessionGate]);

  const discardScope = useCallback((nextState: WorkspaceState) => {
    clearArrival();
    resetScopeWatermarks();
    clearReviewScope();
    setAccess(undefined);
    setSessionResolved(true);
    setVerifiedNavRevision(navRevisionRef.current);
    setState(nextState);
  }, [clearArrival, clearReviewScope, navRevisionRef, resetScopeWatermarks]);

  const refresh = useCallback(() => {
    setState((current) => isReadyWorkspaceState(current) ? current : { kind: "loading" });
    setAttempt((value) => value + 1);
  }, []);

  const endSession = useCallback(() => discardScope({ kind: "sign_in" }), [discardScope]);
  const signOutState = useWorkspaceSignOut(endSession, sessionKey);
  useEffect(() => {
    if (refusalRef.current !== undefined && refusalRef.current.sessionKey !== sessionKey) clearRefusal();
  }, [clearRefusal, sessionKey]);

  /**
   * A read the server refused while a session is confirmed. The session, its navigation and Sign out stay, the view
   * shows the one shared refusal, and the session is read again: a changed role or scope reads the workspace again
   * with what the member now holds, and an ended session goes to the sign-in.
   */
  const refuseView = useCallback((confirmed: WorkspaceAccess) => {
    const next = { navRevision: navRevisionRef.current, sessionKey: JSON.stringify(sessionScopeKey(confirmed)) };
    const current = refusalRef.current;
    if (current?.navRevision === next.navRevision && current.sessionKey === next.sessionKey) return;
    refusalRef.current = next;
    setRefusal(next);
    const revision = scopeRevision.current;
    void loadSession().then((session) => {
      if (revision !== scopeRevision.current || sameAccess(confirmed, session)) return;
      clearArrival();
      resetScopeWatermarks();
      clearReviewScope();
      setAccess(session);
      setSessionResolved(true);
      setState({ kind: "loading" });
      setAttempt((value) => value + 1);
    }, (error: unknown) => {
      if (revision !== scopeRevision.current) return;
      if (error instanceof ApiError && error.status === 401) discardScope({ kind: "sign_in" });
    });
  }, [clearArrival, clearReviewScope, discardScope, navRevisionRef, resetScopeWatermarks]);

  const onFailure = useCallback((error: unknown) => {
    const failure = accessFailure(error);
    if (failure.kind === "denied" && accessRef.current) {
      refuseView(accessRef.current);
      return;
    }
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
  }, [discardScope, refuseView]);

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
    notFoundRef,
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
    onRefused: refuseView,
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
    sessionScopeName,
    gatedNavigation: sessionNavGated,
    attempt,
    navRevision,
    scopeRevision,
    authClock,
    latestSession200SeqRef,
    accessRef,
    verifiedNavRevisionRef,
    consumeLanding,
    onScopeVerified: recordVerifiedSessionScope,
    discardScope,
    setAccess,
    setSessionResolved,
    setVerifiedNavRevision,
    setState,
  });

  // The home path shows the overview; a role that cannot see it is sent on to its start screen.
  // An unknown address never triggers the start-screen redirect.
  const startView = access ? roleStartView(access) : undefined;
  const needsStartRedirect =
    !notFound
    && startView !== undefined
    && view === "overview"
    && isRoleRestricted(access, "overview")
    && state.kind !== "loading"
    && verifiedNavRevision === navRevision;
  useEffect(() => {
    if (needsStartRedirect && startView) {
      onNavigateSearch(viewSearchForLocation(viewPaths[startView], ""), { replace: true });
    }
  }, [needsStartRedirect, startView, onNavigateSearch]);

  const overview = state.kind === "overview_ready" ? state.overview : undefined;
  const { checks, nextCursor, requested, selected, selectedRetentionDueAt, openingId, unavailable } = selectWorkspaceChecks(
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

  const shellView: WorkspaceView = needsStartRedirect && startView ? startView : view;
  const refused = refusal !== undefined && refusal.navRevision === navRevision && refusal.sessionKey === sessionKey;
  const roleRestricted = !notFound && (isRouteRestricted(access, view, evidenceSessionRoute, evidenceRequests, evidenceDocuments) || refused);

  return {
    search,
    view,
    notFound,
    locationHref,
    focusedException,
    evidenceDocuments,
    evidenceRequests,
    shellView,
    checkView,
    protectedView,
    roleRestricted,
    needsStartRedirect,
    startView,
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
    selectedRetentionDueAt,
    openingId,
    unavailable,
    confirmedReview404,
    restoreSelectionFocus,
    clearSelectionFocus,
    arrivalOrigin,
    arrivalBack,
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
