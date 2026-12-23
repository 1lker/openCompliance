import { useEffect, useRef, type Dispatch, type RefObject, type SetStateAction } from "react";
import { ApiError, loadOverview, loadSession, type CheckPage, type WorkspaceAccess } from "../api";
import { pageKey, parseEvidenceRoute } from "../evidence/route";
import { sameAccess, sameMember } from "../shared/access";
import { EXTENDED_REQUEST_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { deferFormAuthFailure, deferFormSessionChange, releaseDeferredFormSignIns } from "../ui/overlay/formAuthGuard";
import { readEvidence } from "./readEvidence";
import { accessFailure, isRoleRestricted } from "./selectors";
import { monitorSession } from "./sessionMonitor";
import type { PendingSessionDenial, WorkspaceState, WorkspaceView } from "./types";

/** The Evidence page last read, with what it was read for; a later read of the same page can reuse it. */
type HeldPage = { key: string; search: string; attempt: number; revision: number; page: CheckPage };

export function useDataViewLifecycle({
  view,
  evidenceSearch,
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
  onRefused,
  onInvalidEvidenceCursor,
  landAfterSignIn,
  setAccess,
  setSessionResolved,
  setVerifiedNavRevision,
  setState,
  setAttempt,
}: {
  view: WorkspaceView;
  /** The URL query while Evidence is open, else empty; names the page and the opened check to read. */
  evidenceSearch: string;
  checkView: boolean;
  protectedView: boolean;
  attempt: number;
  navRevision: number;
  access: WorkspaceAccess | undefined;
  accessRef: RefObject<WorkspaceAccess | undefined>;
  scopeRevision: RefObject<number>;
  authClock: RefObject<number>;
  latestStartedDataSeqRef: RefObject<number>;
  inFlightDataSeq: RefObject<number>;
  inFlightDataControllerRef: RefObject<AbortController | undefined>;
  confirmedDataSeq: RefObject<number>;
  latestSession200SeqRef: RefObject<number>;
  minGateDataSeqRef: RefObject<number>;
  pendingSessionDenialRef: RefObject<PendingSessionDenial | undefined>;
  sessionGateActiveRef: RefObject<boolean>;
  verifiedNavRevisionRef: RefObject<number>;
  updateSessionGate: (active: boolean) => void;
  resetScopeWatermarks: () => void;
  clearReviewedCheckMap: () => void;
  clearReviewScope: () => void;
  discardScope: (state: WorkspaceState) => void;
  onFailure: (error: unknown) => void;
  /** Called when the server refuses this view's read while the session is confirmed: the session stays. */
  onRefused: (confirmed: WorkspaceAccess) => void;
  /** Called when the server refuses the page cursor in the Evidence URL; the caller drops it from the URL. */
  onInvalidEvidenceCursor: () => void;
  /** Called with the session just read after a code sign-in; true when it opened the role's start screen instead. */
  landAfterSignIn: (admitted: WorkspaceAccess, attempt: number) => boolean;
  setAccess: Dispatch<SetStateAction<WorkspaceAccess | undefined>>;
  setSessionResolved: Dispatch<SetStateAction<boolean>>;
  setVerifiedNavRevision: Dispatch<SetStateAction<number>>;
  setState: Dispatch<SetStateAction<WorkspaceState>>;
  setAttempt: Dispatch<SetStateAction<number>>;
}) {
  const heldPageRef = useRef<HeldPage | undefined>(undefined);
  /** Counts held role or scope changes; a later session check that finds the shown access again drops the held one. */
  const heldSwitchSeq = useRef(0);

  useEffect(() => {
    if (!checkView) {
      heldPageRef.current = undefined;
      if (pendingSessionDenialRef.current) {
        const pending = pendingSessionDenialRef.current;
        pendingSessionDenialRef.current = undefined;
        updateSessionGate(false);
        pending.apply();
      } else if (sessionGateActiveRef.current) {
        updateSessionGate(false);
        clearReviewScope();
        setState((current) =>
          current.kind === "ready" || current.kind === "overview_ready"
            ? { kind: "loading" }
            : current,
        );
      }
      return;
    }

    const targetView = view === "overview" ? "overview" : "evidence";
    if (targetView !== "evidence") heldPageRef.current = undefined;
    const controller = new AbortController();
    const revision = scopeRevision.current;
    const startedNav = navRevision;
    const requestSeq = ++authClock.current;
    latestStartedDataSeqRef.current = requestSeq;
    inFlightDataSeq.current = requestSeq;
    inFlightDataControllerRef.current = controller;
    const active = () => !controller.signal.aborted && revision === scopeRevision.current;
    const signal = withRequestTimeout(controller.signal);
    // A read that times out (a slow link busy with the app's own scripts, say) is read once more with a longer wait
    // before the view says its data could not be refreshed.
    const readWithRetry = async <T,>(read: (readSignal: AbortSignal) => Promise<T>): Promise<T> => {
      try {
        return await read(signal);
      } catch (failure) {
        const timedOut = failure instanceof DOMException && failure.name === "TimeoutError";
        if (!timedOut || controller.signal.aborted) throw failure;
        return read(withRequestTimeout(controller.signal, EXTENDED_REQUEST_TIMEOUT_MS));
      }
    };

    const settleInFlight = () => {
      if (inFlightDataSeq.current === requestSeq) {
        inFlightDataSeq.current = 0;
        inFlightDataControllerRef.current = undefined;
      }
    };

    const isSuperseded = () => (
      !active()
      || requestSeq < minGateDataSeqRef.current
      || requestSeq < latestStartedDataSeqRef.current
    );

    const applyAuthorizedResult = (
      responseAccess: WorkspaceAccess | null | undefined,
      nextState: WorkspaceState,
    ) => {
      if (responseAccess != null) {
        confirmedDataSeq.current = Math.max(confirmedDataSeq.current, requestSeq);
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
        current && responseAccess && sameAccess(current, responseAccess)
          ? current
          : responseAccess ?? undefined,
      );
      setSessionResolved(true);
      setVerifiedNavRevision((current) => Math.max(current, startedNav));
      setState(nextState);
    };

    const handleLoadError = (error: unknown) => {
      settleInFlight();
      if (isSuperseded()) return;
      const failure = accessFailure(error);
      const confirmed = accessRef.current ?? admittedForLoad;
      if (failure.kind === "denied" && confirmed) {
        if (!accessRef.current) setAccess(confirmed);
        setSessionResolved(true);
        setVerifiedNavRevision((current) => Math.max(current, startedNav));
        setState((current) => current.kind === "loading" ? { kind: "session_ready", loadedAt: new Date().toISOString() } : current);
        onRefused(confirmed);
      } else if (failure.kind === "sign_in" || failure.kind === "denied") {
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
        if (!accessRef.current && confirmed) setAccess(confirmed);
        setSessionResolved(true);
        setState((current) => {
          const sameViewReady =
            (targetView === "overview" && current.kind === "overview_ready")
            || (targetView === "evidence" && current.kind === "ready");
          return sameViewReady && verifiedNavRevisionRef.current >= startedNav
            ? { ...current, stale: true }
            : failure;
        });
      }
    };

    let admittedForLoad: WorkspaceAccess | undefined;

    async function loadData() {
      const known = accessRef.current;
      // Roles without checks on this view (participants, testers, and any member restricted from it) let the session answer first.
      if (!known || known.role === "participant" || known.role === "tester" || isRoleRestricted(known, targetView)) {
        let admitted: WorkspaceAccess | undefined;
        try {
          admitted = await loadSession(signal);
        } catch (failure) {
          // The demo disables sessions and returns 404 from this endpoint.
          if (!(failure instanceof ApiError && failure.status === 404)) throw failure;
        }
        if (isSuperseded()) return;
        admittedForLoad = admitted;
        const landed = admitted ? landAfterSignIn(admitted, attempt) : false;
        if (admitted && (landed || isRoleRestricted(admitted, targetView))) {
          settleInFlight();
          if (!known || !sameAccess(known, admitted)) {
            resetScopeWatermarks();
            clearReviewScope();
            setAccess(admitted);
          }
          setSessionResolved(true);
          setVerifiedNavRevision((current) => Math.max(current, startedNav));
          setState(landed ? { kind: "loading" } : { kind: "session_ready", loadedAt: new Date().toISOString() });
          return;
        }
      }
      if (isSuperseded()) return;
      // A member whose role or capabilities do not reach this view is shown it as unavailable, and their
      // session stays; the view's own read would only be refused.
      const currentAccess = admittedForLoad ?? accessRef.current;
      if (currentAccess && isRoleRestricted(currentAccess, targetView)) {
        settleInFlight();
        setSessionResolved(true);
        setVerifiedNavRevision((current) => Math.max(current, startedNav));
        setState({ kind: "session_ready", loadedAt: new Date().toISOString() });
        return;
      }
      if (targetView === "overview") {
        const overview = await readWithRetry((readSignal) => loadOverview(readSignal));
        settleInFlight();
        if (isSuperseded()) return;
        applyAuthorizedResult(overview.access, {
          kind: "overview_ready",
          overview,
          loadedAt: new Date().toISOString(),
        });
      } else {
        const route = parseEvidenceRoute(evidenceSearch);
        const key = pageKey(route);
        const held = heldPageRef.current;
        const sameVisit = held !== undefined && held.attempt === attempt && held.revision === revision;
        // Only the opened check changed since the held page was read: read that check, not the page again.
        const reusable = sameVisit && held.key === key && held.search !== evidenceSearch ? held.page : undefined;
        const read = await readWithRetry((readSignal) => readEvidence(route, reusable, readSignal));
        settleInFlight();
        if (isSuperseded()) return;
        if (read.kind === "invalid_cursor") {
          onInvalidEvidenceCursor();
          return;
        }
        heldPageRef.current = { key, search: evidenceSearch, attempt, revision, page: read.page };
        applyAuthorizedResult(read.evidence.access, {
          kind: "ready",
          evidence: read.evidence,
          loadedAt: new Date().toISOString(),
        });
      }
    }
    void loadData().catch(handleLoadError);

    return () => {
      controller.abort();
      settleInFlight();
    };
  }, [
    view,
    evidenceSearch,
    checkView,
    accessRef,
    attempt,
    navRevision,
    authClock,
    clearReviewScope,
    clearReviewedCheckMap,
    confirmedDataSeq,
    discardScope,
    inFlightDataControllerRef,
    inFlightDataSeq,
    latestStartedDataSeqRef,
    minGateDataSeqRef,
    onInvalidEvidenceCursor,
    onRefused,
    pendingSessionDenialRef,
    landAfterSignIn,
    resetScopeWatermarks,
    scopeRevision,
    sessionGateActiveRef,
    setAccess,
    setSessionResolved,
    setState,
    setVerifiedNavRevision,
    updateSessionGate,
    verifiedNavRevisionRef,
  ]);

  useEffect(() => {
    if (protectedView && !access) return;
    const revision = scopeRevision.current;
    const supersedePreSessionDataFetch = () => {
      minGateDataSeqRef.current = Math.max(
        minGateDataSeqRef.current,
        latestSession200SeqRef.current + 1,
      );
      if (inFlightDataSeq.current < minGateDataSeqRef.current) {
        inFlightDataControllerRef.current?.abort();
        inFlightDataControllerRef.current = undefined;
        inFlightDataSeq.current = 0;
        setAttempt((value) => value + 1);
      }
    };

    return monitorSession(
      () => ++authClock.current,
      (activeSeq) => activeSeq < confirmedDataSeq.current || activeSeq < inFlightDataSeq.current,
      (next, sessionSeq) => {
        const participantSwitch = next.role === "participant" && access?.role !== "participant";
        if (revision !== scopeRevision.current || sessionSeq < (participantSwitch ? latestSession200SeqRef.current : confirmedDataSeq.current)) return;
        // Another member's sign-in never uncovers what this one typed: the switch below drops it.
        if (access && sameMember(access, next)) releaseDeferredFormSignIns(sessionSeq);
        if (access && sameAccess(access, next)) {
          latestSession200SeqRef.current = Math.max(latestSession200SeqRef.current, sessionSeq);
          setSessionResolved(true);
          heldSwitchSeq.current += 1;
          if (pendingSessionDenialRef.current && pendingSessionDenialRef.current.seq < sessionSeq) {
            pendingSessionDenialRef.current = undefined;
          }
          if (sessionGateActiveRef.current) supersedePreSessionDataFetch();
          return;
        }
        const switchSession = () => {
          resetScopeWatermarks();
          clearReviewScope();
          setAccess(next);
          setSessionResolved(true);
          setState({ kind: "loading" });
          setAttempt((value) => value + 1);
        };
        // The same member's new role or scope waits for a drawer that holds typed input to close.
        const applySwitch = () => {
          const held = ++heldSwitchSeq.current;
          if (access && sameMember(access, next) && deferFormSessionChange(() => {
            if (revision === scopeRevision.current && held === heldSwitchSeq.current) switchSession();
          })) {
            return;
          }
          switchSession();
        };
        if (!participantSwitch && inFlightDataSeq.current > sessionSeq) {
          if (!pendingSessionDenialRef.current || sessionSeq >= pendingSessionDenialRef.current.seq) {
            pendingSessionDenialRef.current = { seq: sessionSeq, apply: applySwitch };
          }
          updateSessionGate(true);
          return;
        }
        applySwitch();
      },
      (error, sessionSeq) => {
        if (revision !== scopeRevision.current || sessionSeq < confirmedDataSeq.current) return;
        if (!protectedView && !access) {
          setSessionResolved(true);
          return;
        }
        if (error instanceof ApiError && (error.status === 401 || error.status === 403 || error.status === 404)) {
          if (sessionSeq < latestSession200SeqRef.current) {
            if (confirmedDataSeq.current <= latestSession200SeqRef.current) {
              updateSessionGate(true);
              supersedePreSessionDataFetch();
            }
            return;
          }
          const applyDenial = error.status === 404
            ? () => {
              discardScope({ kind: "loading" });
              setAttempt((value) => value + 1);
            }
            : () => {
              const failure = accessFailure(error);
              // A session that ended waits for a form that is saving or holds typed input, hidden until the member is back.
              if (error.status === 401 && deferFormAuthFailure(401, {
                onDismiss: () => {
                  if (revision === scopeRevision.current) discardScope(failure);
                },
                signInSince: sessionSeq,
              })) {
                return;
              }
              discardScope(failure);
            };
          if (inFlightDataSeq.current > sessionSeq) {
            if (!pendingSessionDenialRef.current || sessionSeq >= pendingSessionDenialRef.current.seq) {
              pendingSessionDenialRef.current = { seq: sessionSeq, apply: applyDenial };
            }
            updateSessionGate(true);
            return;
          }
          applyDenial();
          return;
        }
        if (inFlightDataSeq.current <= sessionSeq && sessionSeq >= latestSession200SeqRef.current) {
          onFailure(error);
        }
      },
      !protectedView,
    );
  }, [
    protectedView,
    access,
    authClock,
    clearReviewScope,
    confirmedDataSeq,
    discardScope,
    inFlightDataControllerRef,
    inFlightDataSeq,
    latestSession200SeqRef,
    minGateDataSeqRef,
    onFailure,
    pendingSessionDenialRef,
    resetScopeWatermarks,
    scopeRevision,
    sessionGateActiveRef,
    setAccess,
    setAttempt,
    setSessionResolved,
    setState,
    updateSessionGate,
  ]);
}
