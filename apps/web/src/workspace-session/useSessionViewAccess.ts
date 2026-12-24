import { useEffect, useRef, type Dispatch, type RefObject, type SetStateAction } from "react";
import { loadSession, type WorkspaceAccess } from "../api";
import { sameAccess, sameMember } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { deferFormAuthFailure, deferFormSessionChange, onSessionEndReleased } from "../ui/overlay/formAuthGuard";
import { accessFailure } from "./selectors";
import type { WorkspaceState } from "./types";

export function useSessionViewAccess({
  sessionView,
  sessionScopeName,
  gatedNavigation,
  attempt,
  setAttempt,
  navRevision,
  scopeRevision,
  authClock,
  latestSession200SeqRef,
  accessRef,
  verifiedNavRevisionRef,
  landAfterSignIn,
  consumeLanding,
  onScopeVerified,
  discardScope,
  setAccess,
  setSessionResolved,
  setVerifiedNavRevision,
  setState,
}: {
  sessionView: boolean;
  sessionScopeName: string;
  gatedNavigation: boolean;
  attempt: number;
  setAttempt: Dispatch<SetStateAction<number>>;
  navRevision: number;
  scopeRevision: RefObject<number>;
  authClock: RefObject<number>;
  latestSession200SeqRef: RefObject<number>;
  accessRef: RefObject<WorkspaceAccess | undefined>;
  verifiedNavRevisionRef: RefObject<number>;
  /** Called with the session just read after a code sign-in; true when it opened the role's start screen instead. */
  landAfterSignIn: (admitted: WorkspaceAccess, attempt: number) => boolean;
  /** True once for the load that landed a code sign-in here: its session read already answered for this view. */
  consumeLanding: (attempt: number) => boolean;
  /** Records that `loadSession` confirmed `access` for `scopeName`, allowing revisits to stay on cached data while revalidating. */
  onScopeVerified: (confirmed: WorkspaceAccess, scopeName: string) => void;
  discardScope: (state: WorkspaceState) => void;
  setAccess: Dispatch<SetStateAction<WorkspaceAccess | undefined>>;
  setSessionResolved: Dispatch<SetStateAction<boolean>>;
  setVerifiedNavRevision: Dispatch<SetStateAction<number>>;
  setState: Dispatch<SetStateAction<WorkspaceState>>;
}) {
  const gatedNavigationRef = useRef(gatedNavigation);
  gatedNavigationRef.current = gatedNavigation;
  const sessionScopeNameRef = useRef(sessionScopeName);
  sessionScopeNameRef.current = sessionScopeName;

  useEffect(() => {
    if (!sessionView) return;
    const startedNav = navRevision;
    const startedScope = sessionScopeNameRef.current;
    const wasGated = gatedNavigationRef.current;
    if (consumeLanding(attempt)) {
      if (accessRef.current) onScopeVerified(accessRef.current, startedScope);
      setVerifiedNavRevision((current) => Math.max(current, startedNav));
      setState((current) =>
        current.kind === "session_ready"
          ? { kind: "session_ready", loadedAt: current.loadedAt }
          : { kind: "session_ready", loadedAt: new Date().toISOString() },
      );
      return;
    }
    const controller = new AbortController();
    const revision = scopeRevision.current;
    const requestSeq = ++authClock.current;
    const active = () => !controller.signal.aborted && revision === scopeRevision.current;
    const signal = withRequestTimeout(controller.signal);

    void loadSession(signal).then(
      (next) => {
        if (!active()) return;
        latestSession200SeqRef.current = Math.max(latestSession200SeqRef.current, requestSeq);
        const landed = landAfterSignIn(next, attempt);
        const unchanged = accessRef.current !== undefined && sameAccess(accessRef.current, next);
        // A changed role or scope of the same member waits for a form with typed input, and is read again when it closes.
        if (!landed && !unchanged && accessRef.current && sameMember(accessRef.current, next) && deferFormSessionChange(() => {
          if (revision === scopeRevision.current) setAttempt((value) => value + 1);
        })) {
          setVerifiedNavRevision((current) => Math.max(current, startedNav));
          return;
        }
        if (!landed) onScopeVerified(next, startedScope);
        setAccess((current) => current && sameAccess(current, next) ? current : next);
        setSessionResolved(true);
        setVerifiedNavRevision((current) => Math.max(current, startedNav));
        if (landed) {
          setState({ kind: "loading" });
          return;
        }
        setState((current) =>
          current.kind === "session_ready" && unchanged
            ? { kind: "session_ready", loadedAt: current.loadedAt }
            : { kind: "session_ready", loadedAt: new Date().toISOString() },
        );
      },
      (error: unknown) => {
        if (!active()) return;
        // The public demo disables sessions and returns 404 from this endpoint.
        if (error instanceof ApiError && error.status === 404) {
          discardScope({ kind: "denied", publicDemo: true });
          return;
        }
        const failure = accessFailure(error);
        if (failure.kind === "sign_in" || failure.kind === "denied") {
          // A session that ended waits for a form that is saving or holds typed input, hidden until the member is back.
          if (failure.kind === "sign_in" && deferFormAuthFailure(401, {
            onDismiss: () => {
              if (revision === scopeRevision.current) discardScope(failure);
            },
            signInSince: requestSeq,
          })) {
            // The step this check was for is still unconfirmed, so it is checked again once the member is back.
            if (wasGated) {
              const stopWaiting = onSessionEndReleased(() => {
                stopWaiting();
                if (revision === scopeRevision.current) setAttempt((value) => value + 1);
              });
            }
            return;
          }
          discardScope(failure);
        } else if (requestSeq >= latestSession200SeqRef.current) {
          setSessionResolved(true);
          setState((current) =>
            current.kind === "session_ready" && (verifiedNavRevisionRef.current >= startedNav || !wasGated)
              ? { ...current, stale: true }
              : failure,
          );
        }
      },
    );
    return () => controller.abort();
  }, [
    sessionView,
    attempt,
    setAttempt,
    navRevision,
    scopeRevision,
    authClock,
    latestSession200SeqRef,
    accessRef,
    verifiedNavRevisionRef,
    landAfterSignIn,
    consumeLanding,
    onScopeVerified,
    discardScope,
    setAccess,
    setSessionResolved,
    setVerifiedNavRevision,
    setState,
  ]);
}
