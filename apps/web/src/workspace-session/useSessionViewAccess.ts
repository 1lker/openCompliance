import { useEffect, useRef, type Dispatch, type RefObject, type SetStateAction } from "react";
import { loadSession, type WorkspaceAccess } from "../api";
import { sameAccess } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { accessFailure } from "./selectors";
import type { WorkspaceState } from "./types";

export function useSessionViewAccess({
  sessionView,
  sessionScopeName,
  gatedNavigation,
  attempt,
  navRevision,
  scopeRevision,
  authClock,
  latestSession200SeqRef,
  accessRef,
  verifiedNavRevisionRef,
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
  navRevision: number;
  scopeRevision: RefObject<number>;
  authClock: RefObject<number>;
  latestSession200SeqRef: RefObject<number>;
  accessRef: RefObject<WorkspaceAccess | undefined>;
  verifiedNavRevisionRef: RefObject<number>;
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
        const unchanged = accessRef.current !== undefined && sameAccess(accessRef.current, next);
        onScopeVerified(next, startedScope);
        setAccess((current) => current && sameAccess(current, next) ? current : next);
        setSessionResolved(true);
        setVerifiedNavRevision((current) => Math.max(current, startedNav));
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
    navRevision,
    scopeRevision,
    authClock,
    latestSession200SeqRef,
    accessRef,
    verifiedNavRevisionRef,
    consumeLanding,
    onScopeVerified,
    discardScope,
    setAccess,
    setSessionResolved,
    setVerifiedNavRevision,
    setState,
  ]);
}
