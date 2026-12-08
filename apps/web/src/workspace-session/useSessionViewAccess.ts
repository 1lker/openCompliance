import { useEffect, type Dispatch, type RefObject, type SetStateAction } from "react";
import { loadSession, type WorkspaceAccess } from "../api";
import { sameAccess } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { accessFailure } from "./selectors";
import type { WorkspaceState } from "./types";

export function useSessionViewAccess({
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
}: {
  sessionView: boolean;
  attempt: number;
  navRevision: number;
  scopeRevision: RefObject<number>;
  authClock: RefObject<number>;
  latestSession200SeqRef: RefObject<number>;
  accessRef: RefObject<WorkspaceAccess | undefined>;
  verifiedNavRevisionRef: RefObject<number>;
  /** True once for the load that landed a code sign-in here: its session read already answered for this view. */
  consumeLanding: (attempt: number) => boolean;
  discardScope: (state: WorkspaceState) => void;
  setAccess: Dispatch<SetStateAction<WorkspaceAccess | undefined>>;
  setSessionResolved: Dispatch<SetStateAction<boolean>>;
  setVerifiedNavRevision: Dispatch<SetStateAction<number>>;
  setState: Dispatch<SetStateAction<WorkspaceState>>;
}) {
  useEffect(() => {
    if (!sessionView) return;
    const startedNav = navRevision;
    if (consumeLanding(attempt)) {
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
            current.kind === "session_ready" && verifiedNavRevisionRef.current >= startedNav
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
    discardScope,
    setAccess,
    setSessionResolved,
    setVerifiedNavRevision,
    setState,
  ]);
}
