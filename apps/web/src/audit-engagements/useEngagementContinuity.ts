import { useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { isAuthError, sameAccess } from "./helpers";
import { readContinuity, type EngagementContinuity } from "./continuityTransport";

type ContinuityLoad =
  | { status: "loading" }
  | { status: "error" }
  | { status: "ready"; continuity: EngagementContinuity };

/** Loads the engagement's collection continuity, again whenever its detail is reloaded. */
export function useEngagementContinuity({ access, engagementId, loadedAt, onAuthFailure }: {
  access: WorkspaceAccess;
  engagementId: string;
  loadedAt: string | undefined;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [load, setLoad] = useState<ContinuityLoad>({ status: "loading" });
  const [retry, setRetry] = useState(0);
  const accessRef = useRef(access);
  accessRef.current = access;
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;

  useEffect(() => {
    setLoad({ status: "loading" });
  }, [access.memberId, access.role, access.workspaceId, engagementId]);

  useEffect(() => {
    const controller = new AbortController();
    readContinuity(engagementId, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])).then(
      (continuity) => {
        if (controller.signal.aborted) return;
        if (!sameAccess(continuity.access, accessRef.current)) {
          onAuthFailureRef.current();
          return;
        }
        setLoad({ status: "ready", continuity });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailureRef.current(failure);
          return;
        }
        setLoad({ status: "error" });
      },
    );
    return () => controller.abort();
  }, [access.memberId, access.role, access.workspaceId, engagementId, loadedAt, retry]);

  return { load, retry: () => setRetry((count) => count + 1) };
}
