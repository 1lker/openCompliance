import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { shouldRetry } from "../data/queryClient";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import { isAuthError, sameAccess } from "./helpers";
import { readContinuity, type EngagementContinuity } from "./continuityTransport";
import { auditEngagementKeys } from "./queries";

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
  const queryClient = useQueryClient();
  const queryKey = auditEngagementKeys.continuity(access, engagementId);
  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => readContinuity(engagementId, bounded(signal)),
    retry: (failureCount, failure) => !isScopeFailure(failure) && shouldRetry(failureCount, failure),
  });
  const onAuthFailureRef = useRef(onAuthFailure);
  onAuthFailureRef.current = onAuthFailure;

  // A reloaded detail may follow a change the continuity derives from.
  const shownLoadedAt = useRef(loadedAt);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  useEffect(() => {
    if (shownLoadedAt.current === loadedAt) return;
    shownLoadedAt.current = loadedAt;
    void queryClient.invalidateQueries({ queryKey: keyRef.current, exact: true });
  }, [loadedAt, queryClient]);

  const continuity = query.data;
  const otherScope = continuity !== undefined && !sameAccess(continuity.access, access);
  const failure = query.error;
  useEffect(() => {
    if (otherScope) onAuthFailureRef.current();
    else if (isAuthError(failure)) onAuthFailureRef.current(failure);
  }, [failure, otherScope]);

  const load: ContinuityLoad = continuity && !otherScope
    ? { status: "ready", continuity }
    : query.isError ? { status: "error" } : { status: "loading" };
  return { load, retry: () => void query.refetch() };
}
