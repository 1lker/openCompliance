import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { memberKeys } from "./queries";
import { handOverWork, listOwnedWork, type HandoverAssignment, type HandoverOutcome, type OwnedWork, type RoleChange } from "./transport";
import type { MutationFailure } from "./useMembers";

const HANDOVER_FAILED = "Could not hand over the work. Try again.";
const READ_FAILED = "Could not read the work this member owns. Try again.";
const refusals: Record<string, string> = {
  request_id_reused: "This handover conflicts with one already saved. Review the new owners and try again.",
};

export type HandoverRequest = { reason: string; assignments: readonly HandoverAssignment[] };

/**
 * Reads the work a member owns before they are deactivated or change role, and hands chosen groups to new owners.
 * An identical retry reuses its request ID, so the server answers it from the recorded handover.
 */
export function useHandover(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const lifetime = useRef<AbortController | null>(null);
  const pending = useRef<{ key: string; id: string } | undefined>(undefined);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const mutation = useMutation({
    mutationFn: ({ memberId, request, requestId, signal }: {
      memberId: string; request: HandoverRequest; requestId: string; signal: AbortSignal;
    }) => handOverWork(access, memberId, request.reason, request.assignments, requestId, withRequestTimeout(signal)),
  });

  /** The member's owned work, or the message to show when it could not be read; `null` after a session refusal. */
  const readOwnedWork = useCallback(async (memberId: string, change: RoleChange | null): Promise<OwnedWork | MutationFailure | null> => {
    try {
      return await queryClient.fetchQuery({
        queryKey: memberKeys.ownedWork(access, memberId, change),
        queryFn: ({ signal }) => listOwnedWork(access, memberId, change, withRequestTimeout(signal)),
        staleTime: 0,
      });
    } catch (error) {
      if (lifetime.current?.signal.aborted || isAuthError(error)) return null;
      return { message: READ_FAILED };
    }
  }, [access, queryClient]);

  const handOver = useCallback(async (memberId: string, request: HandoverRequest): Promise<HandoverOutcome | MutationFailure> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return { message: "" };
    const key = JSON.stringify([memberId, request]);
    const attempt = pending.current?.key === key ? pending.current : { key, id: createRequestId() };
    pending.current = attempt;
    try {
      const outcome = await mutation.mutateAsync({ memberId, request, requestId: attempt.id, signal });
      pending.current = undefined;
      queryClient.removeQueries({ queryKey: memberKeys.ownedWork(access, memberId, null).slice(0, -2) });
      return outcome;
    } catch (error) {
      if (signal.aborted || isAuthError(error)) return { message: "" };
      const code = apiErrorCode(error);
      if (code === "request_id_reused") pending.current = undefined;
      return { code, message: (code && refusals[code]) || HANDOVER_FAILED };
    }
  }, [access, mutation, queryClient]);

  return { readOwnedWork, handOver, busy: mutation.isPending };
}
