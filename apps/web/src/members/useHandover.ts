import { useMutation, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorRemediationKeys } from "../connector-remediation/transport";
import { evidenceRequestKeys } from "../controls/evidenceRequestTransport";
import { invalidateControlData } from "../controls/useControlRegister";
import { governanceKeys } from "../internal-audits/queries";
import { myWorkKeys } from "../my-work/queries";
import { invalidatePolicyData } from "../policies/queries";
import { riskRegisterKeys } from "../risk-register/queries";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { memberKeys } from "./queries";
import {
  handOverWork, listOwnedWork, type HandedOverItem, type HandoverAssignment, type HandoverOutcome,
  type MemberChangeAfterHandover, type OwnedWork, type RoleChange,
} from "./transport";
import { memberRefusals, type MutationFailure } from "./useMembers";

const HANDOVER_FAILED = "Could not hand over the work. Try again.";
const READ_FAILED = "Could not read the work this member owns. Try again.";
const refusals: Record<string, string> = {
  ...memberRefusals,
  example_roster_member: "Members of the example roster keep the role and access the example gives them.",
  request_id_reused: "This handover conflicts with one already saved. Review the new owners and try again.",
  member_busy: "This member's work was being changed. Nothing was handed over. Try again.",
};

export type HandoverRequest = {
  reason: string;
  assignments: readonly HandoverAssignment[];
  /** The deactivation or role change made in the same transaction once every chosen item was handed over. */
  memberChange: MemberChangeAfterHandover | null;
};

/** Refreshes what the server derives from the moved items: their registers' rows and details, and everyone's work queue. */
function invalidateHandedOver(queryClient: QueryClient, access: WorkspaceAccess, items: readonly HandedOverItem[]) {
  if (items.length === 0) return;
  const kinds = new Set(items.map((item) => item.kind));
  if (kinds.has("control") || kinds.has("evidence_request")) invalidateControlData(queryClient, access);
  for (const item of items) {
    if (item.kind === "risk") {
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.detail(access, item.id), exact: true });
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, item.id), exact: true });
    } else if (item.kind === "evidence_request" && item.parentId) {
      void queryClient.invalidateQueries({ queryKey: evidenceRequestKeys.detail(access, item.parentId, item.id), exact: true });
    } else if (item.kind === "corrective_action") {
      void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityDetail(access, item.id), exact: true });
      void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityRevisions(access, item.id), exact: true });
    }
  }
  if (kinds.has("risk")) void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
  if (kinds.has("corrective_action")) void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityLists(access) });
  if (kinds.has("policy")) invalidatePolicyData(queryClient, access, { keepMountedList: true });
  // A task's list is kept per connector check, which the handover does not name. A corrective action's task is listed there too.
  if (kinds.has("remediation_task") || kinds.has("corrective_action")) {
    void queryClient.invalidateQueries({ queryKey: connectorRemediationKeys.all(access) });
  }
  void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
}

/**
 * Reads the work a member owns before they are deactivated or change role, and hands chosen groups to new owners,
 * with the deactivation or role change in the same request. An identical retry reuses its request ID, so the server
 * answers it from the recorded handover.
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
    }) => handOverWork(access, memberId, request.reason, request.assignments, request.memberChange, requestId,
      withRequestTimeout(signal)),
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
      invalidateHandedOver(queryClient, access, outcome.handedOver);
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
