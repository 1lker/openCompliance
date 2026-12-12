import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { setupChecklistKeys } from "../home/setupChecklist";
import { myWorkKeys } from "../my-work/queries";
import { withRequestTimeout } from "../shared/timeouts";
import { governanceKeys } from "./queries";
import { reviseNonconformity } from "./transport";
import type { Nonconformity } from "./types";

/**
 * Inline owner update for a corrective action via `POST /api/nonconformities/{id}/revisions`,
 * passing `expectedRevision` and `requestId` so concurrent edits surface a 409 reload prompt
 * and retries replay cleanly.
 */
export function useNonconformityOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();

  const save = useCallback(async (nc: Nonconformity, ownerMemberId: string, requestId: string) => {
    const saved = await reviseNonconformity(
      access,
      nc.id,
      {
        expectedRevision: nc.revision,
        title: nc.title,
        description: nc.description,
        correction: nc.correction,
        rootCause: nc.rootCause,
        correctiveAction: nc.correctiveAction,
        ownerMemberId,
        dueOn: nc.dueOn,
        dueReason: nc.dueReason,
        controlId: nc.controlId,
        status: nc.status === "action_completed" ? "action_completed" : "open",
      },
      requestId,
      withRequestTimeout(),
    );
    queryClient.setQueryData(governanceKeys.nonconformityDetail(access, saved.nonconformity.id), saved);
    void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityLists(access) });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.selectorNonconformities(access), exact: true });
    void queryClient.invalidateQueries({
      queryKey: governanceKeys.nonconformityRevisions(access, saved.nonconformity.id),
      exact: true,
    });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
  }, [access, queryClient]);

  const reload = useCallback((nonconformityId: string) => {
    void queryClient.invalidateQueries({
      queryKey: governanceKeys.nonconformityDetail(access, nonconformityId),
      exact: true,
    });
    void queryClient.invalidateQueries({ queryKey: governanceKeys.nonconformityLists(access) });
    void queryClient.invalidateQueries({
      queryKey: governanceKeys.nonconformityRevisions(access, nonconformityId),
      exact: true,
    });
  }, [access, queryClient]);

  return { save, reload };
}
