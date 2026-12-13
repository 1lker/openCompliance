import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { processingActivityKeys, useChangeActivityOwnerMutation } from "./queries";
import type { ProcessingActivity } from "./types";

/**
 * A processing activity owner save: `POST /api/processing-activities/{id}/owner`, against the revision on
 * screen. The mutation syncs the cached lists and detail, so the save resolves once the record on screen names
 * the new owner. A retry of the same choice passes the same request ID and is replayed. `reload` reads the
 * activity again after a save found that it changed since it was loaded.
 */
export function useActivityOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const { mutateAsync } = useChangeActivityOwnerMutation(access);
  const save = useCallback(async (activity: ProcessingActivity, ownerMemberId: string, requestId: string) => {
    await mutateAsync({
      activityId: activity.id,
      input: { ownerMemberId, expectedRevision: activity.revision },
      requestId,
    });
  }, [mutateAsync]);
  const reload = useCallback((activityId: string) => {
    void queryClient.invalidateQueries({ queryKey: processingActivityKeys.detail(access, activityId), exact: true });
    void queryClient.invalidateQueries({ queryKey: processingActivityKeys.lists(access) });
  }, [access, queryClient]);
  return { save, reload };
}
