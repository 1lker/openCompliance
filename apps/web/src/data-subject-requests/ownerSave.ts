import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { myWorkKeys } from "../my-work/queries";
import { withRequestTimeout } from "../shared/timeouts";
import { changeDataSubjectRequestOwner, dsrKeys } from "./api";
import type { DataSubjectRequestDetail, DataSubjectRequestPage } from "./types";

/**
 * A privacy request owner save: `POST /api/data-subject-requests/{id}/owner`, through the record's own endpoint.
 * It resolves once the cached views that show the request name the new owner, from the write's reply, and
 * rejects when nothing was saved. The endpoint takes no request ID, so a retried save is sent again. `reload`
 * reads the request again after a save found that it changed since it was loaded.
 */
export function useDsrOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const save = useCallback(async (
    dsrId: string,
    ownerMemberId: string,
    onSaved?: (detail: DataSubjectRequestDetail) => void,
  ): Promise<void> => {
    const response = await changeDataSubjectRequestOwner(access, dsrId, { ownerMemberId }, withRequestTimeout());
    const { owner, updatedAt } = response.request;
    queryClient.setQueryData(dsrKeys.detail(access, dsrId), response);
    queryClient.setQueriesData<DataSubjectRequestPage>({ queryKey: dsrKeys.lists(access) }, (page) => (page
      ? {
        ...page,
        requests: page.requests.map((row) => (row.id === dsrId
          ? { ...row, owner, ownerMemberId: response.request.ownerMemberId, updatedAt }
          : row)),
      }
      : page));
    void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.queue(access) });
    onSaved?.(response.request);
  }, [access, queryClient]);
  const reload = useCallback((dsrId: string) => {
    void queryClient.invalidateQueries({ queryKey: dsrKeys.detail(access, dsrId) });
    void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
  }, [access, queryClient]);
  return { save, reload };
}
