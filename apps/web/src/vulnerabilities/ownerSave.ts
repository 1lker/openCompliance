import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { vulnerabilityKeys } from "./queries";
import type { Vulnerability } from "./types";
import { editablePayloadFrom } from "./VulnerabilityClosureDrawers";
import { useVulnerabilityMutations } from "./useVulnerabilityMutations";

/**
 * A vulnerability owner save: `POST /api/vulnerabilities/{id}` through the record's own update, with the new
 * owner. The update patches the cached lists and detail, so the save resolves once the record on screen names
 * the new owner. A retry of the same choice passes the same request ID and is replayed. `reload` reads the
 * vulnerability again after a save found that it changed since it was loaded.
 */
export function useVulnerabilityOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const { mutateAsync } = useVulnerabilityMutations(access).update;
  const save = useCallback(async (vulnerability: Vulnerability, ownerMemberId: string, requestId: string) => {
    await mutateAsync({
      id: vulnerability.id,
      input: { ...editablePayloadFrom(vulnerability), ownerMemberId },
      requestId,
      toastMessage: "Owner updated.",
    });
  }, [mutateAsync]);
  const reload = useCallback((vulnerabilityId: string) => {
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.detail(access, vulnerabilityId), exact: true });
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.lists(access) });
  }, [access, queryClient]);
  return { save, reload };
}
