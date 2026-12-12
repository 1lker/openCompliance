import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { vulnerabilityKeys } from "./queries";
import type { Vulnerability } from "./types";
import { useVulnerabilityMutations } from "./useVulnerabilityMutations";

/**
 * A vulnerability owner save: `POST /api/vulnerabilities/{id}/owner`, through the record's own owner endpoint.
 * The mutation patches the cached lists and detail, so the save resolves once the record on screen names the
 * new owner, without sending back any other editable field. A retry of the same choice passes the same request
 * ID and is replayed. `reload` reads the vulnerability again after a save found that it changed since it was
 * loaded.
 */
export function useVulnerabilityOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const { mutateAsync } = useVulnerabilityMutations(access).changeOwner;
  const save = useCallback(async (vulnerability: Pick<Vulnerability, "id">, ownerMemberId: string, requestId: string) => {
    await mutateAsync({
      id: vulnerability.id,
      ownerMemberId,
      requestId,
    });
  }, [mutateAsync]);
  const reload = useCallback((vulnerabilityId: string) => {
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.detail(access, vulnerabilityId), exact: true });
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.lists(access) });
  }, [access, queryClient]);
  return { save, reload };
}
