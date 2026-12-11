import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { requestControlResponse } from "../controls/transport";
import { personOf } from "../people/personRecord";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import { invalidatePolicyData } from "./queries";
import type { Policy } from "./transport";

/**
 * A policy owner save: `POST /api/program/policies/{id}/governance`. The endpoint writes the review interval
 * too, so the policy's own interval is sent back unchanged. It records no history entry, and takes no request
 * ID, so a retried save is sent again. Resolves with the owner the reply names, or `null` when it names nobody
 * the record can show.
 */
export function usePolicyOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useCallback(async (policy: Policy, ownerMemberId: string): Promise<PersonRecord | null> => {
    const { payload } = await requestControlResponse(
      `/api/program/policies/${encodeURIComponent(policy.id)}/governance`,
      access,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          ownerMemberId,
          reviewIntervalMonths: policy.reviewIntervalMonths,
        }),
        signal: withRequestTimeout(),
      },
    );
    invalidatePolicyData(queryClient, access, { keepMountedList: true });
    const saved = payload.policy as { owner?: unknown } | undefined;
    return personOf(saved?.owner, ownerMemberId) ?? null;
  }, [access, queryClient]);
}
