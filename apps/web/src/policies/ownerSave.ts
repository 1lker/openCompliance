import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import { invalidatePolicyData } from "./queries";

type ChangePolicyOwnerBody = components["schemas"]["ChangePolicyOwner"];

/**
 * A policy owner save: `POST /api/program/policies/{id}/owner`. It saves only the owner, records a
 * governance revision and Activity entry, and never sends back the review interval. A retry of the same
 * choice passes the same request ID and is replayed. Resolves with the owner the reply names, or `null`
 * when it names nobody the record can show.
 */
export function usePolicyOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useCallback(async (
    policyId: string,
    ownerMemberId: string,
    requestId: string,
  ): Promise<PersonRecord | null> => {
    const body: ChangePolicyOwnerBody = {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      requestId,
      ownerMemberId,
    };
    const { payload, status } = await requestControlResponse(
      `/api/program/policies/${encodeURIComponent(policyId)}/owner`,
      access,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: withRequestTimeout(),
      },
    );
    if (status !== 200 && status !== 201) throw new ControlScopeError();
    invalidatePolicyData(queryClient, access, { keepMountedList: true });
    const saved = isRecord(payload.policy) ? payload.policy : undefined;
    return personOf(saved?.owner, ownerMemberId) ?? null;
  }, [access, queryClient]);
}
