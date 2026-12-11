import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../../api";
import { reassignControlOwners, requestControlResponse } from "../../controls/transport";
import { invalidateControlData } from "../../controls/useControlRegister";
import { changeDataSubjectRequestOwner, dsrKeys } from "../../data-subject-requests/api";
import { personOf } from "../../people/personRecord";
import { invalidatePolicyData } from "../../policies/queries";
import type { Policy } from "../../policies/transport";
import { useChangeActivityOwnerMutation } from "../../processing-activities/queries";
import type { ProcessingActivity } from "../../processing-activities/types";
import { createRequestId } from "../../shared/requestId";
import { withRequestTimeout } from "../../shared/timeouts";
import { vulnerabilityKeys } from "../../vulnerabilities/queries";
import { updateVulnerability } from "../../vulnerabilities/transport";
import type { UpdateVulnerabilityInput, Vulnerability, VulnerabilityDetail } from "../../vulnerabilities/types";
import type { PersonRecord } from "../Person";

/**
 * One owner save per record type, each through the endpoint that record already has. Every save resolves with
 * the new owner when the reply names them (or `null` when it does not, and the record's own read catches up),
 * refreshes the cached views that show the owner, and rejects when nothing was saved.
 */

/** A privacy request: `POST /api/data-subject-requests/{id}/owner`. */
export function useDsrOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useCallback(async (requestId: string, ownerMemberId: string): Promise<PersonRecord | null> => {
    const response = await changeDataSubjectRequestOwner(access, requestId, { ownerMemberId }, withRequestTimeout());
    queryClient.setQueryData(dsrKeys.detail(access, requestId), response);
    void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
    return response.request.owner ?? null;
  }, [access, queryClient]);
}

/** A vulnerability: `POST /api/vulnerabilities/{id}`, sending the loaded record with the new owner. */
export function useVulnerabilityOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useCallback(async (vulnerability: Vulnerability, ownerMemberId: string): Promise<PersonRecord | null> => {
    const input: UpdateVulnerabilityInput = {
      title: vulnerability.title,
      ...(vulnerability.description !== null ? { description: vulnerability.description } : {}),
      affectedScopeId: vulnerability.affectedScopeId,
      ownerMemberId,
      severityScale: vulnerability.severityScale,
      cvssScore: vulnerability.cvssScore,
      cvssVector: vulnerability.cvssVector,
      references: vulnerability.references,
      status: vulnerability.status === "in_progress" ? "in_progress" : "open",
    };
    const result = await updateVulnerability(access, vulnerability.id, input, createRequestId());
    queryClient.setQueryData<VulnerabilityDetail>(
      vulnerabilityKeys.detail(access, vulnerability.id),
      (current) => (current ? { ...current, vulnerability: result.vulnerability } : current),
    );
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.detail(access, vulnerability.id), exact: true });
    void queryClient.invalidateQueries({ queryKey: vulnerabilityKeys.lists(access) });
    return result.vulnerability.owner;
  }, [access, queryClient]);
}

/** A control: `POST /api/controls/reassign-owner` with one control. The reply names no person. */
export function useControlOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  return useCallback(async (controlId: string, ownerMemberId: string): Promise<PersonRecord | null> => {
    await reassignControlOwners(access, [controlId], ownerMemberId, createRequestId(), withRequestTimeout());
    invalidateControlData(queryClient, access);
    return null;
  }, [access, queryClient]);
}

/** A processing activity: `POST /api/processing-activities/{id}/owner`, against the revision on screen. */
export function useActivityOwnerSave(access: WorkspaceAccess) {
  const mutation = useChangeActivityOwnerMutation(access);
  const { mutateAsync } = mutation;
  return useCallback(async (activity: ProcessingActivity, ownerMemberId: string): Promise<PersonRecord | null> => {
    const saved = await mutateAsync({
      activityId: activity.id,
      input: { ownerMemberId, expectedRevision: activity.revision },
      requestId: createRequestId(),
    });
    return saved.owner ?? null;
  }, [mutateAsync]);
}

/**
 * A policy: `POST /api/program/policies/{id}/governance`. The endpoint writes the review interval too, so the
 * policy's own interval is sent back unchanged.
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
