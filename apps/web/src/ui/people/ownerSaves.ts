import { useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../../api";
import { requestControlResponse } from "../../controls/transport";
import { changeDataSubjectRequestOwner, dsrKeys } from "../../data-subject-requests/api";
import type { DataSubjectRequestPage } from "../../data-subject-requests/types";
import { personOf } from "../../people/personRecord";
import { invalidatePolicyData } from "../../policies/queries";
import type { Policy } from "../../policies/transport";
import { processingActivityKeys, useChangeActivityOwnerMutation } from "../../processing-activities/queries";
import type { ProcessingActivity } from "../../processing-activities/types";
import { withRequestTimeout } from "../../shared/timeouts";
import { vulnerabilityKeys } from "../../vulnerabilities/queries";
import type { Vulnerability } from "../../vulnerabilities/types";
import { editablePayloadFrom } from "../../vulnerabilities/VulnerabilityClosureDrawers";
import { useVulnerabilityMutations } from "../../vulnerabilities/useVulnerabilityMutations";
import type { PersonRecord } from "../Person";

/**
 * One owner save per record type, each through the endpoint that record already has. A save resolves once the
 * cached views that show the record name the new owner, from the write's reply, and rejects when nothing was
 * saved. Vulnerability and processing activity saves send the request ID, so a retry of the same choice is
 * replayed; the privacy request and policy endpoints take none. `reload` reads the record again after a save
 * found that it changed since it was loaded.
 */

/** A privacy request: `POST /api/data-subject-requests/{id}/owner`. */
export function useDsrOwnerSave(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const save = useCallback(async (dsrId: string, ownerMemberId: string): Promise<void> => {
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
  }, [access, queryClient]);
  const reload = useCallback((dsrId: string) => {
    void queryClient.invalidateQueries({ queryKey: dsrKeys.detail(access, dsrId) });
    void queryClient.invalidateQueries({ queryKey: dsrKeys.lists(access) });
  }, [access, queryClient]);
  return { save, reload };
}

/** A vulnerability: `POST /api/vulnerabilities/{id}` through the record's own update, with the new owner. */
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

/** A processing activity: `POST /api/processing-activities/{id}/owner`, against the revision on screen. */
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

/**
 * A policy: `POST /api/program/policies/{id}/governance`. The endpoint writes the review interval too, so the
 * policy's own interval is sent back unchanged. Resolves with the owner the reply names, or `null` when it names
 * nobody the record can show.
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
