import type { WorkspaceAccess } from "../api";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { decodePolicySummary, type Policy } from "./transport";

type UpdatePolicyGovernance = components["schemas"]["UpdatePolicyGovernance"];
type RecordPolicyReview = components["schemas"]["RecordPolicyReview"];

const policiesPath = "/api/program/policies";

/** Maximum review interval in months supported by policy governance (100 years). */
export const MAX_POLICY_REVIEW_INTERVAL_MONTHS = 1200;

/**
 * Updates only the policy's review interval without resending `ownerMemberId`, so a concurrent
 * owner change made through the inline `OwnerField` is never overwritten.
 */
export async function updatePolicyReviewInterval(
  access: WorkspaceAccess,
  policyId: string,
  reviewIntervalMonths: number | null,
  signal: AbortSignal,
): Promise<Policy> {
  const body: UpdatePolicyGovernance = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    reviewIntervalMonths,
  };
  const { payload, status } = await requestControlResponse(
    `${policiesPath}/${encodeURIComponent(policyId)}/governance`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200) throw new ControlScopeError();
  const policy = decodePolicySummary(payload.policy);
  if (policy.id !== policyId) throw new ControlScopeError();
  return policy;
}

/**
 * Records a periodic review of the in-force revision without creating a new revision. When the
 * policy has a review interval and `nextReviewOn` is omitted, the server computes the next review
 * date from today (UTC) plus that interval.
 */
export async function recordPolicyPeriodicReview(
  access: WorkspaceAccess,
  policyId: string,
  input: {
    expectedRevision: number;
    note: string;
    nextReviewOn?: string | null;
  },
  requestId: string,
  signal: AbortSignal,
): Promise<Policy> {
  const body: RecordPolicyReview = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: input.expectedRevision,
    note: input.note,
    ...(input.nextReviewOn ? { nextReviewOn: input.nextReviewOn } : {}),
  };
  const { payload, status } = await requestControlResponse(
    `${policiesPath}/${encodeURIComponent(policyId)}/periodic-reviews`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
  );
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const policy = decodePolicySummary(payload.policy);
  if (policy.id !== policyId) throw new ControlScopeError();
  return policy;
}
