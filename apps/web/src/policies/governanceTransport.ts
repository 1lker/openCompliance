import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { listProgramRecords, type ScopePage } from "../program-scope/transport";
import { isHandoverNote, isPositiveSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";
import { decodePolicySummary, type Policy } from "./transport";

type UpdatePolicyGovernance = components["schemas"]["UpdatePolicyGovernance"];
type RecordPolicyReview = components["schemas"]["RecordPolicyReview"];
type RetirePolicy = components["schemas"]["RetirePolicy"];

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

/**
 * Retires the policy: no revision of it stays in force and its open acknowledgement rounds close. There is no
 * way back. A retry with the same request ID is replayed (200); a policy someone else retired answers 409.
 */
export async function retirePolicy(
  access: WorkspaceAccess,
  policyId: string,
  requestId: string,
  signal: AbortSignal,
): Promise<Policy> {
  const body: RetirePolicy = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
  };
  const { payload, status } = await requestControlResponse(
    `${policiesPath}/${encodeURIComponent(policyId)}/retire`,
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
  if (policy.id !== policyId || policy.retiredAt === null) throw new ControlScopeError();
  return policy;
}

/** One owner change of a policy: who held it, who holds it now, who changed it, and when. */
export type PolicyOwnerChange = {
  /** The governance revision number, as the page cursor reads it. */
  id: string;
  revision: number;
  previousOwner: PersonRecord;
  owner: PersonRecord;
  changedBy: PersonRecord;
  changedAt: string;
  /** Why the policy was handed to its new owner, on a change a member handover wrote. */
  handover?: { reason: string };
};

function decodePolicyOwnerChange(value: unknown, policyId: string): PolicyOwnerChange {
  if (!isRecord(value)) throw new ControlScopeError();
  const { policyId: recordedPolicyId, revision, previousOwnerMemberId, ownerMemberId, changedByMemberId, changedAt, handover } = value;
  if (
    recordedPolicyId !== policyId
    || !isPositiveSafeInteger(revision)
    || !isValidMemberId(previousOwnerMemberId)
    || !isValidMemberId(ownerMemberId)
    || !isValidMemberId(changedByMemberId)
    || !isTimestamp(changedAt)
    || (handover !== undefined && handover !== null && !isHandoverNote(handover))
  ) {
    throw new ControlScopeError();
  }
  const previousOwner = personOf(value.previousOwner, previousOwnerMemberId);
  const owner = personOf(value.owner, ownerMemberId);
  const changedBy = personOf(value.changedBy, changedByMemberId);
  if (!previousOwner || !owner || !changedBy) throw new ControlScopeError();
  return {
    id: String(revision),
    revision,
    previousOwner,
    owner,
    changedBy,
    changedAt,
    ...(isHandoverNote(handover) ? { handover: { reason: handover.reason } } : {}),
  };
}

/**
 * The policy's owner changes, newest first. Governance revisions that changed only the review
 * interval are left out; the cursor still pages through every governance revision.
 */
export async function listPolicyOwnerChanges(
  access: WorkspaceAccess,
  policyId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<ScopePage<PolicyOwnerChange>> {
  const page = await listProgramRecords(
    `${policiesPath}/${encodeURIComponent(policyId)}/governance/revisions`,
    "revisions",
    (value) => decodePolicyOwnerChange(value, policyId),
    access,
    before,
    signal,
  );
  return {
    nextBefore: page.nextBefore,
    items: page.items.filter((change) => change.previousOwner.id !== change.owner.id),
  };
}
