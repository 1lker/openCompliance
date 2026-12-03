import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse, requestWorkspaceRoleResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { peopleOf, type OptionalPeople } from "../people/personRecord";
import { normalizePolicyDraft, type PolicyRevision } from "../policies/transport";
import { isProgramRecordId, listProgramRecords, trimProgramText } from "../program-scope/transport";

type Schemas = components["schemas"];
type Assign = paths["/api/program/policies/{id}/revisions/{revision}/acknowledgements"]["post"]["requestBody"]["content"]["application/json"];
type Acknowledge = paths["/api/policy-acknowledgements/{id}/acknowledge"]["post"]["requestBody"]["content"]["application/json"];
export type Assignment = OptionalPeople<Schemas["PolicyAcknowledgementAssignment"], "recipient">;
export type AssignedPolicy = Omit<Schemas["PolicyAcknowledgementDetail"], "assignment"> & { assignment: Assignment };
const assignedPath = "/api/policy-acknowledgements";

function record(value: unknown) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ControlScopeError();
  return value as Record<string, unknown>;
}

function timestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function decodeAssignment(value: unknown): Assignment {
  const raw = record(value);
  const { id, policyId, revision, title, publishedAt, recipientMemberId, assignedAt, active, acknowledgedAt } = raw;
  const people = peopleOf(raw, { recipient: "recipientMemberId" });
  if (!people) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !isProgramRecordId(policyId) || typeof revision !== "number" || !Number.isInteger(revision)
    || revision < 1 || revision > 2147483647 || typeof title !== "string" || !title || title !== trimProgramText(title)
    || [...title].length > 160 || /\p{Cc}/u.test(title) || !timestamp(publishedAt) || !isValidMemberId(recipientMemberId)
    || !timestamp(assignedAt) || typeof active !== "boolean" || (acknowledgedAt !== null && !timestamp(acknowledgedAt))) {
    throw new ControlScopeError();
  }
  return { ...people, id, policyId, revision, title, publishedAt, recipientMemberId, assignedAt, active, acknowledgedAt };
}

function assignPath(revision: PolicyRevision) {
  return `/api/program/policies/${encodeURIComponent(revision.policyId)}/revisions/${revision.revision}/acknowledgements`;
}

function assignmentMatchesRevision(assignment: Assignment, revision: PolicyRevision) {
  return assignment.policyId === revision.policyId && assignment.revision === revision.revision
    && assignment.title === revision.title && assignment.publishedAt === revision.publication?.publishedAt;
}

function sameAssignment(observed: Assignment, expected: Assignment, access: WorkspaceAccess) {
  return observed.id === expected.id && observed.policyId === expected.policyId && observed.revision === expected.revision
    && observed.title === expected.title && observed.publishedAt === expected.publishedAt && observed.assignedAt === expected.assignedAt
    && observed.active && observed.recipientMemberId === access.memberId && observed.recipientMemberId === expected.recipientMemberId
    && (expected.acknowledgedAt === null || observed.acknowledgedAt === expected.acknowledgedAt);
}

export function listPolicyAssignments(access: WorkspaceAccess, revision: PolicyRevision, before: string | null, signal: AbortSignal) {
  return listProgramRecords(assignPath(revision), "assignments", (value) => {
    const assignment = decodeAssignment(value);
    if (!assignmentMatchesRevision(assignment, revision)) throw new ControlScopeError();
    return assignment;
  }, access, before, signal);
}

export async function assignAcknowledgement(access: WorkspaceAccess, revision: PolicyRevision, recipientMemberId: string,
  requestId: string, signal: AbortSignal) {
  const body: Assign = { workspaceId: access.workspaceId, memberId: access.memberId, requestId, recipientMemberId };
  const { payload, status } = await requestControlResponse(assignPath(revision), access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  const assignment = decodeAssignment(payload.assignment);
  if ((status !== 200 && status !== 201) || !assignmentMatchesRevision(assignment, revision) || assignment.recipientMemberId !== recipientMemberId
    || (status === 201 && (!assignment.active || assignment.acknowledgedAt !== null))) throw new ControlScopeError();
  return assignment;
}

function participantRequest(path: string, access: WorkspaceAccess, options: RequestInit) {
  return requestWorkspaceRoleResponse(path, access, "participant", options);
}

export function listAssignedPolicies(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(assignedPath, "assignments", (value) => {
    const assignment = decodeAssignment(value);
    if (!assignment.active || assignment.recipientMemberId !== access.memberId) throw new ControlScopeError();
    return assignment;
  }, access, before, signal, participantRequest);
}

async function matchesDigest(workspaceId: string, policy: AssignedPolicy["policy"]) {
  // The API encodes the ID as an i64 JSON number. Keep its validated decimal digits intact.
  const tuple = `[${JSON.stringify(workspaceId)},${policy.policyId},${policy.revision},${JSON.stringify(policy.title)},${JSON.stringify(policy.content)}]`;
  const bytes = new TextEncoder().encode(`oc-policy-acknowledgement-v1\0${tuple}`);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("");
  return policy.revisionDigest === `sha256:${hex}`;
}

export async function readAssignedPolicy(access: WorkspaceAccess, expected: Assignment, signal: AbortSignal): Promise<AssignedPolicy> {
  const { payload, status } = await participantRequest(`${assignedPath}/${encodeURIComponent(expected.id)}`, access, { signal });
  const assignment = decodeAssignment(payload.assignment);
  const { policyId, revision, title, content, publishedAt, revisionDigest } = record(payload.policy);
  if (status !== 200 || !sameAssignment(assignment, expected, access) || policyId !== assignment.policyId
    || revision !== assignment.revision || title !== assignment.title || publishedAt !== assignment.publishedAt
    || typeof content !== "string" || typeof revisionDigest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(revisionDigest)
    || normalizePolicyDraft(title, content)?.content !== content) throw new ControlScopeError();
  const policy = { policyId, revision, title, content, publishedAt, revisionDigest };
  if (!await matchesDigest(access.workspaceId, policy)) throw new ControlScopeError();
  signal.throwIfAborted();
  return { access, assignment, policy };
}

export async function acknowledgePolicy(access: WorkspaceAccess, selected: AssignedPolicy, requestId: string, signal: AbortSignal) {
  const body: Acknowledge = { workspaceId: access.workspaceId, memberId: access.memberId, requestId, revisionDigest: selected.policy.revisionDigest };
  const { payload, status } = await participantRequest(`${assignedPath}/${encodeURIComponent(selected.assignment.id)}/acknowledge`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  const assignment = decodeAssignment(payload.assignment);
  if ((status !== 200 && status !== 201) || !sameAssignment(assignment, selected.assignment, access)
    || assignment.acknowledgedAt === null) throw new ControlScopeError();
  return assignment;
}
