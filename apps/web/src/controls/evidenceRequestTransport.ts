import { ApiError, type WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { isManualEvidence, type EvidenceMetadata, type ManualEvidence } from "./manualEvidenceTransport";
import { ControlScopeError, isControlDate, requestControlResponse, type Control } from "./transport";
import type { PersonRecord } from "../ui/Person";

type CreateRequest = paths["/api/controls/{id}/evidence-requests"]["post"]["requestBody"]["content"]["application/json"];
type SubmitRequest = paths["/api/controls/{id}/evidence-requests/{evidence_request_id}/submit"]["post"]["requestBody"]["content"]["application/json"];
type ReviewRequest = paths["/api/controls/{id}/evidence-requests/{evidence_request_id}/review"]["post"]["requestBody"]["content"]["application/json"];
type Schemas = components["schemas"];
type Submission = Omit<Schemas["EvidenceRequestSubmission"], "submittedBy">
  & Partial<Pick<Schemas["EvidenceRequestSubmission"], "submittedBy">>;
type Review = Omit<Schemas["EvidenceRequestReview"], "reviewedBy">
  & Partial<Pick<Schemas["EvidenceRequestReview"], "reviewedBy">>;
/** The people by name (`assignee`, `requestedBy`, `submittedBy`, `reviewedBy`) are absent from older releases, which send only member IDs. */
export type EvidenceRequest = Omit<Schemas["EvidenceRequest"], "assignee" | "requestedBy" | "submission" | "review">
  & Partial<Pick<Schemas["EvidenceRequest"], "assignee" | "requestedBy">>
  & { submission: Submission | null; review?: Review };
export type RequestDraft = Pick<CreateRequest, "assigneeMemberId" | "prompt" | "dueOn">;
export type EvidenceChoice = { kind: "existing"; evidence: ManualEvidence } | ({ kind: "record" } & EvidenceMetadata);
export type ReviewDraft = ReviewRequest["review"];
export type RequestRelation = "parent" | "followUp";

function requestsPath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/evidence-requests`;
}

function record(value: unknown) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ControlScopeError();
  return value as Record<string, unknown>;
}

function timestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function validText(value: unknown, max: number): value is string {
  return typeof value === "string" && value.length > 0 && !value.includes("\0") && [...value].length <= max;
}

function decodeAssignee(value: unknown, memberId: string): EvidenceRequest["assignee"] {
  if (value === undefined) return undefined;
  const person = decodePerson(value, memberId);
  if (!person) throw new ControlScopeError();
  return person;
}

/** A person the request names, when the release sends one; it must be the member the request records. */
function decodePerson(value: unknown, memberId: string): PersonRecord | undefined {
  if (value === undefined) return undefined;
  const { id, displayName, active } = record(value);
  if (id !== memberId || typeof displayName !== "string" || (active !== undefined && typeof active !== "boolean")) {
    throw new ControlScopeError();
  }
  return active === undefined ? { id: memberId, displayName } : { id: memberId, displayName, active };
}

function decodePeriod(value: unknown): EvidenceRequest["period"] {
  if (value == null) return undefined;
  const { start, end, reassignedFromMemberId } = record(value);
  if (!isControlDate(start) || !isControlDate(end) || start > end
    || !(reassignedFromMemberId === null || isValidMemberId(reassignedFromMemberId))) throw new ControlScopeError();
  return { start, end, reassignedFromMemberId };
}

function decodeEvidenceRequest(value: unknown, expectedControlId: string): EvidenceRequest {
  const { id, controlId, controlRevision, controlTitle, prompt, assigneeMemberId, assigneeActive, assignee: rawAssignee,
    dueOn, requestedAt, requestedByMemberId, requestedBy: rawRequestedBy, status, overdue, submission, review, followsUpOn,
    period: rawPeriod } = record(value);
  if (!isProgramRecordId(id) || controlId !== expectedControlId || typeof controlRevision !== "number"
    || !Number.isInteger(controlRevision) || controlRevision < 1 || controlRevision > 2147483647
    || !validText(controlTitle, 160) || !validText(prompt, 2000) || !isValidMemberId(assigneeMemberId)
    || !isValidMemberId(requestedByMemberId) || !isControlDate(dueOn) || !timestamp(requestedAt)
    || typeof overdue !== "boolean" || typeof assigneeActive !== "boolean") throw new ControlScopeError();
  let parent: EvidenceRequest["followsUpOn"];
  if (followsUpOn != null) {
    const { requestId, manualEvidenceId } = record(followsUpOn);
    if (!isProgramRecordId(requestId) || BigInt(requestId) >= BigInt(id) || !isProgramRecordId(manualEvidenceId)) {
      throw new ControlScopeError();
    }
    parent = { requestId, manualEvidenceId };
  }
  const assignee = decodeAssignee(rawAssignee, assigneeMemberId);
  const requestedBy = decodePerson(rawRequestedBy, requestedByMemberId);
  const period = decodePeriod(rawPeriod);
  const base = { id, controlId, controlRevision, controlTitle, prompt, assigneeMemberId, assigneeActive,
    ...(assignee && { assignee }), dueOn, requestedAt, requestedByMemberId, ...(requestedBy && { requestedBy }), overdue,
    ...(parent && { followsUpOn: parent }), ...(period && { period }) };
  if (status === "open" && submission === null && review == null) return { ...base, status, submission };
  if (status !== "submitted" || overdue) throw new ControlScopeError();
  const { submittedAt, submittedByMemberId, submittedBy: rawSubmittedBy, evidence } = record(submission);
  if (!timestamp(submittedAt) || submittedByMemberId !== assigneeMemberId || !isManualEvidence(evidence)
    || !isProgramRecordId(evidence.id) || evidence.controlRevision !== controlRevision) throw new ControlScopeError();
  const submittedBy = decodePerson(rawSubmittedBy, submittedByMemberId);
  const submitted: EvidenceRequest = { ...base, status,
    submission: { submittedAt, submittedByMemberId, ...(submittedBy && { submittedBy }), evidence } };
  if (review == null) return submitted;
  const { decision, reason, manualEvidenceId, reviewedAt, reviewedByMemberId, reviewedBy: rawReviewedBy, followUpRequestId } = record(review);
  if (!validText(reason, 2000) || manualEvidenceId !== evidence.id || !timestamp(reviewedAt) || !isValidMemberId(reviewedByMemberId)) {
    throw new ControlScopeError();
  }
  const reviewedBy = decodePerson(rawReviewedBy, reviewedByMemberId);
  if (decision === "accepted" && followUpRequestId === null) {
    return { ...submitted, review: { decision, reason, manualEvidenceId, reviewedAt, reviewedByMemberId, ...(reviewedBy && { reviewedBy }), followUpRequestId } };
  }
  if (decision !== "follow_up_requested" || !isProgramRecordId(followUpRequestId) || BigInt(followUpRequestId) <= BigInt(id)) {
    throw new ControlScopeError();
  }
  return { ...submitted, review: { decision, reason, manualEvidenceId, reviewedAt, reviewedByMemberId, ...(reviewedBy && { reviewedBy }), followUpRequestId } };
}

export function listEvidenceRequests(access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(requestsPath(controlId), "requests", (value) => decodeEvidenceRequest(value, controlId), access, before, signal);
}

export function listCustodyEvidence(access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal) {
  const path = `/api/controls/${encodeURIComponent(controlId)}/manual-evidence`;
  return listProgramRecords(path, "evidence", (value) => {
    if (!isManualEvidence(value) || !isProgramRecordId(value.id)) throw new ControlScopeError();
    return value;
  }, access, before, signal);
}

async function writeRequest(path: string, access: WorkspaceAccess, controlId: string, body: CreateRequest | SubmitRequest | ReviewRequest, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return decodeEvidenceRequest(payload.request, controlId);
}

export async function createEvidenceRequest(access: WorkspaceAccess, control: Control, draft: RequestDraft, requestId: string, signal: AbortSignal) {
  const result = await writeRequest(requestsPath(control.id), access, control.id, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision: control.revision, ...draft,
  }, signal);
  if (result.controlRevision !== control.revision || result.controlTitle !== control.title || result.requestedByMemberId !== access.memberId
    || result.assigneeMemberId !== draft.assigneeMemberId || result.prompt !== draft.prompt || result.dueOn !== draft.dueOn) {
    throw new ControlScopeError();
  }
  return result;
}

function sameMetadata(left: EvidenceMetadata, right: EvidenceMetadata) {
  return left.title === right.title && left.documentReference === right.documentReference
    && left.documentDigest === right.documentDigest && left.evidenceOn === right.evidenceOn;
}

function sameEvidence(left: ManualEvidence, right: ManualEvidence) {
  return left.id === right.id && left.controlRevision === right.controlRevision && sameMetadata(left, right)
    && left.recordedAt === right.recordedAt && left.submittedByMemberId === right.submittedByMemberId;
}

function sameRequest(left: EvidenceRequest, right: EvidenceRequest) {
  return left.id === right.id && left.controlId === right.controlId && left.controlRevision === right.controlRevision
    && left.controlTitle === right.controlTitle && left.prompt === right.prompt && left.dueOn === right.dueOn
    && left.requestedAt === right.requestedAt && left.requestedByMemberId === right.requestedByMemberId
    && left.assigneeMemberId === right.assigneeMemberId && left.followsUpOn?.requestId === right.followsUpOn?.requestId
    && left.followsUpOn?.manualEvidenceId === right.followsUpOn?.manualEvidenceId;
}

function sameSubmission(original: EvidenceRequest, actual: EvidenceRequest) {
  return original.submission && actual.submission && original.submission.submittedAt === actual.submission.submittedAt
    && original.submission.submittedByMemberId === actual.submission.submittedByMemberId
    && sameEvidence(original.submission.evidence, actual.submission.evidence);
}

export async function submitEvidenceRequest(access: WorkspaceAccess, request: EvidenceRequest, choice: EvidenceChoice, requestId: string, signal: AbortSignal) {
  const path = `${requestsPath(request.controlId)}/${encodeURIComponent(request.id)}/submit`;
  const submission = choice.kind === "existing" ? { kind: "existing" as const, manualEvidenceId: choice.evidence.id } : choice;
  const result = await writeRequest(path, access, request.controlId, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, submission,
  }, signal);
  const receipt = result.submission;
  if (!sameRequest(request, result) || !receipt || receipt.submittedByMemberId !== access.memberId) throw new ControlScopeError();
  const { evidence } = receipt;
  if (choice.kind === "existing"
    ? !sameEvidence(evidence, choice.evidence)
    : !sameMetadata(evidence, choice) || evidence.submittedByMemberId !== access.memberId) throw new ControlScopeError();
  return result;
}

export async function readEvidenceRequest(access: WorkspaceAccess, controlId: string, id: string, signal: AbortSignal) {
  const { status, payload } = await requestControlResponse(`${requestsPath(controlId)}/${encodeURIComponent(id)}`, access, { signal });
  const request = decodeEvidenceRequest(payload.request, controlId);
  if (status !== 200 || request.id !== id) throw new ControlScopeError();
  return request;
}

export async function readReviewSubject(access: WorkspaceAccess, original: EvidenceRequest, signal: AbortSignal) {
  const current = await readEvidenceRequest(access, original.controlId, original.id, signal);
  if (!sameRequest(original, current) || !sameSubmission(original, current)) throw new ControlScopeError();
  return current;
}

export async function readRelatedRequest(access: WorkspaceAccess, source: EvidenceRequest, relation: RequestRelation, signal: AbortSignal) {
  const id = relation === "parent" ? source.followsUpOn?.requestId : source.review?.followUpRequestId;
  if (!id) throw new ControlScopeError();
  const target = await readEvidenceRequest(access, source.controlId, id, signal);
  if (target.controlRevision !== source.controlRevision || target.controlTitle !== source.controlTitle) throw new ControlScopeError();
  const [parent, child] = relation === "parent" ? [target, source] : [source, target];
  if (parent.review?.followUpRequestId !== child.id || child.followsUpOn?.requestId !== parent.id
    || child.followsUpOn.manualEvidenceId !== parent.review.manualEvidenceId
    || child.requestedByMemberId !== parent.review.reviewedByMemberId) throw new ControlScopeError();
  return target;
}

export async function reviewEvidenceRequest(access: WorkspaceAccess, request: EvidenceRequest, review: ReviewDraft, requestId: string, signal: AbortSignal) {
  const manualEvidenceId = request.submission?.evidence.id;
  if (!manualEvidenceId) throw new ControlScopeError();
  const path = `${requestsPath(request.controlId)}/${encodeURIComponent(request.id)}/review`;
  const result = await writeRequest(path, access, request.controlId, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, manualEvidenceId, review,
  }, signal);
  if (!sameRequest(request, result) || !sameSubmission(request, result) || result.review?.manualEvidenceId !== manualEvidenceId
    || result.review.reviewedByMemberId !== access.memberId || result.review.decision !== review.kind
    || result.review.reason !== review.reason) throw new ControlScopeError();
  if (review.kind === "follow_up_requested") {
    const child = await readRelatedRequest(access, result, "followUp", signal).catch((failure: unknown) => {
      if (failure instanceof ApiError && failure.status === 404) throw new ControlScopeError();
      throw failure;
    });
    const { assigneeMemberId, prompt, dueOn } = review.followUp;
    if (child.assigneeMemberId !== assigneeMemberId || child.prompt !== prompt || child.dueOn !== dueOn) {
      throw new ControlScopeError();
    }
  }
  return result;
}
