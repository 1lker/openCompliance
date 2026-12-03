import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { isManualEvidence, type EvidenceMetadata, type ManualEvidence } from "./manualEvidenceTransport";
import { ControlScopeError, isControlDate, requestControlResponse, type Control } from "./transport";

type CreateRequest = paths["/api/controls/{id}/evidence-requests"]["post"]["requestBody"]["content"]["application/json"];
type SubmitRequest = paths["/api/controls/{id}/evidence-requests/{evidence_request_id}/submit"]["post"]["requestBody"]["content"]["application/json"];
export type EvidenceRequest = components["schemas"]["EvidenceRequest"];
export type RequestDraft = Pick<CreateRequest, "assigneeMemberId" | "prompt" | "dueOn">;
export type EvidenceChoice = { kind: "existing"; evidence: ManualEvidence } | ({ kind: "record" } & EvidenceMetadata);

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

function decodeEvidenceRequest(value: unknown, expectedControlId: string): EvidenceRequest {
  const { id, controlId, controlRevision, controlTitle, prompt, assigneeMemberId, assigneeActive,
    dueOn, requestedAt, requestedByMemberId, status, overdue, submission } = record(value);
  if (!isProgramRecordId(id) || controlId !== expectedControlId || typeof controlRevision !== "number"
    || !Number.isInteger(controlRevision) || controlRevision < 1 || controlRevision > 2147483647
    || !validText(controlTitle, 160) || !validText(prompt, 2000) || !isValidMemberId(assigneeMemberId)
    || !isValidMemberId(requestedByMemberId) || !isControlDate(dueOn) || !timestamp(requestedAt)
    || typeof overdue !== "boolean" || typeof assigneeActive !== "boolean") throw new ControlScopeError();
  const base = { id, controlId, controlRevision, controlTitle, prompt, assigneeMemberId, assigneeActive,
    dueOn, requestedAt, requestedByMemberId, overdue };
  if (status === "open" && submission === null) return { ...base, status, submission };
  if (status !== "submitted" || overdue) throw new ControlScopeError();
  const { submittedAt, submittedByMemberId, evidence } = record(submission);
  if (!timestamp(submittedAt) || submittedByMemberId !== assigneeMemberId || !isManualEvidence(evidence)
    || !isProgramRecordId(evidence.id) || evidence.controlRevision !== controlRevision) throw new ControlScopeError();
  return { ...base, status, submission: { submittedAt, submittedByMemberId, evidence } };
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

async function writeRequest(path: string, access: WorkspaceAccess, controlId: string, body: CreateRequest | SubmitRequest, signal: AbortSignal) {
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

export async function submitEvidenceRequest(access: WorkspaceAccess, request: EvidenceRequest, choice: EvidenceChoice, requestId: string, signal: AbortSignal) {
  const path = `${requestsPath(request.controlId)}/${encodeURIComponent(request.id)}/submit`;
  const submission = choice.kind === "existing" ? { kind: "existing" as const, manualEvidenceId: choice.evidence.id } : choice;
  const result = await writeRequest(path, access, request.controlId, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, submission,
  }, signal);
  const receipt = result.submission;
  if (result.id !== request.id || result.controlRevision !== request.controlRevision || result.controlTitle !== request.controlTitle
    || result.prompt !== request.prompt || result.dueOn !== request.dueOn || result.requestedAt !== request.requestedAt
    || result.requestedByMemberId !== request.requestedByMemberId || result.assigneeMemberId !== request.assigneeMemberId
    || !receipt || receipt.submittedByMemberId !== access.memberId) throw new ControlScopeError();
  const { evidence } = receipt;
  if (choice.kind === "existing"
    ? evidence.id !== choice.evidence.id || !sameMetadata(evidence, choice.evidence)
      || evidence.recordedAt !== choice.evidence.recordedAt || evidence.submittedByMemberId !== choice.evidence.submittedByMemberId
    : !sameMetadata(evidence, choice) || evidence.submittedByMemberId !== access.memberId) throw new ControlScopeError();
  return result;
}
