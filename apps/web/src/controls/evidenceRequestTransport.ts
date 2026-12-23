import { translate } from "../i18n/controlsFrameworks";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { declaredContentType, sha256, type Classification } from "../evidence-documents/transport";
import type { components, paths } from "../generated/schema";
import { isProgramRecordId, listProgramRecords } from "../program-scope/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord, isTimestamp, isValidText } from "../shared/decoders";
import { TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import type { PersonRecord } from "../ui/Person";
import { isManualEvidence, isStoredFile, isValidDocumentReference, type EvidenceMetadata, type ManualEvidence } from "./manualEvidenceTransport";
import { ControlScopeError, isControlDate, requestWorkspaceRoleResponse, type Control } from "./transport";

type CreateRequest = paths["/api/controls/{id}/evidence-requests"]["post"]["requestBody"]["content"]["application/json"];
type BulkCreateRequest = paths["/api/controls/evidence-requests"]["post"]["requestBody"]["content"]["application/json"];
type SubmitRequest = paths["/api/controls/{id}/evidence-requests/{evidence_request_id}/submit"]["post"]["requestBody"]["content"]["application/json"];
type ReviewRequest = paths["/api/controls/{id}/evidence-requests/{evidence_request_id}/review"]["post"]["requestBody"]["content"]["application/json"];
type ReassignRequest = paths["/api/controls/{id}/evidence-requests/{evidence_request_id}/reassign"]["post"]["requestBody"]["content"]["application/json"];
type Schemas = components["schemas"];
type Submission = Omit<Schemas["EvidenceRequestSubmission"], "submittedBy" | "document">
  & Partial<Pick<Schemas["EvidenceRequestSubmission"], "submittedBy" | "document">>;
type SubmittedEvidence = Schemas["SubmittedEvidence"];
type Review = Omit<Schemas["EvidenceRequestReview"], "reviewedBy" | "independent">
  & Partial<Pick<Schemas["EvidenceRequestReview"], "reviewedBy" | "independent">>;
export type RequestAttempt = { submission: Submission; review: Review };
export type RequestReassignment = Schemas["EvidenceRequestReassignment"];
export type RequestDueDateChange = Schemas["EvidenceRequestDueDateChange"];
/**
 * The people by name (`assignee`, `requestedBy`, `submittedBy`, `reviewedBy`), earlier attempts, reassignments and due date
 * changes are absent from older releases, which send only member IDs.
 */
export type EvidenceRequest = Omit<Schemas["EvidenceRequest"],
  "assignee" | "requestedBy" | "submission" | "review" | "history" | "reassignments" | "dueDateChanges">
  & Partial<Pick<Schemas["EvidenceRequest"], "assignee" | "requestedBy">>
  & {
    submission: Submission | null; review?: Review; history?: RequestAttempt[]; reassignments?: RequestReassignment[];
    dueDateChanges?: RequestDueDateChange[];
  };
export type RequestDraft = Pick<CreateRequest, "assigneeMemberId" | "prompt" | "dueOn">;
/** The period a submission says it covers, when the request names none. */
export type DeclaredPeriod = { coversFrom?: string; coversTo?: string };
export type EvidenceChoice = { kind: "existing"; evidence: ManualEvidence }
  | ({ kind: "record" } & EvidenceMetadata & DeclaredPeriod)
  | ({ kind: "document"; file: File; title: string; classification: Classification; evidenceOn: string } & DeclaredPeriod);
export type ReviewDraft = ReviewRequest["review"];
type Keyed = { key: string; id: string };
export type SubmissionIds = { submission: Keyed; upload: Keyed };
export type RequestRelation = "parent" | "followUp";

/** Query keys for individual evidence request details (e.g. `EvidenceRequestPeek`), scoped to the signed-in session. */
export const evidenceRequestKeys = {
  all: (access: WorkspaceAccess) => ["evidence-request", ...sessionScopeKey(access)] as const,
  control: (access: WorkspaceAccess, controlId: string) => [...evidenceRequestKeys.all(access), controlId] as const,
  detail: (access: WorkspaceAccess, controlId: string, id: string) =>
    [...evidenceRequestKeys.control(access, controlId), id] as const,
  defaultAssignee: (access: WorkspaceAccess, controlId: string) =>
    ["evidence-request-default", ...sessionScopeKey(access), controlId] as const,
};

/** The member a new evidence request on a control is offered first, and why. */
export type DefaultAssignee = {
  memberId: string;
  person: PersonRecord;
  source: Schemas["DefaultAssigneeSource"];
  responsibilityName?: string;
};

const DEFAULT_SOURCES = new Set<unknown>(["control_assignee", "responsibility", "control_owner"] satisfies Schemas["DefaultAssigneeSource"][]);

/**
 * The default assignee of a new evidence request on a control: the control's evidence assignee, else the holder of
 * its responsibility, else its owner; null when none of them may be asked for evidence.
 */
export async function readEvidenceRequestDefault(access: WorkspaceAccess, controlId: string, signal: AbortSignal): Promise<DefaultAssignee | null> {
  const { status, payload } = await requestAs(`/api/controls/${encodeURIComponent(controlId)}/evidence-request-default`, access, { signal });
  if (status !== 200) throw new ControlScopeError();
  if (payload.assignee === null) return null;
  const { memberId, person: rawPerson, source, responsibilityName } = record(payload.assignee);
  if (!isValidMemberId(memberId) || !DEFAULT_SOURCES.has(source)
    || !(responsibilityName === undefined || typeof responsibilityName === "string")) throw new ControlScopeError();
  const person = decodePerson(rawPerson, memberId);
  if (!person) throw new ControlScopeError();
  return { memberId, person, source: source as DefaultAssignee["source"], ...(responsibilityName !== undefined && { responsibilityName }) };
}

function requestsPath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/evidence-requests`;
}

function record(value: unknown) {
  if (!isRecord(value)) throw new ControlScopeError();
  return value;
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
  const { start, end, reassignedFromMemberId, covered } = record(value);
  if (!isControlDate(start) || !isControlDate(end) || start > end || typeof covered !== "boolean"
    || !(reassignedFromMemberId === null || isValidMemberId(reassignedFromMemberId))) throw new ControlScopeError();
  return { start, end, reassignedFromMemberId, covered };
}

/** Every decision a reviewer can record on a submission. */
export const REVIEW_DECISIONS = new Set<unknown>(["accepted", "follow_up_requested", "returned", "rejected"]);

const digest = /^sha256:[a-f0-9]{64}$/;

/** What a submission proposes as evidence, on the request's control revision. */
function decodeSubmittedEvidence(value: unknown, controlRevision: number): SubmittedEvidence {
  const evidence = record(value);
  const { title, documentReference, documentDigest, evidenceOn, coversFrom, coversTo, validUntil, recordedAt } = evidence;
  const optionalDate = (day: unknown) => day == null || isControlDate(day);
  if (evidence.controlRevision !== controlRevision || !isValidText(title, TITLE_MAX)
    || typeof documentReference !== "string" || !isValidDocumentReference(documentReference)
    || !(documentDigest === null || (typeof documentDigest === "string" && digest.test(documentDigest))) || !isControlDate(evidenceOn)
    || !isTimestamp(recordedAt) || ![coversFrom, coversTo, validUntil].every(optionalDate)) throw new ControlScopeError();
  return evidence as SubmittedEvidence;
}

function decodeSubmission(value: unknown, controlRevision: number): Submission {
  const { attempt, submittedAt, submittedByMemberId, submittedBy: rawSubmittedBy, manualEvidenceId, evidence: rawEvidence,
    document } = record(value);
  if (!isTimestamp(submittedAt) || !isValidMemberId(submittedByMemberId)
    || !(manualEvidenceId === null || isProgramRecordId(manualEvidenceId))
    || typeof attempt !== "number" || !Number.isInteger(attempt) || attempt < 1
    || (document !== undefined && !isStoredFile(document))) throw new ControlScopeError();
  const evidence = decodeSubmittedEvidence(rawEvidence, controlRevision);
  const submittedBy = decodePerson(rawSubmittedBy, submittedByMemberId);
  return { attempt, submittedAt, submittedByMemberId, ...(submittedBy && { submittedBy }), manualEvidenceId, evidence,
    ...(document !== undefined && { document }) };
}

/** Accepting, with or without a follow-up, makes the submission control evidence; a return or rejection never does. */
function accepts(decision: unknown) {
  return decision === "accepted" || decision === "follow_up_requested";
}

function decodeReview(value: unknown, requestId: string, submission: Submission): Review {
  const { decision, reason, manualEvidenceId, reviewedAt, reviewedByMemberId, reviewedBy: rawReviewedBy, followUpRequestId,
    independent } = record(value);
  const evidence = accepts(decision)
    ? isProgramRecordId(manualEvidenceId) && manualEvidenceId === submission.manualEvidenceId
    : manualEvidenceId === null;
  if (!REVIEW_DECISIONS.has(decision) || !isValidText(reason, TEXT_MAX) || !evidence || !isTimestamp(reviewedAt)
    || !isValidMemberId(reviewedByMemberId) || (independent !== undefined && typeof independent !== "boolean")) {
    throw new ControlScopeError();
  }
  const followsUp = decision === "follow_up_requested";
  if (followsUp ? !isProgramRecordId(followUpRequestId) || BigInt(followUpRequestId) <= BigInt(requestId) : followUpRequestId !== null) {
    throw new ControlScopeError();
  }
  const reviewedBy = decodePerson(rawReviewedBy, reviewedByMemberId);
  return { decision: decision as Review["decision"], reason, manualEvidenceId: manualEvidenceId as string | null, reviewedAt,
    reviewedByMemberId, ...(reviewedBy && { reviewedBy }), followUpRequestId: followUpRequestId as string | null,
    ...(typeof independent === "boolean" && { independent }) };
}

/** A person a change names, whose ID is the member the change records. */
function decodeNamedPerson(raw: unknown) {
  const { id } = record(raw);
  if (!isValidMemberId(id)) throw new ControlScopeError();
  const decoded = decodePerson(raw, id);
  if (!decoded) throw new ControlScopeError();
  return decoded;
}

function decodeReassignment(value: unknown): RequestReassignment {
  const { from, to, reason, reassignedAt, reassignedBy } = record(value);
  if (!isValidText(reason, TEXT_MAX) || !isTimestamp(reassignedAt)) throw new ControlScopeError();
  return { from: decodeNamedPerson(from), to: decodeNamedPerson(to), reason, reassignedAt, reassignedBy: decodeNamedPerson(reassignedBy) };
}

function decodeDueDateChange(value: unknown): RequestDueDateChange {
  const { fromDueOn, toDueOn, reason, changedAt, changedBy } = record(value);
  if (!isControlDate(fromDueOn) || !isControlDate(toDueOn) || !isValidText(reason, TEXT_MAX) || !isTimestamp(changedAt)) {
    throw new ControlScopeError();
  }
  return { fromDueOn, toDueOn, reason, changedAt, changedBy: decodeNamedPerson(changedBy) };
}

function decodeEvidenceRequest(value: unknown, expectedControlId: string): EvidenceRequest {
  const { id, controlId, controlRevision, controlTitle, prompt, assigneeMemberId, assigneeActive, assignee: rawAssignee,
    dueOn, requestedAt, requestedByMemberId, requestedBy: rawRequestedBy, status, overdue, submission, review, followsUpOn,
    period: rawPeriod, history: rawHistory, reassignments: rawReassignments, dueDateChanges: rawDueDateChanges } = record(value);
  if (!isProgramRecordId(id) || controlId !== expectedControlId || typeof controlRevision !== "number"
    || !Number.isInteger(controlRevision) || controlRevision < 1 || controlRevision > 2147483647
    || !isValidText(controlTitle, TITLE_MAX) || !isValidText(prompt, TEXT_MAX) || !isValidMemberId(assigneeMemberId)
    || !isValidMemberId(requestedByMemberId) || !isControlDate(dueOn) || !isTimestamp(requestedAt)
    || typeof overdue !== "boolean" || typeof assigneeActive !== "boolean"
    || (rawHistory !== undefined && !Array.isArray(rawHistory))
    || (rawReassignments !== undefined && !Array.isArray(rawReassignments))
    || (rawDueDateChanges !== undefined && !Array.isArray(rawDueDateChanges))) throw new ControlScopeError();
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
  const history = rawHistory?.map((attempt: unknown) => {
    const earlier = record(attempt);
    const decoded = decodeSubmission(earlier.submission, controlRevision);
    return { submission: decoded, review: decodeReview(earlier.review, id, decoded) };
  });
  const reassignments = rawReassignments?.map(decodeReassignment);
  const dueDateChanges = rawDueDateChanges?.map(decodeDueDateChange);
  const base = { id, controlId, controlRevision, controlTitle, prompt, assigneeMemberId, assigneeActive,
    ...(assignee && { assignee }), dueOn, requestedAt, requestedByMemberId, ...(requestedBy && { requestedBy }), overdue,
    ...(parent && { followsUpOn: parent }), ...(period && { period }), ...(history && { history }),
    ...(reassignments && { reassignments }), ...(dueDateChanges && { dueDateChanges }) };
  if (status === "open" && submission === null && review == null) return { ...base, status, submission };
  const decoded = decodeSubmission(submission, controlRevision);
  const decision = review == null ? undefined : decodeReview(review, id, decoded);
  if (status === "returned" && decision?.decision === "returned") return { ...base, status, submission: decoded, review: decision };
  if (status !== "submitted" || overdue || decision?.decision === "returned") throw new ControlScopeError();
  return { ...base, status, submission: decoded, ...(decision && { review: decision }) };
}

/**
 * Whether the request waits for its assignee: nothing submitted yet, or the last submission came back to them, and
 * evidence does not cover the period it asks for yet.
 */
export function awaitsSubmission(request: EvidenceRequest) {
  return (request.status === "open" || request.status === "returned") && !request.period?.covered;
}

/** Whether evidence on the control covers the period the request asks for before its assignee answered, which closes it. */
export function coveredBeforeAnswer(request: EvidenceRequest) {
  return (request.status === "open" || request.status === "returned") && Boolean(request.period?.covered);
}

/** What a refused change to a request that no longer waits for evidence says: evidence covered its period, or a submission answered it. */
export function closedRequestMessage(covered: boolean) {
  return covered ? translate("alreadyCoveredByOtherEvidence") : translate("evidenceIsAlreadySubmitted");
}

/** Operators and participants each read requests through their own role; any other role holds no requests. */
function requestAs(path: string, access: WorkspaceAccess, options: RequestInit) {
  if (access.role !== "operator" && access.role !== "participant") throw new ControlScopeError();
  return requestWorkspaceRoleResponse(path, access, access.role, options);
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

async function writeRequest(path: string, access: WorkspaceAccess, controlId: string,
  body: CreateRequest | SubmitRequest | ReviewRequest | ReassignRequest, signal: AbortSignal) {
  const { payload, status } = await requestAs(path, access, {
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

export async function bulkCreateEvidenceRequests(
  access: WorkspaceAccess,
  controlIds: readonly string[],
  draft: RequestDraft,
  requestId: string,
  signal: AbortSignal,
): Promise<EvidenceRequest[]> {
  const body: BulkCreateRequest = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    controlIds: [...controlIds],
    ...draft,
  };
  const { payload, status } = await requestAs("/api/controls/evidence-requests", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if ((status !== 200 && status !== 201) || !Array.isArray(payload.requests) || payload.requests.length !== controlIds.length) {
    throw new ControlScopeError();
  }
  return payload.requests.map((item, index) => {
    const decoded = decodeEvidenceRequest(item, controlIds[index]!);
    if (decoded.requestedByMemberId !== access.memberId
      || decoded.assigneeMemberId !== draft.assigneeMemberId
      || decoded.prompt !== draft.prompt
      || decoded.dueOn !== draft.dueOn) {
      throw new ControlScopeError();
    }
    return decoded;
  });
}

function sameMetadata(left: EvidenceMetadata, right: EvidenceMetadata) {
  return left.title === right.title && left.documentReference === right.documentReference
    && (left.documentDigest ?? null) === (right.documentDigest ?? null) && left.evidenceOn === right.evidenceOn;
}

function sameEvidence(left: SubmittedEvidence, right: SubmittedEvidence) {
  return left.controlRevision === right.controlRevision && sameMetadata(left, right) && left.recordedAt === right.recordedAt;
}

function sameRequest(left: EvidenceRequest, right: EvidenceRequest) {
  return left.id === right.id && left.controlId === right.controlId && left.controlRevision === right.controlRevision
    && left.controlTitle === right.controlTitle && left.prompt === right.prompt && left.dueOn === right.dueOn
    && left.requestedAt === right.requestedAt && left.requestedByMemberId === right.requestedByMemberId
    && left.assigneeMemberId === right.assigneeMemberId && left.followsUpOn?.requestId === right.followsUpOn?.requestId
    && left.followsUpOn?.manualEvidenceId === right.followsUpOn?.manualEvidenceId;
}

function sameSubmission(original: EvidenceRequest, actual: EvidenceRequest) {
  return original.submission && actual.submission && original.submission.attempt === actual.submission.attempt
    && original.submission.submittedAt === actual.submission.submittedAt
    && original.submission.submittedByMemberId === actual.submission.submittedByMemberId
    && sameEvidence(original.submission.evidence, actual.submission.evidence);
}

function requestPath(request: EvidenceRequest, action: string) {
  return `${requestsPath(request.controlId)}/${encodeURIComponent(request.id)}/${action}`;
}

/** Stores the file as a private document for this request; the same request ID returns the stored upload. */
async function uploadRequestFile(access: WorkspaceAccess, request: EvidenceRequest,
  choice: Extract<EvidenceChoice, { kind: "document" }>, requestId: string, signal: AbortSignal) {
  const bytes = await choice.file.arrayBuffer();
  const params = new URLSearchParams({ workspaceId: access.workspaceId, memberId: access.memberId, requestId,
    title: choice.title, classification: choice.classification, fileName: choice.file.name, sha256: await sha256(bytes) });
  const response = await fetch(`${requestPath(request, "documents")}?${params}`, {
    method: "POST", cache: "no-store", headers: { "Content-Type": declaredContentType(choice.file) || "application/octet-stream" },
    body: bytes, signal,
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  const { document, version } = record(payload);
  const { id } = record(document);
  const { version: number } = record(version);
  if (!isProgramRecordId(id) || typeof number !== "number" || !Number.isInteger(number) || number < 1) throw new ControlScopeError();
  return { documentId: id, version: number };
}

function periodOf({ coversFrom, coversTo }: DeclaredPeriod) {
  return coversFrom && coversTo ? { coversFrom, coversTo } : {};
}

/**
 * Request IDs for a submission, kept while its input is unchanged: the submission is keyed by everything it sends, the stored
 * file only by the file and how it is filed, so a submission corrected after a refusal reuses the file already stored.
 */
export function submissionIds(previous: SubmissionIds | undefined, request: EvidenceRequest, choice: EvidenceChoice): SubmissionIds {
  const file = choice.kind === "document" ? [choice.file.name, choice.file.size, choice.file.lastModified] : null;
  const upload = JSON.stringify(choice.kind === "document"
    ? { id: request.id, file, title: choice.title, classification: choice.classification } : null);
  const submission = JSON.stringify({ id: request.id,
    choice: choice.kind === "existing" ? choice.evidence.id : choice.kind === "document" ? { ...choice, file } : choice });
  return {
    submission: previous?.submission.key === submission ? previous.submission : { key: submission, id: createRequestId() },
    upload: previous?.upload.key === upload ? previous.upload : { key: upload, id: createRequestId() },
  };
}

export async function submitEvidenceRequest(access: WorkspaceAccess, request: EvidenceRequest, choice: EvidenceChoice,
  ids: SubmissionIds, signal: AbortSignal) {
  const requestId = ids.submission.id;
  let submission: SubmitRequest["submission"];
  let stored: { documentId: string; version: number } | undefined;
  if (choice.kind === "existing") submission = { kind: "existing", manualEvidenceId: choice.evidence.id };
  else if (choice.kind === "record") {
    const { title, documentReference, documentDigest, evidenceOn } = choice;
    submission = { kind: "record", title, documentReference, documentDigest, evidenceOn, ...periodOf(choice) };
  } else {
    stored = await uploadRequestFile(access, request, choice, ids.upload.id, signal);
    submission = { kind: "document", title: choice.title, documentId: stored.documentId, version: stored.version,
      evidenceOn: choice.evidenceOn, ...periodOf(choice) };
  }
  const result = await writeRequest(requestPath(request, "submit"), access, request.controlId, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, submission,
  }, signal);
  const receipt = result.submission;
  if (!sameRequest(request, result) || !receipt || receipt.submittedByMemberId !== access.memberId) throw new ControlScopeError();
  const { evidence } = receipt;
  const matches = choice.kind === "existing"
    ? receipt.manualEvidenceId === choice.evidence.id && sameMetadata(evidence, choice.evidence)
      && evidence.recordedAt === choice.evidence.recordedAt
    : choice.kind === "record" ? sameMetadata(evidence, choice)
      : evidence.title === choice.title && evidence.evidenceOn === choice.evidenceOn
        && receipt.document?.documentId === stored?.documentId && receipt.document?.version === stored?.version;
  if (!matches) throw new ControlScopeError();
  return result;
}

export async function reassignEvidenceRequest(access: WorkspaceAccess, request: EvidenceRequest, assigneeMemberId: string,
  reason: string, requestId: string, signal: AbortSignal) {
  const result = await writeRequest(requestPath(request, "reassign"), access, request.controlId, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, assigneeMemberId, reason,
  }, signal);
  if (!sameRequest({ ...request, assigneeMemberId }, result)) throw new ControlScopeError();
  return result;
}

export async function readEvidenceRequest(access: WorkspaceAccess, controlId: string, id: string, signal: AbortSignal) {
  const { status, payload } = await requestAs(`${requestsPath(controlId)}/${encodeURIComponent(id)}`, access, { signal });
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
  const attempt = request.submission?.attempt;
  if (!attempt) throw new ControlScopeError();
  const result = await writeRequest(requestPath(request, "review"), access, request.controlId, {
    workspaceId: access.workspaceId, memberId: access.memberId, requestId, attempt, review,
  }, signal);
  if (!sameRequest(request, result) || !sameSubmission(request, result) || !result.review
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
