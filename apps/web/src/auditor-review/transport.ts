import { decodeCheckSource, decodeObservationIdentifiers, decodeSelfReported, type Check, type CheckStatus, type Observation, type WorkspaceAccess } from "../api";
import { isPersonOf, optionalPersonOf } from "../people/personRecord";
import {
  ReviewApiError,
  type CheckReview,
  type CreateFollowUpRequest,
  type DispositionRevision,
  type FollowUpResponse,
  type FollowUpResponseRequest,
  type FollowUpStatus,
  type ParsedMutationResult,
  type RecordedDisposition,
  type RecordDispositionRequest,
  type ReplayAcknowledgement,
  type ResolveFollowUpRequest,
  type ReviewDisposition,
  type ReviewedEvidenceReceipt,
  type ReviewFollowUp,
  type ReviewResponse,
  type ReviewRole,
} from "./types";

const checkStatuses = new Set<string>(["passed", "failed", "insufficient_evidence"]);

const recordedDispositions = new Set<string>([
  "accepted",
  "follow_up_requested",
  "exception_noted",
]);

const reviewDispositions = new Set<string>([
  "pending_review",
  "accepted",
  "follow_up_requested",
  "exception_noted",
]);

const followUpStatuses = new Set<string>(["open", "responded", "resolved", "superseded"]);
const reviewRoles = new Set<string>(["operator", "reviewer"]);
const revisionDigestPattern = /^sha256:[0-9a-f]{64}$/;
const validIdPattern = /^[a-z0-9_-]{1,64}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function isOptionalNullableString(value: unknown): value is string | null | undefined {
  return value === undefined || value === null || typeof value === "string";
}

function isOptionalNonEmptyNullableString(value: unknown): value is string | null | undefined {
  return value === undefined || value === null || isNonEmptyString(value);
}

function isValidTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isValidRevisionDigest(value: unknown): value is string {
  return typeof value === "string" && revisionDigestPattern.test(value);
}

function parseObservation(value: unknown): Observation {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.label !== "string"
    || typeof value.detail !== "string"
    || !isValidTimestamp(value.recordedAt)
    || typeof value.source !== "string"
  ) {
    throw new Error("Invalid check observation payload");
  }

  return {
    id: value.id,
    label: value.label,
    detail: value.detail,
    recordedAt: value.recordedAt,
    source: value.source,
    ...(value.identifiers !== undefined && value.identifiers !== null
      ? { identifiers: decodeObservationIdentifiers(value.identifiers) }
      : {}),
  };
}

function parseEvidenceCheck(value: unknown, expectedCheckId?: string): Check {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || (expectedCheckId !== undefined && value.id !== expectedCheckId)
    || typeof value.title !== "string"
    || typeof value.description !== "string"
    || !isNonEmptyString(value.repository)
    || !isValidTimestamp(value.checkedAt)
    || typeof value.status !== "string"
    || !checkStatuses.has(value.status)
    || typeof value.rule !== "string"
    || !Array.isArray(value.observations)
    || (value.bundleAvailable !== undefined
      && value.bundleAvailable !== null
      && typeof value.bundleAvailable !== "boolean")
  ) {
    throw new Error("Invalid reviewed evidence check payload");
  }

  return {
    id: value.id,
    title: value.title,
    description: value.description,
    repository: value.repository,
    checkedAt: value.checkedAt,
    status: value.status as CheckStatus,
    rule: value.rule,
    observations: value.observations.map(parseObservation),
    ...(value.bundleAvailable !== undefined ? { bundleAvailable: value.bundleAvailable } : {}),
    ...(value.source !== undefined && value.source !== null ? { source: decodeCheckSource(value.source) } : {}),
    ...(value.selfReported !== undefined && value.selfReported !== null
      ? { selfReported: decodeSelfReported(value.selfReported) }
      : {}),
  };
}

function parseDispositionRevision(value: unknown): DispositionRevision {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.revisionNumber !== "number"
    || !Number.isSafeInteger(value.revisionNumber)
    || value.revisionNumber < 1
    || typeof value.disposition !== "string"
    || !recordedDispositions.has(value.disposition)
    || typeof value.rationale !== "string"
    || !isNonEmptyString(value.reviewerMemberId)
    || !isPersonOf(value.reviewer, value.reviewerMemberId)
    || !isValidRevisionDigest(value.evidenceRevisionDigest)
    || !isValidTimestamp(value.recordedAt)
  ) {
    throw new Error("Invalid disposition revision payload");
  }

  return {
    id: value.id,
    revisionNumber: value.revisionNumber,
    disposition: value.disposition as RecordedDisposition,
    rationale: value.rationale,
    reviewerMemberId: value.reviewerMemberId,
    reviewer: value.reviewer,
    evidenceRevisionDigest: value.evidenceRevisionDigest,
    recordedAt: value.recordedAt,
  };
}

function parseFollowUpResponse(value: unknown): FollowUpResponse {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isNonEmptyString(value.authorMemberId)
    || !isPersonOf(value.author, value.authorMemberId)
    || typeof value.note !== "string"
    || !isOptionalNullableString(value.sourceReference)
    || !isValidTimestamp(value.recordedAt)
  ) {
    throw new Error("Invalid follow-up response payload");
  }

  return {
    id: value.id,
    authorMemberId: value.authorMemberId,
    author: value.author,
    note: value.note,
    sourceReference: value.sourceReference ?? null,
    recordedAt: value.recordedAt,
  };
}

function parseReviewFollowUp(value: unknown): ReviewFollowUp {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.status !== "string"
    || !followUpStatuses.has(value.status)
    || !isOptionalNonEmptyNullableString(value.observationId)
    || typeof value.prompt !== "string"
    || !isNonEmptyString(value.requestedByMemberId)
    || !isPersonOf(value.requestedBy, value.requestedByMemberId)
    || !isValidTimestamp(value.requestedAt)
    || !isValidRevisionDigest(value.evidenceRevisionDigest)
    || !Array.isArray(value.responses)
    || !isOptionalNonEmptyNullableString(value.resolvedByMemberId)
    || optionalPersonOf(value.resolvedBy, value.resolvedByMemberId) === undefined
    || (value.resolvedAt !== undefined && value.resolvedAt !== null && !isValidTimestamp(value.resolvedAt))
    || !isOptionalNullableString(value.resolutionNote)
  ) {
    throw new Error("Invalid follow-up payload");
  }

  return {
    id: value.id,
    status: value.status as FollowUpStatus,
    observationId: value.observationId ?? null,
    prompt: value.prompt,
    requestedByMemberId: value.requestedByMemberId,
    requestedBy: value.requestedBy,
    requestedAt: value.requestedAt,
    evidenceRevisionDigest: value.evidenceRevisionDigest,
    responses: value.responses.map(parseFollowUpResponse),
    resolvedByMemberId: value.resolvedByMemberId ?? null,
    resolvedBy: optionalPersonOf(value.resolvedBy, value.resolvedByMemberId) ?? null,
    resolvedAt: value.resolvedAt ?? null,
    resolutionNote: value.resolutionNote ?? null,
  };
}

function parseReviewResponse(value: unknown, expectedCheckId: string): ReviewResponse {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.workspaceId)
    || !isNonEmptyString(value.memberId)
    || typeof value.role !== "string"
    || !reviewRoles.has(value.role)
    || !isNonEmptyString(value.checkId)
    || value.checkId !== expectedCheckId
    || !isValidRevisionDigest(value.evidenceRevisionDigest)
    || typeof value.disposition !== "string"
    || !reviewDispositions.has(value.disposition)
    || !Array.isArray(value.dispositionHistory)
    || !Array.isArray(value.followUps)
  ) {
    throw new Error("Invalid check review payload");
  }

  const currentDisposition = value.currentDisposition === undefined || value.currentDisposition === null
    ? null
    : parseDispositionRevision(value.currentDisposition);

  const evidence = parseEvidenceCheck(value.evidence, expectedCheckId);

  return {
    workspaceId: value.workspaceId,
    memberId: value.memberId,
    role: value.role as ReviewRole,
    checkId: value.checkId,
    evidenceRevisionDigest: value.evidenceRevisionDigest,
    disposition: value.disposition as ReviewDisposition,
    currentDisposition,
    dispositionHistory: value.dispositionHistory.map(parseDispositionRevision),
    followUps: value.followUps.map(parseReviewFollowUp),
    evidence,
  };
}

function parseReplayAcknowledgement(
  value: unknown,
  expectedCheckId: string,
  expectedRequestId: string,
  expectedDigest: string,
): ReplayAcknowledgement {
  if (
    !isRecord(value)
    || value.kind !== "replay_acknowledged"
    || !isNonEmptyString(value.workspaceId)
    || !isNonEmptyString(value.memberId)
    || !isNonEmptyString(value.checkId)
    || value.checkId !== expectedCheckId
    || !isValidRevisionDigest(value.evidenceRevisionDigest)
    || value.evidenceRevisionDigest !== expectedDigest
    || !isNonEmptyString(value.requestId)
    || !validIdPattern.test(value.requestId)
    || value.requestId !== expectedRequestId
  ) {
    throw new Error("Invalid replay acknowledgement payload");
  }

  return {
    kind: "replay_acknowledged",
    workspaceId: value.workspaceId,
    memberId: value.memberId,
    checkId: value.checkId,
    evidenceRevisionDigest: value.evidenceRevisionDigest,
    requestId: value.requestId,
  };
}

function parseMutationResult(
  value: unknown,
  expectedCheckId: string,
  expectedRequestId: string,
  expectedDigest: string,
): ParsedMutationResult {
  if (isRecord(value) && value.kind === "replay_acknowledged") {
    return {
      kind: "acknowledged",
      acknowledgement: parseReplayAcknowledgement(
        value,
        expectedCheckId,
        expectedRequestId,
        expectedDigest,
      ),
    };
  }
  return { kind: "updated", response: parseReviewResponse(value, expectedCheckId) };
}

function parseReviewedEvidenceReceipt(
  value: unknown,
  expectedCheckId: string,
  expectedDigest: string,
): ReviewedEvidenceReceipt {
  if (
    !isRecord(value)
    || !isValidRevisionDigest(value.evidenceRevisionDigest)
    || value.evidenceRevisionDigest !== expectedDigest
    || (value.captureDigest !== undefined
      && value.captureDigest !== null
      && !isValidRevisionDigest(value.captureDigest))
  ) {
    throw new Error("Invalid reviewed evidence receipt payload");
  }

  return {
    evidenceRevisionDigest: value.evidenceRevisionDigest,
    evidence: parseEvidenceCheck(value.evidence, expectedCheckId),
    captureDigest: value.captureDigest ?? null,
  };
}

function canonicalEvidence(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalEvidence).join(",")}]`;
  if (isRecord(value)) return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalEvidence(value[key])}`).join(",")}}`;
  return JSON.stringify(value);
}

async function verifyReceiptWorkspace(workspaceId: string, value: unknown, receipt: ReviewedEvidenceReceipt) {
  if (!isRecord(value)) throw new Error("Invalid reviewed evidence receipt payload");
  const tuple = `[${JSON.stringify(workspaceId)},${canonicalEvidence(value.evidence)},${JSON.stringify(receipt.captureDigest ?? null)}]`;
  const bytes = new TextEncoder().encode(`oc-check-revision-v1\0${tuple}`);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  const digest = `sha256:${Array.from(new Uint8Array(hash), (byte) => byte.toString(16).padStart(2, "0")).join("")}`;
  if (digest !== receipt.evidenceRevisionDigest) throw new ReviewApiError(404, "receipt_digest_mismatch");
}

async function throwReviewError(response: Response): Promise<never> {
  let code: string | undefined;
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body.error === "string") code = body.error;
  } catch {
    // Non-JSON or empty error response; status is still preserved.
  }
  throw new ReviewApiError(response.status, code);
}

export async function loadCheckReview(
  checkId: string,
  signal?: AbortSignal,
): Promise<ReviewResponse> {
  const response = await fetch(`/api/checks/${encodeURIComponent(checkId)}/review`, {
    signal,
    cache: "no-store",
  });
  if (!response.ok) return throwReviewError(response);
  const contentType = response.headers.get("content-type") ?? "";
  if (!contentType.includes("application/json")) {
    throw new ReviewApiError(404, "route_unmounted");
  }
  return parseReviewResponse(await response.json(), checkId);
}

export async function loadReviewedEvidenceRevision(
  checkId: string,
  digest: string,
  signal?: AbortSignal,
  workspaceId?: string,
): Promise<ReviewedEvidenceReceipt> {
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/review/revisions/${encodeURIComponent(digest)}`,
    {
      signal,
      cache: "no-store",
    },
  );
  if (!response.ok) return throwReviewError(response);
  const value: unknown = await response.json();
  const receipt = parseReviewedEvidenceReceipt(value, checkId, digest);
  if (workspaceId) await verifyReceiptWorkspace(workspaceId, value, receipt);
  signal?.throwIfAborted();
  return receipt;
}

export async function recordReviewDisposition(
  checkId: string,
  request: RecordDispositionRequest,
  signal?: AbortSignal,
): Promise<ParsedMutationResult> {
  const response = await fetch(`/api/checks/${encodeURIComponent(checkId)}/review/disposition`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify(request),
    signal,
  });
  if (!response.ok) return throwReviewError(response);
  return parseMutationResult(
    await response.json(),
    checkId,
    request.requestId,
    request.evidenceRevisionDigest,
  );
}

export async function createReviewFollowUp(
  checkId: string,
  request: CreateFollowUpRequest,
  signal?: AbortSignal,
): Promise<ParsedMutationResult> {
  const response = await fetch(`/api/checks/${encodeURIComponent(checkId)}/review/follow-ups`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    body: JSON.stringify(request),
    signal,
  });
  if (!response.ok) return throwReviewError(response);
  return parseMutationResult(
    await response.json(),
    checkId,
    request.requestId,
    request.evidenceRevisionDigest,
  );
}

export async function respondToReviewFollowUp(
  checkId: string,
  followUpId: string,
  request: FollowUpResponseRequest,
  signal?: AbortSignal,
): Promise<ParsedMutationResult> {
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/review/follow-ups/${encodeURIComponent(followUpId)}/responses`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      cache: "no-store",
      body: JSON.stringify(request),
      signal,
    },
  );
  if (!response.ok) return throwReviewError(response);
  return parseMutationResult(
    await response.json(),
    checkId,
    request.requestId,
    request.evidenceRevisionDigest,
  );
}

export async function resolveReviewFollowUp(
  checkId: string,
  followUpId: string,
  request: ResolveFollowUpRequest,
  signal?: AbortSignal,
): Promise<ParsedMutationResult> {
  const response = await fetch(
    `/api/checks/${encodeURIComponent(checkId)}/review/follow-ups/${encodeURIComponent(followUpId)}/resolve`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      cache: "no-store",
      body: JSON.stringify(request),
      signal,
    },
  );
  if (!response.ok) return throwReviewError(response);
  return parseMutationResult(
    await response.json(),
    checkId,
    request.requestId,
    request.evidenceRevisionDigest,
  );
}

export function reviewMatchesAccess(
  review: Pick<CheckReview, "workspaceId" | "memberId" | "role" | "checkId">,
  access: WorkspaceAccess,
  expectedCheckId: string,
): boolean {
  return review.workspaceId === access.workspaceId
    && review.memberId === access.memberId
    && review.role === access.role
    && review.checkId === expectedCheckId;
}

export function acknowledgementMatchesAccess(
  acknowledgement: ReplayAcknowledgement,
  access: WorkspaceAccess,
  expectedCheckId: string,
  expectedRequestId: string,
): boolean {
  return acknowledgement.workspaceId === access.workspaceId
    && acknowledgement.memberId === access.memberId
    && acknowledgement.checkId === expectedCheckId
    && acknowledgement.requestId === expectedRequestId;
}

export function createReviewRequestId(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    const candidate = globalThis.crypto.randomUUID().toLowerCase();
    if (validIdPattern.test(candidate)) return candidate;
  }
  return `req-${Date.now().toString(36)}-${Math.random().toString(16).slice(2, 14)}`.toLowerCase().slice(0, 64);
}
