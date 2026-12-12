import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { isNonBlankString, isNonEmptyString, isPositiveSafeInteger, isRecord, isTimestamp, isValidText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import type { FieldProblem } from "../ui/feedback";
import { ControlScopeError, isControlDate, requestControlPayload } from "./transport";

type Endpoint = paths["/api/controls/{id}/manual-evidence"];
type RecordEvidence = Endpoint["post"]["requestBody"]["content"]["application/json"];
type EvidencePage = Endpoint["get"]["responses"][200]["content"]["application/json"];
export type ManualEvidence = EvidencePage["evidence"][number];
export type EvidenceMetadata = Pick<RecordEvidence, "title" | "evidenceOn" | "documentReference" | "documentDigest">;
/** A stored document version that evidence carries. */
export type StoredEvidenceFile = components["schemas"]["StoredEvidenceFile"];

const reference = new RegExp(`^[A-Za-z0-9._-]{1,${TITLE_MAX}}$`);
const digest = /^sha256:[a-f0-9]{64}$/;
const recordId = /^[1-9][0-9]*$/;

/** The review that accepted the record, or null when none did. */
function isAcceptance(value: unknown) {
  if (value === null) return true;
  if (!isRecord(value)) return false;
  const { evidenceRequestId, reviewedAt, reviewedBy, independent } = value;
  return typeof evidenceRequestId === "string" && recordId.test(evidenceRequestId)
    && isTimestamp(reviewedAt)
    && isRecord(reviewedBy) && isValidMemberId(reviewedBy.id)
    && typeof reviewedBy.displayName === "string" && typeof independent === "boolean";
}

/** A stored document version, or null for a custodian reference. */
export function isStoredFile(value: unknown): value is StoredEvidenceFile | null {
  if (value === null) return true;
  if (!isRecord(value)) return false;
  const { documentId, version, digest: fileDigest, fileName, contentType, sizeBytes, uploadedThrough } = value;
  return typeof documentId === "string" && recordId.test(documentId)
    && (uploadedThrough === undefined || isNonBlankString(uploadedThrough))
    && isPositiveSafeInteger(version)
    && typeof fileDigest === "string" && digest.test(fileDigest)
    && isNonEmptyString(fileName) && typeof contentType === "string"
    && isPositiveSafeInteger(sizeBytes);
}

export function isManualEvidence(value: unknown): value is ManualEvidence {
  if (!isRecord(value)) return false;
  return typeof value.id === "string" && recordId.test(value.id)
    && isPositiveSafeInteger(value.controlRevision) && typeof value.title === "string"
    && typeof value.documentReference === "string" && reference.test(value.documentReference)
    && typeof value.documentDigest === "string" && digest.test(value.documentDigest)
    && isControlDate(value.evidenceOn)
    && isTimestamp(value.recordedAt)
    && isValidMemberId(value.submittedByMemberId)
    && (value.submittedBy === undefined || value.submittedBy === null || isPersonOf(value.submittedBy, value.submittedByMemberId))
    && isAcceptance(value.acceptance)
    && (value.document === undefined || isStoredFile(value.document));
}

export type EvidenceMetadataField = keyof EvidenceMetadata;

export function validateEvidenceMetadata(metadata: EvidenceMetadata): FieldProblem<EvidenceMetadataField> | undefined {
  if (!isValidText(metadata.title, TITLE_MAX)) {
    return { field: "title", message: `Enter a title of up to ${TITLE_MAX} characters.` };
  }
  if (!isControlDate(metadata.evidenceOn)) return { field: "evidenceOn", message: "Enter a valid evidence date." };
  if (!reference.test(metadata.documentReference)) {
    return {
      field: "documentReference",
      message: `Enter a document reference of up to ${TITLE_MAX} letters, digits, periods, underscores, or hyphens.`,
    };
  }
  if (!digest.test(metadata.documentDigest)) {
    return { field: "documentDigest", message: "Enter 64 hexadecimal characters, optionally prefixed with sha256:." };
  }
  return undefined;
}

function evidencePath(controlId: string) {
  return `/api/controls/${encodeURIComponent(controlId)}/manual-evidence`;
}

export async function listManualEvidence(
  access: WorkspaceAccess, controlId: string, before: string | null, signal: AbortSignal,
): Promise<EvidencePage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const { evidence, nextBefore } = await requestControlPayload(evidencePath(controlId) + query, access, { signal });
  if (!Array.isArray(evidence) || !evidence.every(isManualEvidence)
    || (nextBefore !== null && (typeof nextBefore !== "string" || !recordId.test(nextBefore)))) {
    throw new Error("Invalid manual evidence page");
  }
  return { access, evidence, nextBefore };
}

export async function recordManualEvidence(
  access: WorkspaceAccess,
  controlId: string,
  expectedRevision: number,
  metadata: EvidenceMetadata,
  requestId: string,
  signal: AbortSignal,
): Promise<void> {
  const body: RecordEvidence = { ...metadata, expectedRevision, requestId, workspaceId: access.workspaceId, memberId: access.memberId };
  const { evidence } = await requestControlPayload(evidencePath(controlId), access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isManualEvidence(evidence) || evidence.submittedByMemberId !== access.memberId || evidence.controlRevision !== expectedRevision
    || evidence.title !== metadata.title || evidence.evidenceOn !== metadata.evidenceOn
    || evidence.documentReference !== metadata.documentReference || evidence.documentDigest !== metadata.documentDigest) {
    throw new ControlScopeError();
  }
}
