import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import type { components, paths } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import type { FieldProblem } from "../ui/feedback";
import { ControlScopeError, isControlDate, requestControlPayload } from "./transport";

type Endpoint = paths["/api/controls/{id}/manual-evidence"];
type RecordEvidence = Endpoint["post"]["requestBody"]["content"]["application/json"];
type EvidencePage = Endpoint["get"]["responses"][200]["content"]["application/json"];
export type ManualEvidence = EvidencePage["evidence"][number];
export type EvidenceMetadata = Pick<RecordEvidence, "title" | "evidenceOn" | "documentReference" | "documentDigest">;
/** A stored document version that evidence carries. */
export type StoredEvidenceFile = components["schemas"]["StoredEvidenceFile"];

const reference = /^[A-Za-z0-9._-]{1,160}$/;
const digest = /^sha256:[a-f0-9]{64}$/;
const recordId = /^[1-9][0-9]*$/;

/** The review that accepted the record, or null when none did. */
function isAcceptance(value: unknown) {
  if (value === null) return true;
  if (typeof value !== "object") return false;
  const { evidenceRequestId, reviewedAt, reviewedBy, independent } = value as Record<string, unknown>;
  return typeof evidenceRequestId === "string" && recordId.test(evidenceRequestId)
    && typeof reviewedAt === "string" && Number.isFinite(Date.parse(reviewedAt))
    && typeof reviewedBy === "object" && reviewedBy !== null && isValidMemberId((reviewedBy as Record<string, unknown>).id)
    && typeof (reviewedBy as Record<string, unknown>).displayName === "string" && typeof independent === "boolean";
}

/** A stored document version, or null for a custodian reference. */
export function isStoredFile(value: unknown): value is StoredEvidenceFile | null {
  if (value === null) return true;
  if (typeof value !== "object") return false;
  const { documentId, version, digest: fileDigest, fileName, contentType, sizeBytes, uploadedThrough } = value as Record<string, unknown>;
  return typeof documentId === "string" && recordId.test(documentId)
    && (uploadedThrough === undefined || (typeof uploadedThrough === "string" && uploadedThrough.trim() !== ""))
    && typeof version === "number" && Number.isSafeInteger(version) && version > 0
    && typeof fileDigest === "string" && digest.test(fileDigest)
    && typeof fileName === "string" && fileName.length > 0 && typeof contentType === "string"
    && typeof sizeBytes === "number" && Number.isSafeInteger(sizeBytes) && sizeBytes > 0;
}

export function isManualEvidence(value: unknown): value is ManualEvidence {
  if (typeof value !== "object" || value === null) return false;
  const evidence = value as Record<string, unknown>;
  return typeof evidence.id === "string" && recordId.test(evidence.id)
    && typeof evidence.controlRevision === "number" && Number.isSafeInteger(evidence.controlRevision)
    && evidence.controlRevision > 0 && typeof evidence.title === "string"
    && typeof evidence.documentReference === "string" && reference.test(evidence.documentReference)
    && typeof evidence.documentDigest === "string" && digest.test(evidence.documentDigest)
    && isControlDate(evidence.evidenceOn)
    && typeof evidence.recordedAt === "string" && Number.isFinite(Date.parse(evidence.recordedAt))
    && isValidMemberId(evidence.submittedByMemberId)
    && (evidence.submittedBy === undefined || evidence.submittedBy === null || isPersonOf(evidence.submittedBy, evidence.submittedByMemberId))
    && isAcceptance(evidence.acceptance)
    && (evidence.document === undefined || isStoredFile(evidence.document));
}

export type EvidenceMetadataField = keyof EvidenceMetadata;

export function validateEvidenceMetadata(metadata: EvidenceMetadata): FieldProblem<EvidenceMetadataField> | undefined {
  if (!metadata.title || metadata.title.includes("\0") || [...metadata.title].length > 160) {
    return { field: "title", message: "Enter a title of up to 160 characters." };
  }
  if (!isControlDate(metadata.evidenceOn)) return { field: "evidenceOn", message: "Enter a valid evidence date." };
  if (!reference.test(metadata.documentReference)) {
    return {
      field: "documentReference",
      message: "Enter a document reference of up to 160 letters, digits, periods, underscores, or hyphens.",
    };
  }
  if (!digest.test(metadata.documentDigest)) {
    return { field: "documentDigest", message: "Enter 64 hexadecimal characters, optionally prefixed with sha256:." };
  }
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
