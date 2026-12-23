import { formatNumber } from "../i18n";
import { evidenceText } from "../evidence/messages";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import {
  decodeRedactionListResponse,
  decodeRedactionResponse,
  type RedactionRecord,
  type RedactionResponse,
} from "../evidence-retention/redactionCodec";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isNullableTimestamp,
  isOneOf,
  isPositiveSafeInteger,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { FILE_PREVIEW_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export type DocumentVersion = Omit<components["schemas"]["DocumentVersion"], "retentionDueAt" | "tombstonedAt"> & {
  retentionDueAt?: string | null;
  tombstonedAt?: string | null;
};
export type EvidenceDocument = Omit<components["schemas"]["Document"], "currentVersion"> & {
  currentVersion: DocumentVersion;
};
export type DocumentPage = Omit<components["schemas"]["DocumentPage"], "documents"> & {
  documents: EvidenceDocument[];
};
export type DocumentDetail = Omit<components["schemas"]["DocumentDetail"], "document" | "versions"> & {
  document: EvidenceDocument;
  versions: DocumentVersion[];
};
export type DocumentUpload = Omit<components["schemas"]["DocumentUpload"], "document" | "version"> & {
  document: EvidenceDocument;
  version: DocumentVersion;
};
export type DocumentLimits = components["schemas"]["DocumentLimits"];
export type Classification = components["schemas"]["Classification"];
export type { RedactionRecord, RedactionResponse };
export type DocumentRedactionListResponse = components["schemas"]["DocumentRedactionListResponse"];

export const documentRedactionKeys = {
  all: (access: WorkspaceAccess) =>
    ["document-redactions", ...sessionScopeKey(access)] as const,
  version: (access: WorkspaceAccess, documentId: string, version: number) =>
    ["document-redactions", ...sessionScopeKey(access), documentId, "versions", version] as const,
  document: (access: WorkspaceAccess, documentId: string) =>
    ["document-redactions", ...sessionScopeKey(access), documentId] as const,
};

export const classificationLabels: Record<Classification, string> = {
  get internal() { return evidenceText("evidence.internal"); },
  get confidential() { return evidenceText("evidence.confidential"); },
  get restricted() { return evidenceText("evidence.restricted"); },
};

const VALID_CLASSIFICATIONS: readonly Classification[] = ["internal", "confidential", "restricted"];

async function readJson(response: Response): Promise<unknown> {
  if (!response.ok) throw await readApiError(response);
  return await response.json();
}

export interface DocumentFilters {
  search: string;
  classification: Classification | null;
}

function decodePersonRef(value: unknown): components["schemas"]["PersonRef"] {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.displayName !== "string"
    || (value.active !== undefined && typeof value.active !== "boolean")
  ) {
    throw new Error("Invalid person reference");
  }
  return {
    id: value.id,
    displayName: value.displayName,
    ...(value.active !== undefined ? { active: value.active } : {}),
  };
}

function decodeDocumentLimits(value: unknown): DocumentLimits | null {
  if (value === null) return null;
  if (!isRecord(value) || !isPositiveSafeInteger(value.maxBytes) || !isStringArray(value.contentTypes)) {
    throw new Error("Invalid document limits");
  }
  return {
    maxBytes: value.maxBytes,
    contentTypes: value.contentTypes,
  };
}

function decodeDocumentVersion(value: unknown): DocumentVersion {
  if (
    !isRecord(value)
    || !isPositiveSafeInteger(value.version)
    || typeof value.digest !== "string"
    || !isNonNegativeSafeInteger(value.sizeBytes)
    || typeof value.contentType !== "string"
    || typeof value.fileName !== "string"
    || typeof value.uploadedByMemberId !== "string"
    || !isTimestamp(value.uploadedAt)
    || (value.uploadedThrough !== undefined && typeof value.uploadedThrough !== "string")
  ) {
    throw new Error("Invalid document version");
  }
  if (value.retentionDueAt !== undefined && !isNullableTimestamp(value.retentionDueAt)) {
    throw new Error("Invalid document version retention date");
  }
  if (value.tombstonedAt !== undefined && !isNullableTimestamp(value.tombstonedAt)) {
    throw new Error("Invalid document version tombstone date");
  }
  return {
    version: value.version,
    digest: value.digest,
    sizeBytes: value.sizeBytes,
    contentType: value.contentType,
    fileName: value.fileName,
    uploadedByMemberId: value.uploadedByMemberId,
    uploadedBy: decodePersonRef(value.uploadedBy),
    uploadedAt: value.uploadedAt,
    ...(value.uploadedThrough !== undefined ? { uploadedThrough: value.uploadedThrough } : {}),
    ...(value.retentionDueAt !== undefined ? { retentionDueAt: value.retentionDueAt } : {}),
    ...(value.tombstonedAt !== undefined ? { tombstonedAt: value.tombstonedAt } : {}),
  };
}

function decodeDocument(value: unknown): EvidenceDocument {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.title !== "string"
    || !isOneOf(VALID_CLASSIFICATIONS, value.classification)
    || typeof value.ownerMemberId !== "string"
    || typeof value.createdByMemberId !== "string"
    || !isTimestamp(value.createdAt)
    || !isNonNegativeSafeInteger(value.versionCount)
  ) {
    throw new Error("Invalid document");
  }
  return {
    id: value.id,
    title: value.title,
    classification: value.classification,
    ownerMemberId: value.ownerMemberId,
    owner: decodePersonRef(value.owner),
    createdByMemberId: value.createdByMemberId,
    createdBy: decodePersonRef(value.createdBy),
    createdAt: value.createdAt,
    versionCount: value.versionCount,
    currentVersion: decodeDocumentVersion(value.currentVersion),
  };
}

function decodeDocumentPage(value: unknown): DocumentPage {
  if (
    !isRecord(value)
    || !Array.isArray(value.documents)
    || !isNullableString(value.nextBefore)
    || !isNonNegativeSafeInteger(value.total)
  ) {
    throw new Error("Invalid document page");
  }
  return {
    access: decodeWorkspaceAccess(value.access),
    documents: value.documents.map(decodeDocument),
    limits: decodeDocumentLimits(value.limits),
    nextBefore: value.nextBefore,
    total: value.total,
  };
}

function decodeDocumentDetail(value: unknown): DocumentDetail {
  if (
    !isRecord(value)
    || !Array.isArray(value.versions)
    || !isNullableString(value.nextBefore)
  ) {
    throw new Error("Invalid document detail");
  }
  return {
    access: decodeWorkspaceAccess(value.access),
    document: decodeDocument(value.document),
    limits: decodeDocumentLimits(value.limits),
    nextBefore: value.nextBefore,
    versions: value.versions.map(decodeDocumentVersion),
  };
}

function decodeDocumentUpload(value: unknown): DocumentUpload {
  if (!isRecord(value)) {
    throw new Error("Invalid document upload");
  }
  return {
    access: decodeWorkspaceAccess(value.access),
    document: decodeDocument(value.document),
    version: decodeDocumentVersion(value.version),
  };
}

export async function listDocuments(filters: DocumentFilters, before: string | null, signal: AbortSignal): Promise<DocumentPage> {
  const params = new URLSearchParams();
  if (filters.search.trim()) params.set("search", filters.search.trim());
  if (filters.classification) params.set("classification", filters.classification);
  if (before) params.set("before", before);
  const query = params.size > 0 ? `?${params}` : "";
  const payload = await readJson(
    await fetch(`/api/documents${query}`, { cache: "no-store", signal: withRequestTimeout(signal) }),
  );
  return decodeDocumentPage(payload);
}

/** Newest versions first; pass the previous page's nextBefore to read older ones. */
export async function loadDocument(id: string, before: string | null, signal: AbortSignal): Promise<DocumentDetail> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const payload = await readJson(
    await fetch(`/api/documents/${encodeURIComponent(id)}${query}`, {
      cache: "no-store",
      signal: withRequestTimeout(signal),
    }),
  );
  return decodeDocumentDetail(payload);
}

const DOCUMENT_USE_STATES = [
  "current", "due_soon", "stale", "replaced", "earlier_revision", "not_applicable", "retired",
] as const satisfies readonly components["schemas"]["DocumentUseState"][];
const INTERVALS = ["monthly", "quarterly", "half_yearly", "yearly"] as const satisfies readonly components["schemas"]["EvidenceInterval"][];
const CADENCES = ["when_it_happens", "kept_current", "continuous", "periodic"] as const satisfies readonly components["schemas"]["EvidenceItemCadence"][];
export type DocumentUse = components["schemas"]["DocumentUse"];

function isDocumentUse(value: unknown): value is DocumentUse {
  return isRecord(value) && isNonEmptyString(value.controlId) && typeof value.controlTitle === "string"
    && isNullableString(value.itemName) && isPositiveSafeInteger(value.version) && isControlDate(value.evidenceOn)
    && isOneOf(DOCUMENT_USE_STATES, value.state) && (value.dueOn === null || isControlDate(value.dueOn))
    && (value.cadence === null || isOneOf(CADENCES, value.cadence))
    && (value.controlInterval === null || isOneOf(INTERVALS, value.controlInterval));
}

/** The controls and evidence items that use the document. */
export async function loadDocumentUses(id: string, signal: AbortSignal): Promise<DocumentUse[]> {
  const payload = await readJson(
    await fetch(`/api/documents/${encodeURIComponent(id)}/uses`, { cache: "no-store", signal: withRequestTimeout(signal) }),
  );
  if (!isRecord(payload) || !Array.isArray(payload.uses) || !payload.uses.every(isDocumentUse)) {
    throw new Error("Invalid document uses");
  }
  return payload.uses;
}

export function downloadHref(documentId: string, version: number): string {
  return `/api/documents/${encodeURIComponent(documentId)}/versions/${version}/download`;
}

/**
 * Reads a version's stored bytes for its in-app preview. It is the same read as the download, so the server checks the
 * same access, but `purpose=preview` records it in Activity as viewed, not as a copy taken; the bytes stay in memory
 * and are never saved to a file.
 */
export async function readDocumentVersionBytes(
  documentId: string,
  version: number,
  signal: AbortSignal,
): Promise<ArrayBuffer> {
  const response = await fetch(`${downloadHref(documentId, version)}?purpose=preview`, {
    cache: "no-store",
    signal: withRequestTimeout(signal, FILE_PREVIEW_TIMEOUT_MS),
  });
  if (!response.ok) throw await readApiError(response);
  return await response.arrayBuffer();
}

export function redactionDownloadHref(documentId: string, version: number, redactionId: string): string {
  return `/api/documents/${encodeURIComponent(documentId)}/versions/${version}/redactions/${encodeURIComponent(redactionId)}/download`;
}

export async function readDocumentVersionRedactions(
  access: WorkspaceAccess,
  documentId: string,
  version: number,
  signal: AbortSignal,
  before?: string | null,
): Promise<DocumentRedactionListResponse> {
  const params = new URLSearchParams();
  if (before) params.set("before", before);
  const query = params.size > 0 ? `?${params}` : "";
  const payload = await readJson(
    await fetch(`/api/documents/${encodeURIComponent(documentId)}/versions/${version}/redactions${query}`, {
      cache: "no-store",
      signal: withRequestTimeout(signal),
    }),
  );
  return decodeRedactionListResponse(
    payload,
    access,
    "Invalid document redactions response",
  );
}

export async function createDocumentFileRedaction(
  access: WorkspaceAccess,
  documentId: string,
  version: number,
  file: File,
  redactedFields: string[],
  reason: string,
  requestId: string,
  signal: AbortSignal,
): Promise<RedactionResponse> {
  const bytes = await file.arrayBuffer();
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    fileName: file.name,
    sha256: await sha256(bytes),
    redactedFields: redactedFields.join(","),
    reason,
  });
  const payload = await readJson(
    await fetch(`/api/documents/${encodeURIComponent(documentId)}/versions/${version}/redactions?${params}`, {
      method: "POST",
      headers: { "Content-Type": declaredContentType(file) || "application/octet-stream" },
      body: bytes,
      signal,
    }),
  );
  return decodeRedactionResponse(payload, access, "Invalid document redaction response");
}

export async function createDocumentTextRedaction(
  access: WorkspaceAccess,
  documentId: string,
  version: number,
  input: { redactedFields: string[]; redactTerms: string[]; reason: string },
  requestId: string,
  signal: AbortSignal,
): Promise<RedactionResponse> {
  const payload = await readJson(
    await fetch(`/api/documents/${encodeURIComponent(documentId)}/versions/${version}/redactions/text`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        redactedFields: input.redactedFields,
        redactTerms: input.redactTerms,
        reason: input.reason,
      }),
      signal: withRequestTimeout(signal),
    }),
  );
  return decodeRedactionResponse(payload, access, "Invalid document redaction response");
}

export async function sha256(bytes: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return `sha256:${[...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("")}`;
}

const CSV_TYPE = "text/csv";
const CSV_EXTENSION = ".csv";
/** Windows with Excel installed reports a .csv file as this type. */
const EXCEL_CSV_TYPE = "application/vnd.ms-excel";

/** The type declared to the server, which checks the file name and the bytes against it. */
export function declaredContentType(file: File): string {
  return file.type === EXCEL_CSV_TYPE && file.name.toLowerCase().endsWith(CSV_EXTENSION) ? CSV_TYPE : file.type;
}

/** The file picker's accept list: the allowed types, and .csv where CSV is allowed, for browsers that report it as an Excel type. */
export function acceptedFiles(limits: DocumentLimits): string {
  return [...limits.contentTypes, ...(limits.contentTypes.includes(CSV_TYPE) ? [CSV_EXTENSION] : [])].join(",");
}

export interface NewDocumentInput {
  title: string;
  classification: Classification;
  ownerMemberId: string;
}

/**
 * Uploads the original bytes with the client's hash; the server recomputes and compares it.
 * No client timeout: the transfer time grows with the file and the uplink. A retry of the same
 * upload passes the same request ID, so the server returns the stored result instead of a copy.
 */
export async function uploadDocument(
  access: WorkspaceAccess,
  file: File,
  target: { kind: "new"; input: NewDocumentInput } | { kind: "version"; documentId: string },
  requestId: string,
  signal: AbortSignal,
): Promise<DocumentUpload> {
  const bytes = await file.arrayBuffer();
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    fileName: file.name,
    sha256: await sha256(bytes),
  });
  let path = "/api/documents";
  if (target.kind === "new") {
    params.set("title", target.input.title);
    params.set("classification", target.input.classification);
    params.set("ownerMemberId", target.input.ownerMemberId);
  } else {
    path = `/api/documents/${encodeURIComponent(target.documentId)}/versions`;
  }
  const payload = await readJson(await fetch(`${path}?${params}`, {
    method: "POST",
    headers: { "Content-Type": declaredContentType(file) || "application/octet-stream" },
    body: bytes,
    signal,
  }));
  return decodeDocumentUpload(payload);
}

const KIB = 1024;

export function formatBytes(bytes: number): string {
  if (bytes < KIB) return evidenceText("evidence.bytes", { amount: formatNumber(bytes) });
  if (bytes < KIB * KIB) return evidenceText("evidence.kiB", { value: formatNumber(bytes / KIB, { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false }) });
  return evidenceText("evidence.miB", { value: formatNumber(bytes / (KIB * KIB), { minimumFractionDigits: 1, maximumFractionDigits: 1, useGrouping: false }) });
}
