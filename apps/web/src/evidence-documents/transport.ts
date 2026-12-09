import type { WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import {
  decodeRedactionListResponse,
  decodeRedactionResponse,
  type RedactionRecord,
  type RedactionResponse,
} from "../evidence-retention/redactionCodec";
import { sessionScopeKey } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNullableTimestamp, isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";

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
  internal: "Internal",
  confidential: "Confidential",
  restricted: "Restricted",
};

async function readJson<T>(response: Response): Promise<T> {
  if (!response.ok) throw await readApiError(response);
  return await response.json() as T;
}

export interface DocumentFilters {
  search: string;
  classification: Classification | null;
}

function decodeDocumentVersion(value: unknown): DocumentVersion {
  if (!isRecord(value)) throw new Error("Invalid document version");
  if (value.retentionDueAt !== undefined && !isNullableTimestamp(value.retentionDueAt)) {
    throw new Error("Invalid document version retention date");
  }
  if (value.tombstonedAt !== undefined && !isNullableTimestamp(value.tombstonedAt)) {
    throw new Error("Invalid document version tombstone date");
  }
  return {
    ...(value as unknown as DocumentVersion),
    ...(value.retentionDueAt !== undefined ? { retentionDueAt: value.retentionDueAt } : {}),
    ...(value.tombstonedAt !== undefined ? { tombstonedAt: value.tombstonedAt } : {}),
  };
}

function decodeDocument(value: unknown): EvidenceDocument {
  if (!isRecord(value)) throw new Error("Invalid document");
  return {
    ...(value as unknown as EvidenceDocument),
    ...(value.currentVersion !== undefined
      ? { currentVersion: decodeDocumentVersion(value.currentVersion) }
      : {}),
  };
}

export async function listDocuments(filters: DocumentFilters, before: string | null, signal: AbortSignal): Promise<DocumentPage> {
  const params = new URLSearchParams();
  if (filters.search.trim()) params.set("search", filters.search.trim());
  if (filters.classification) params.set("classification", filters.classification);
  if (before) params.set("before", before);
  const query = params.size > 0 ? `?${params}` : "";
  const page = await readJson<DocumentPage>(
    await fetch(`/api/documents${query}`, { cache: "no-store", signal: withRequestTimeout(signal) }),
  );
  return {
    ...page,
    documents: Array.isArray(page.documents) ? page.documents.map(decodeDocument) : [],
  };
}

/** Newest versions first; pass the previous page's nextBefore to read older ones. */
export async function loadDocument(id: string, before: string | null, signal: AbortSignal): Promise<DocumentDetail> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const detail = await readJson<DocumentDetail>(
    await fetch(`/api/documents/${encodeURIComponent(id)}${query}`, {
      cache: "no-store",
      signal: withRequestTimeout(signal),
    }),
  );
  return {
    ...detail,
    document: decodeDocument(detail.document),
    versions: Array.isArray(detail.versions) ? detail.versions.map(decodeDocumentVersion) : [],
  };
}

export function downloadHref(documentId: string, version: number): string {
  return `/api/documents/${encodeURIComponent(documentId)}/versions/${version}/download`;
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
  const payload = await readJson<unknown>(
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
  const payload = await readJson<unknown>(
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
  const payload = await readJson<unknown>(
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
  return readJson(await fetch(`${path}?${params}`, {
    method: "POST",
    headers: { "Content-Type": declaredContentType(file) || "application/octet-stream" },
    body: bytes,
    signal,
  }));
}

const KIB = 1024;

export function formatBytes(bytes: number): string {
  if (bytes < KIB) return `${bytes} B`;
  if (bytes < KIB * KIB) return `${(bytes / KIB).toFixed(1)} KiB`;
  return `${(bytes / (KIB * KIB)).toFixed(1)} MiB`;
}
