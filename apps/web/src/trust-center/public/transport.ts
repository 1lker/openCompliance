import { ApiError, isNonNegativeSafeInteger, isRecord } from "../../api";
import { REQUEST_TIMEOUT_MS } from "../../evidence-documents/transport";
import {
  publicProcessingRoleLabels,
  type PublicProcessingRole,
  type PublicSubprocessor,
  type PublicTrustCenter,
  type PublicTrustCenterDocument,
  type PublicVendorStatus,
} from "./types";

const validVendorStatuses: ReadonlySet<string> = new Set<PublicVendorStatus>([
  "proposed",
  "approved",
  "in_use",
  "ended",
]);

/** API failure from the anonymous public Trust Center endpoints. */
export class PublicTrustCenterApiError extends ApiError {
  constructor(status: number, readonly reason?: string) {
    super(status);
    this.name = "PublicTrustCenterApiError";
  }
}

export function publicTrustCenterPath(slug: string): string {
  return `/api/public/trust-center/${encodeURIComponent(slug)}`;
}

export function publicDocumentDownloadPath(slug: string, id: string): string {
  return `${publicTrustCenterPath(slug)}/documents/${encodeURIComponent(id)}/download`;
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isOptionalString(value: unknown): value is string | null | undefined {
  return value === undefined || value === null || typeof value === "string";
}

function isProcessingRole(value: unknown): value is PublicProcessingRole {
  return typeof value === "string" && Object.hasOwn(publicProcessingRoleLabels, value);
}

function isVendorStatus(value: unknown): value is PublicVendorStatus {
  return typeof value === "string" && validVendorStatuses.has(value);
}

function decodePublicDocument(value: unknown, slug: string): PublicTrustCenterDocument {
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || value.id.length === 0
    || typeof value.title !== "string"
    || value.title.length === 0
    || !isOptionalString(value.summary)
    || typeof value.fileName !== "string"
    || value.fileName.length === 0
    || typeof value.contentType !== "string"
    || !isNonNegativeSafeInteger(value.sizeBytes)
    || !isTimestamp(value.publishedAt)
    || typeof value.downloadPath !== "string"
    || value.downloadPath !== publicDocumentDownloadPath(slug, value.id)
  ) {
    throw new Error("Invalid public Trust Center document payload");
  }
  return {
    id: value.id,
    title: value.title,
    summary: value.summary ?? null,
    fileName: value.fileName,
    contentType: value.contentType,
    sizeBytes: value.sizeBytes,
    publishedAt: value.publishedAt,
    downloadPath: value.downloadPath,
  };
}

function decodePublicSubprocessor(value: unknown): PublicSubprocessor {
  if (
    !isRecord(value)
    || typeof value.name !== "string"
    || value.name.length === 0
    || !isProcessingRole(value.processingRole)
    || !isVendorStatus(value.status)
  ) {
    throw new Error("Invalid public Trust Center subprocessor payload");
  }
  return {
    name: value.name,
    processingRole: value.processingRole,
    status: value.status,
  };
}

/** Narrow untrusted JSON from `GET /api/public/trust-center/{slug}` to the contracted public shape. */
export function decodePublicTrustCenter(value: unknown): PublicTrustCenter {
  if (
    !isRecord(value)
    || typeof value.slug !== "string"
    || value.slug.length === 0
    || typeof value.title !== "string"
    || value.title.length === 0
    || !isOptionalString(value.summary)
    || (value.updatedAt !== undefined && value.updatedAt !== null && !isTimestamp(value.updatedAt))
    || !Array.isArray(value.documents)
    || typeof value.subprocessorsEnabled !== "boolean"
    || !Array.isArray(value.subprocessors)
  ) {
    throw new Error("Invalid public Trust Center payload");
  }
  const slug = value.slug;
  return {
    slug,
    title: value.title,
    summary: value.summary ?? null,
    updatedAt: value.updatedAt ?? null,
    documents: value.documents.map((item) => decodePublicDocument(item, slug)),
    subprocessorsEnabled: value.subprocessorsEnabled,
    subprocessors: value.subprocessorsEnabled ? value.subprocessors.map(decodePublicSubprocessor) : [],
  };
}

async function readError(response: Response): Promise<PublicTrustCenterApiError> {
  try {
    const body: unknown = await response.json();
    const reason = isRecord(body) && typeof body.error === "string" ? body.error : undefined;
    return new PublicTrustCenterApiError(response.status, reason);
  } catch {
    return new PublicTrustCenterApiError(response.status);
  }
}

function timed(signal?: AbortSignal): AbortSignal {
  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

/**
 * Fetches the anonymous public Trust Center for `slug` without sending session credentials so
 * the page works identically whether the visitor is logged out or signed in to a workspace.
 */
export async function loadPublicTrustCenter(slug: string, signal?: AbortSignal): Promise<PublicTrustCenter> {
  const response = await fetch(publicTrustCenterPath(slug), {
    cache: "no-store",
    credentials: "omit",
    signal: timed(signal),
  });
  if (!response.ok) throw await readError(response);
  return decodePublicTrustCenter(await response.json());
}
