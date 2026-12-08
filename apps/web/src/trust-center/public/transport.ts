import { readApiError } from "../../shared/apiError";
import { isNonNegativeSafeInteger, isOptionalString, isRecord, isTimestamp } from "../../shared/decoders";
import { withRequestTimeout } from "../../shared/timeouts";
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

export function publicTrustCenterPath(slug: string): string {
  return `/api/public/trust-center/${encodeURIComponent(slug)}`;
}

export function publicDocumentDownloadPath(slug: string, id: string): string {
  return `${publicTrustCenterPath(slug)}/documents/${encodeURIComponent(id)}/download`;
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

/**
 * Fetches the anonymous public Trust Center for `slug` without sending session credentials so
 * the page works identically whether the visitor is logged out or signed in to a workspace.
 */
export async function loadPublicTrustCenter(slug: string, signal?: AbortSignal): Promise<PublicTrustCenter> {
  const response = await fetch(publicTrustCenterPath(slug), {
    cache: "no-store",
    credentials: "omit",
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await readApiError(response);
  return decodePublicTrustCenter(await response.json());
}
