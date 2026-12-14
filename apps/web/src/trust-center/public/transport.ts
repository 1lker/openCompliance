import { readApiError } from "../../shared/apiError";
import { isNonNegativeSafeInteger, isOptionalString, isRecord, isTimestamp } from "../../shared/decoders";
import { withRequestTimeout } from "../../shared/timeouts";
import {
  type PublicAccessGrant,
  type PublicFramework,
  type GrantedDocument,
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
    || (value.access !== undefined && value.access !== "public" && value.access !== "on_request")
  ) {
    throw new Error("Invalid public Trust Center document payload");
  }
  const access = value.access ?? "public";
  const downloadPath = access === "public" ? publicDocumentDownloadPath(slug, value.id) : null;
  if ((value.downloadPath ?? null) !== downloadPath) {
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
    access,
    downloadPath,
  };
}

function decodeFramework(value: unknown): PublicFramework {
  if (!isRecord(value) || typeof value.name !== "string" || value.name.length === 0) {
    throw new Error("Invalid public Trust Center framework payload");
  }
  return { name: value.name };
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
    || (value.frameworks !== undefined && !Array.isArray(value.frameworks))
    || (value.ndaRequired !== undefined && typeof value.ndaRequired !== "boolean")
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
    frameworks: Array.isArray(value.frameworks) ? value.frameworks.map(decodeFramework) : [],
    ndaRequired: value.ndaRequired === true,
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

export interface AccessRequestInput {
  name: string;
  email: string;
  organisation: string;
  purpose?: string;
  documentIds: string[];
}

/** Sends a visitor's request for documents shared on request. */
export async function requestTrustCenterAccess(slug: string, input: AccessRequestInput): Promise<void> {
  const response = await fetch(`${publicTrustCenterPath(slug)}/access-requests`, {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      name: input.name,
      email: input.email,
      organisation: input.organisation,
      ...(input.purpose ? { purpose: input.purpose } : {}),
      documentIds: input.documentIds,
    }),
    signal: withRequestTimeout(undefined),
  });
  if (!response.ok) throw await readApiError(response);
}

function grantPath(slug: string, token: string): string {
  return `${publicTrustCenterPath(slug)}/access/${encodeURIComponent(token)}`;
}

function decodeGrantedDocument(value: unknown, slug: string, token: string): GrantedDocument {
  if (
    !isRecord(value)
    || typeof value.id !== "string" || value.id.length === 0
    || typeof value.title !== "string"
    || !isOptionalString(value.summary)
    || typeof value.fileName !== "string"
    || typeof value.contentType !== "string"
    || !isNonNegativeSafeInteger(value.sizeBytes)
    || (value.downloadPath !== null
      && value.downloadPath !== `${grantPath(slug, token)}/documents/${encodeURIComponent(value.id)}/download`)
  ) {
    throw new Error("Invalid Trust Center access grant document");
  }
  return {
    id: value.id,
    title: value.title,
    summary: value.summary ?? null,
    fileName: value.fileName,
    contentType: value.contentType,
    sizeBytes: value.sizeBytes,
    downloadPath: value.downloadPath,
  };
}

function decodeGrant(value: unknown, slug: string, token: string): PublicAccessGrant {
  if (
    !isRecord(value)
    || value.slug !== slug
    || typeof value.title !== "string"
    || typeof value.requesterName !== "string"
    || typeof value.organisation !== "string"
    || !isTimestamp(value.expiresAt)
    || !isOptionalString(value.ndaText)
    || (value.ndaVersion !== null && !isNonNegativeSafeInteger(value.ndaVersion))
    || (value.ndaAcceptedAt !== null && !isTimestamp(value.ndaAcceptedAt))
    || !Array.isArray(value.documents)
  ) {
    throw new Error("Invalid Trust Center access grant");
  }
  return {
    slug,
    title: value.title,
    requesterName: value.requesterName,
    organisation: value.organisation,
    expiresAt: value.expiresAt,
    ndaText: value.ndaText ?? null,
    ndaVersion: value.ndaVersion as number | null,
    ndaAcceptedAt: value.ndaAcceptedAt as string | null,
    documents: value.documents.map((item) => decodeGrantedDocument(item, slug, token)),
  };
}

/** Loads what an access link opens. */
export async function loadAccessGrant(slug: string, token: string, signal?: AbortSignal): Promise<PublicAccessGrant> {
  const response = await fetch(grantPath(slug, token), {
    cache: "no-store",
    credentials: "omit",
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await readApiError(response);
  return decodeGrant(await response.json(), slug, token);
}

/** Accepts the confidentiality terms shown behind an access link. */
export async function acceptAccessTerms(
  slug: string,
  token: string,
  input: { name: string; ndaVersion: number },
): Promise<PublicAccessGrant> {
  const response = await fetch(`${grantPath(slug, token)}/accept`, {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal: withRequestTimeout(undefined),
  });
  if (!response.ok) throw await readApiError(response);
  return decodeGrant(await response.json(), slug, token);
}
