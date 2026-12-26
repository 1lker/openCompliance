import { isCommitmentIcon } from "./commitmentIcons";
import type { components, paths } from "../../generated/schema";
import { readApiError } from "../../shared/apiError";
import { isNonNegativeSafeInteger, isOptionalString, isPositiveSafeInteger, isRecord, isTimestamp } from "../../shared/decoders";
import { parseFilename } from "../../shared/download";
import { FILE_PREVIEW_TIMEOUT_MS, withRequestTimeout } from "../../shared/timeouts";
import { isCalendarDate } from "../../ui/format";
import { isTrustCenterUpdate, type TrustCenterUpdate } from "../types";
import {
  BRAND_ACCENTS,
  type BrandAccent,
  PUBLIC_DESIGNS,
  type PublicDesign,
  type PublicAccessGrant,
  type PublicCertificate,
  type PublicFramework,
  type TrustCenterLink,
  type GrantedDocument,
  publicProcessingRoleLabels,
  type PublicProcessingRole,
  type PublicSubprocessor,
  type PublicTrustCenter,
  type PublicTrustCenterDocument,
  type PublicTrustCenterPolicy,
  type PublicVendorStatus,
  type TrustCenterCommitment,
  type TrustCenterFaq,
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

function decodePublicPolicy(value: unknown, slug: string): PublicTrustCenterPolicy {
  if (
    !isRecord(value)
    || typeof value.id !== "string" || value.id.length === 0
    || typeof value.title !== "string" || value.title.length === 0
    || !isOptionalString(value.summary)
    || !isPositiveSafeInteger(value.revision)
    || typeof value.effectiveFrom !== "string" || !isCalendarDate(value.effectiveFrom)
    || value.downloadPath !== `${publicTrustCenterPath(slug)}/policies/${encodeURIComponent(value.id)}/download`
  ) {
    throw new Error("Invalid public Trust Center policy payload");
  }
  return {
    id: value.id,
    title: value.title,
    summary: value.summary ?? null,
    revision: value.revision,
    effectiveFrom: value.effectiveFrom,
    downloadPath: value.downloadPath,
  };
}

function isHttpsAddress(value: unknown): value is string {
  if (typeof value !== "string") return false;
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.username === "" && url.password === "";
  } catch {
    return false;
  }
}

function decodeCertificate(value: unknown, slug: string): PublicCertificate | null {
  if (value === undefined || value === null) return null;
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || value.id.length === 0
    || typeof value.title !== "string"
    || value.title.length === 0
    || (value.access !== "public" && value.access !== "on_request")
  ) {
    throw new Error("Invalid public Trust Center certificate payload");
  }
  const downloadPath = value.access === "public" ? publicDocumentDownloadPath(slug, value.id) : null;
  if ((value.downloadPath ?? null) !== downloadPath) {
    throw new Error("Invalid public Trust Center certificate payload");
  }
  return { id: value.id, title: value.title, access: value.access, downloadPath };
}

function decodeFramework(value: unknown, slug: string): PublicFramework {
  if (
    !isRecord(value)
    || typeof value.name !== "string"
    || value.name.length === 0
    || (value.mark !== undefined && value.mark !== null && typeof value.mark !== "string")
    || (value.status !== undefined && value.status !== null
      && value.status !== "in_progress" && value.status !== "compliant")
  ) {
    throw new Error("Invalid public Trust Center framework payload");
  }
  return {
    name: value.name,
    mark: value.mark ?? null,
    status: value.status ?? null,
    certificate: decodeCertificate(value.certificate, slug),
  };
}

function isBrandAccent(value: unknown): value is BrandAccent {
  return typeof value === "string" && (BRAND_ACCENTS as readonly string[]).includes(value);
}

function isPublicDesign(value: unknown): value is PublicDesign {
  return typeof value === "string" && (PUBLIC_DESIGNS as readonly string[]).includes(value);
}

function decodeCommitment(value: unknown): TrustCenterCommitment {
  if (
    !isRecord(value)
    || typeof value.title !== "string" || value.title.length === 0
    || typeof value.description !== "string" || value.description.length === 0
  ) {
    throw new Error("Invalid public Trust Center commitment payload");
  }
  return {
    title: value.title,
    description: value.description,
    group: typeof value.group === "string" && value.group.length > 0 ? value.group : null,
    label: typeof value.label === "string" && value.label.length > 0 ? value.label : null,
    // A picture this version does not know is drawn as the shield, so a newer server never breaks the page.
    icon: isCommitmentIcon(value.icon) ? value.icon : "shield",
  };
}

function decodeFaq(value: unknown): TrustCenterFaq {
  if (
    !isRecord(value)
    || typeof value.question !== "string" || value.question.length === 0
    || typeof value.answer !== "string" || value.answer.length === 0
  ) {
    throw new Error("Invalid public Trust Center question payload");
  }
  return { question: value.question, answer: value.answer };
}

function decodeLink(value: unknown): TrustCenterLink {
  if (!isRecord(value) || typeof value.label !== "string" || value.label.length === 0 || !isHttpsAddress(value.url)) {
    throw new Error("Invalid public Trust Center link payload");
  }
  return { label: value.label, url: value.url };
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
    catalogVendorId: typeof value.catalogVendorId === "string" ? value.catalogVendorId : null,
  };
}

function decodeTrustCenterUpdate(value: unknown): TrustCenterUpdate {
  if (!isTrustCenterUpdate(value)) throw new Error("Invalid Trust Center update");
  return { id: value.id, title: value.title, body: value.body, publishedAt: value.publishedAt };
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
    || (value.policies !== undefined && !Array.isArray(value.policies))
    || (value.updates !== undefined && !Array.isArray(value.updates))
    || (value.emailEnabled !== undefined && typeof value.emailEnabled !== "boolean")
    || (value.questionnaireUploadsEnabled !== undefined && typeof value.questionnaireUploadsEnabled !== "boolean")
    || (value.privacyRequestsEnabled !== undefined && typeof value.privacyRequestsEnabled !== "boolean")
    || typeof value.subprocessorsEnabled !== "boolean"
    || !Array.isArray(value.subprocessors)
    || (value.frameworks !== undefined && !Array.isArray(value.frameworks))
    || (value.ndaRequired !== undefined && typeof value.ndaRequired !== "boolean")
    || !isOptionalString(value.contactEmail)
    || (value.privacyUrl !== undefined && value.privacyUrl !== null && !isHttpsAddress(value.privacyUrl))
    || (value.links !== undefined && !Array.isArray(value.links))
    || (value.brandAccent !== undefined && value.brandAccent !== null && !isBrandAccent(value.brandAccent))
    || (value.faviconUrl !== undefined && value.faviconUrl !== null
      && !(typeof value.faviconUrl === "string"
        && value.faviconUrl.startsWith(`${publicTrustCenterPath(value.slug)}/favicon?v=`)))
    || (value.logoUrl !== undefined && value.logoUrl !== null
      && !(typeof value.logoUrl === "string"
        && value.logoUrl.startsWith(`${publicTrustCenterPath(value.slug)}/logo?v=`)))
    || (value.faqs !== undefined && !Array.isArray(value.faqs))
    || (value.commitments !== undefined && !Array.isArray(value.commitments))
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
    policies: Array.isArray(value.policies) ? value.policies.map((item) => decodePublicPolicy(item, slug)) : [],
    updates: Array.isArray(value.updates) ? value.updates.map(decodeTrustCenterUpdate) : [],
    emailEnabled: value.emailEnabled === true,
    questionnaireUploadsEnabled: value.questionnaireUploadsEnabled === true,
    privacyRequestsEnabled: value.privacyRequestsEnabled === true,
    subprocessorsEnabled: value.subprocessorsEnabled,
    subprocessors: value.subprocessorsEnabled ? value.subprocessors.map(decodePublicSubprocessor) : [],
    frameworks: Array.isArray(value.frameworks) ? value.frameworks.map((item) => decodeFramework(item, slug)) : [],
    ndaRequired: value.ndaRequired === true,
    contactEmail: value.contactEmail ?? null,
    privacyUrl: value.privacyUrl ?? null,
    links: Array.isArray(value.links) ? value.links.map(decodeLink) : [],
    brandAccent: isBrandAccent(value.brandAccent) ? value.brandAccent : null,
    design: isPublicDesign(value.design) ? value.design : "classic",
    faviconUrl: typeof value.faviconUrl === "string" ? value.faviconUrl : null,
    logoUrl: typeof value.logoUrl === "string" ? value.logoUrl : null,
    faqs: Array.isArray(value.faqs) ? value.faqs.map(decodeFaq) : [],
    commitments: Array.isArray(value.commitments) ? value.commitments.map(decodeCommitment) : [],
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
  const data = decodePublicTrustCenter(await response.json());
  if (data.slug !== slug) throw new Error("Invalid public Trust Center workspace");
  return data;
}

/** What the link from the email confirms. */
export type UnconfirmedRequest = components["schemas"]["UnconfirmedRequest"];

type VisitorEndpoint = "questionnaires" | "access-requests" | "access-requests/unconfirmed" | "access-requests/confirm" | "privacy-requests" | "subscriptions" | "subscriptions/confirm" | "subscriptions/unsubscribe";
type VisitorInput<E extends VisitorEndpoint> =
  paths[`/api/public/trust-center/{slug}/${E}`]["post"]["requestBody"]["content"]["application/json"];

export async function postVisitorRequest<E extends VisitorEndpoint>(
  slug: string,
  endpoint: E,
  input: VisitorInput<E>,
): Promise<void> {
  await sendVisitorRequest(slug, endpoint, input);
}

/** Visitor forms and email links never use a signed-in session or put private input in a URL. */
async function sendVisitorRequest<E extends VisitorEndpoint>(
  slug: string,
  endpoint: E,
  input: VisitorInput<E>,
): Promise<Response> {
  const response = await fetch(`${publicTrustCenterPath(slug)}/${endpoint}`, {
    method: "POST",
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal: withRequestTimeout(undefined),
  });
  if (!response.ok) throw await readApiError(response);
  return response;
}

/** Sends the request and tells whether the visitor must confirm it from an email first. */
export async function requestTrustCenterAccess(slug: string, input: VisitorInput<"access-requests">): Promise<boolean> {
  const response = await sendVisitorRequest(slug, "access-requests", input);
  const answer: unknown = await response.json().catch(() => undefined);
  return isRecord(answer) && answer.confirmByEmail === true;
}

/** Reads what the link from the email confirms: the address, what was typed with it and the documents. */
export async function loadUnconfirmedRequest(slug: string, token: string): Promise<UnconfirmedRequest> {
  const answer: unknown = await (await sendVisitorRequest(slug, "access-requests/unconfirmed", { token })).json();
  if (!isRecord(answer) || typeof answer.email !== "string" || typeof answer.name !== "string"
    || typeof answer.organisation !== "string" || !isOptionalString(answer.purpose) || !Array.isArray(answer.documents)
    || !answer.documents.every((title) => typeof title === "string")) {
    throw new Error("Invalid Trust Center request");
  }
  return {
    email: answer.email,
    name: answer.name,
    organisation: answer.organisation,
    purpose: answer.purpose ?? null,
    documents: answer.documents,
  };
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
    || (value.ndaRecordPath !== undefined && value.ndaRecordPath !== null
      && value.ndaRecordPath !== `${grantPath(slug, token)}/nda-record`)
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
    ndaRecordPath: typeof value.ndaRecordPath === "string" ? value.ndaRecordPath : null,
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
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  return decodeGrant(await response.json(), slug, token);
}

/**
 * One published file with the name the server gives it. The server may first wait for its turn to write it, so only the
 * wait for its answer is limited: the file itself takes as long as the visitor's connection needs.
 */
export async function fetchPublicFile(path: string, fallbackName: string): Promise<{ blob: Blob; fileName: string }> {
  const answered = new AbortController();
  const timer = window.setTimeout(() => answered.abort(), FILE_PREVIEW_TIMEOUT_MS);
  let response: Response;
  try {
    response = await fetch(path, { credentials: "omit", signal: answered.signal });
  } finally {
    window.clearTimeout(timer);
  }
  if (!response.ok) throw await readApiError(response);
  return {
    blob: await response.blob(),
    fileName: parseFilename(response.headers.get("content-disposition"), fallbackName),
  };
}
