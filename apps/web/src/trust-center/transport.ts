import { ApiError, isRecord, type WorkspaceAccess } from "../api";
import { REQUEST_TIMEOUT_MS } from "../evidence-documents/transport";
import { isPersonOf } from "../people/personRecord";
import type {
  PublicSubprocessor,
  PublishDocumentInput,
  PublishTrustCenterDocumentBody,
  TrustCenterDocument,
  TrustCenterDocumentStatus,
  TrustCenterOverview,
  TrustCenterSettings,
  UpdateSettingsInput,
  UpdateTrustCenterSettingsBody,
  WithdrawTrustCenterDocumentBody,
} from "./types";

const TRUST_CENTER_PATH = "/api/trust-center";
const VENDOR_STATUSES: ReadonlySet<string> = new Set(["proposed", "approved", "in_use", "ended"]);
const PROCESSING_ROLES: ReadonlySet<string> = new Set(["none", "processor", "subprocessor"]);

/** Thrown when the server answers for another workspace, member or role than the active session. */
export class TrustCenterScopeError extends Error {
  constructor() {
    super("Trust Center response does not match the active operator session");
    this.name = "TrustCenterScopeError";
  }
}

/** API failure with the server's machine-readable reason code (e.g. `document_already_published`). */
export class TrustCenterApiError extends ApiError {
  constructor(status: number, readonly code?: string) {
    super(status);
    this.name = "TrustCenterApiError";
  }
}

function timed(signal: AbortSignal): AbortSignal {
  return AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isPerson(value: unknown): boolean {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isDocumentStatus(value: unknown): value is TrustCenterDocumentStatus {
  return value === "published" || value === "withdrawn";
}

function isPublicSubprocessor(value: unknown): value is PublicSubprocessor {
  return isRecord(value)
    && typeof value.name === "string"
    && typeof value.processingRole === "string"
    && PROCESSING_ROLES.has(value.processingRole)
    && typeof value.status === "string"
    && VENDOR_STATUSES.has(value.status);
}

function isTrustCenterSettings(value: unknown): value is TrustCenterSettings {
  return isRecord(value)
    && typeof value.slug === "string" && value.slug.trim() !== ""
    && typeof value.title === "string"
    && (value.summary === null || typeof value.summary === "string")
    && typeof value.subprocessorsEnabled === "boolean"
    && (value.updatedAt === null || isTimestamp(value.updatedAt))
    && (value.updatedBy === null || isPerson(value.updatedBy));
}

function isTrustCenterDocument(value: unknown): value is TrustCenterDocument {
  return isRecord(value)
    && typeof value.id === "string" && value.id.length > 0
    && typeof value.documentId === "string" && value.documentId.length > 0
    && typeof value.documentTitle === "string"
    && typeof value.documentVersion === "number" && Number.isSafeInteger(value.documentVersion) && value.documentVersion > 0
    && typeof value.fileName === "string"
    && typeof value.contentType === "string"
    && typeof value.sizeBytes === "number" && Number.isSafeInteger(value.sizeBytes) && value.sizeBytes >= 0
    && typeof value.digest === "string"
    && typeof value.publicTitle === "string"
    && (value.publicSummary === null || typeof value.publicSummary === "string")
    && isDocumentStatus(value.status)
    && isTimestamp(value.publishedAt)
    && isPerson(value.publishedBy)
    && (value.withdrawnAt === null || isTimestamp(value.withdrawnAt))
    && (value.withdrawnBy === null || isPerson(value.withdrawnBy));
}

function requireOperatorScope(payload: unknown, access: WorkspaceAccess): asserts payload is Record<string, unknown> {
  if (
    access.role !== "operator"
    || !isRecord(payload)
    || !isRecord(payload.access)
    || payload.access.workspaceId !== access.workspaceId
    || payload.access.memberId !== access.memberId
    || payload.access.role !== "operator"
  ) {
    throw new TrustCenterScopeError();
  }
}

async function requestJson(path: string, access: WorkspaceAccess, options: RequestInit & { signal: AbortSignal }) {
  if (access.role !== "operator") throw new TrustCenterScopeError();
  const response = await fetch(path, { ...options, cache: "no-store", signal: timed(options.signal) });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined;
    throw new TrustCenterApiError(response.status, code);
  }
  requireOperatorScope(payload, access);
  return payload;
}

/** Loads the operator Trust Center overview: settings, publication history, and live subprocessor preview. */
export async function loadTrustCenter(access: WorkspaceAccess, signal: AbortSignal): Promise<TrustCenterOverview> {
  const payload = await requestJson(TRUST_CENTER_PATH, access, { method: "GET", signal });
  if (
    typeof payload.documentStorageAvailable !== "boolean"
    || !isTrustCenterSettings(payload.settings)
    || !Array.isArray(payload.documents) || !payload.documents.every(isTrustCenterDocument)
    || typeof payload.publishedCount !== "number" || !Number.isSafeInteger(payload.publishedCount) || payload.publishedCount < 0
    || typeof payload.withdrawnCount !== "number" || !Number.isSafeInteger(payload.withdrawnCount) || payload.withdrawnCount < 0
    || !Array.isArray(payload.subprocessors) || !payload.subprocessors.every(isPublicSubprocessor)
  ) {
    throw new Error("Invalid Trust Center overview response");
  }
  return payload as unknown as TrustCenterOverview;
}

/** Updates Trust Center settings, such as turning the public subprocessor list on or off. */
export async function updateTrustCenterSettings(
  access: WorkspaceAccess,
  input: UpdateSettingsInput,
  signal: AbortSignal,
): Promise<TrustCenterSettings> {
  const body: UpdateTrustCenterSettingsBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    subprocessorsEnabled: input.subprocessorsEnabled,
    ...(input.title !== undefined ? { title: input.title } : {}),
    ...(input.summary !== undefined ? { summary: input.summary } : {}),
  };
  const payload = await requestJson(`${TRUST_CENTER_PATH}/settings`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isTrustCenterSettings(payload.settings)) throw new Error("Invalid Trust Center settings response");
  return payload.settings;
}

/** Publishes an existing workspace evidence document to the public Trust Center. */
export async function publishTrustCenterDocument(
  access: WorkspaceAccess,
  input: PublishDocumentInput,
  requestId: string,
  signal: AbortSignal,
): Promise<TrustCenterDocument> {
  const body: PublishTrustCenterDocumentBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    documentId: input.documentId,
    ...(input.version !== undefined ? { version: input.version } : {}),
    ...(input.publicTitle !== undefined ? { publicTitle: input.publicTitle } : {}),
    ...(input.publicSummary !== undefined ? { publicSummary: input.publicSummary } : {}),
  };
  const payload = await requestJson(`${TRUST_CENTER_PATH}/documents`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isTrustCenterDocument(payload.document)) throw new Error("Invalid published Trust Center document response");
  return payload.document;
}

/** Withdraws a published document from the public Trust Center immediately. */
export async function withdrawTrustCenterDocument(
  access: WorkspaceAccess,
  id: string,
  signal: AbortSignal,
): Promise<TrustCenterDocument> {
  const body: WithdrawTrustCenterDocumentBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
  };
  const payload = await requestJson(`${TRUST_CENTER_PATH}/documents/${encodeURIComponent(id)}/withdraw`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isTrustCenterDocument(payload.document) || payload.document.id !== id) {
    throw new Error("Invalid withdrawn Trust Center document response");
  }
  return payload.document;
}

/** Public anonymous download path for a published Trust Center document. */
export function publicDocumentDownloadHref(slug: string, id: string): string {
  return `/api/public/trust-center/${encodeURIComponent(slug)}/documents/${encodeURIComponent(id)}/download`;
}
