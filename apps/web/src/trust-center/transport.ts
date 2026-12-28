import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { isPersonOf } from "../people/personRecord";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonNegativeSafeInteger, isNullableTimestamp, isOneOf, isPositiveSafeInteger, isProgramRecordId, isRecord, isTimestamp } from "../shared/decoders";
import { EMAILED_WRITE_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { ACCESS_LINK_EMAILS, isTrustCenterUpdate } from "./types";
import type {
  AccessRequestDecisionResult,
  PublicSubprocessor,
  TrustCenterAccessRequest,
  PublishDocumentInput,
  PublishTrustCenterUpdate,
  PublishUpdateInput,
  PublishPolicyInput,
  PublishTrustCenterDocumentBody,
  PublishTrustCenterPolicyBody,
  TrustCenterDocument,
  TrustCenterDocumentStatus,
  TrustCenterFramework,
  TrustCenterOverview,
  TrustCenterPolicy,
  TrustCenterSettings,
  TrustCenterUpdate,
  TrustCenterUpdatePage,
  UpdatePublishedDocumentInput,
  UpdateSettingsInput,
  UpdateTrustCenterDocumentBody,
  UpdateTrustCenterSettingsBody,
  CheckCustomDomainBody,
  UnprovenStatus,
  WithdrawTrustCenterDocumentBody,
  WithdrawTrustCenterPolicyBody,
} from "./types";

const TRUST_CENTER_PATH = "/api/trust-center";
const VENDOR_STATUSES: ReadonlySet<string> = new Set(["proposed", "approved", "in_use", "ended"]);
const PROCESSING_ROLES: ReadonlySet<string> = new Set(["none", "processor", "subprocessor"]);

/** Thrown when the server answers for another workspace, member or role than the active session. */
export class TrustCenterScopeError extends ControlScopeError {
  constructor() {
    super("Trust Center response does not match the active operator session");
    this.name = "TrustCenterScopeError";
  }
}

function isPerson(value: unknown): boolean {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isDocumentAccess(value: unknown): boolean {
  return value === undefined || value === "public" || value === "on_request";
}

const REQUEST_STATUSES: ReadonlySet<string> = new Set(["pending", "approved", "expired", "declined", "revoked"]);

function isAccessRequest(value: unknown): value is TrustCenterAccessRequest {
  return isRecord(value)
    && typeof value.id === "string" && value.id.length > 0
    && (value.requesterName === null || typeof value.requesterName === "string")
    && (value.requesterEmail === null || typeof value.requesterEmail === "string")
    && isNullableTimestamp(value.requesterErasedAt)
    && typeof value.organisation === "string"
    && (value.purpose === null || typeof value.purpose === "string")
    && typeof value.status === "string" && REQUEST_STATUSES.has(value.status)
    && isTimestamp(value.requestedAt)
    && isNullableTimestamp(value.emailConfirmedAt)
    && isNullableTimestamp(value.decidedAt)
    && (value.decidedBy === null || isPerson(value.decidedBy))
    && isNullableTimestamp(value.expiresAt)
    && isNullableTimestamp(value.ndaAcceptedAt)
    && isNullableTimestamp(value.revokedAt)
    && isNonNegativeSafeInteger(value.downloadCount)
    && Array.isArray(value.documents)
    && value.documents.every((doc) => isRecord(doc)
      && typeof doc.id === "string"
      && typeof doc.title === "string"
      && typeof doc.published === "boolean"
      && (doc.unstamped === undefined || typeof doc.unstamped === "boolean")
      && isNonNegativeSafeInteger(doc.downloadCount));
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
    && typeof value.publicUrl === "string" && /^https?:\/\//.test(value.publicUrl)
    && typeof value.title === "string"
    && (value.summary === null || typeof value.summary === "string")
    && (value.questionnaireUploadsEnabled === undefined || typeof value.questionnaireUploadsEnabled === "boolean")
    && (value.privacyRequestsEnabled === undefined || typeof value.privacyRequestsEnabled === "boolean")
    && typeof value.subprocessorsEnabled === "boolean"
    && (value.updatedAt === null || isTimestamp(value.updatedAt))
    && (value.updatedBy === null || isPerson(value.updatedBy));
}

/** The settings with every list and optional value present, for an answer that leaves them out. */
function withSettingsDefaults(settings: TrustCenterSettings): TrustCenterSettings {
  return {
    ...settings,
    publicVisible: settings.publicVisible ?? true,
    indexingEnabled: settings.indexingEnabled ?? true,
    questionnaireUploadsEnabled: settings.questionnaireUploadsEnabled === true,
    privacyRequestsEnabled: settings.privacyRequestsEnabled === true,
    contactEmail: settings.contactEmail ?? null,
    privacyUrl: settings.privacyUrl ?? null,
    links: Array.isArray(settings.links) ? settings.links : [],
    autoApproveDomains: Array.isArray(settings.autoApproveDomains) ? settings.autoApproveDomains : [],
    ndaExempt: Array.isArray(settings.ndaExempt) ? settings.ndaExempt : [],
    blockedSenders: Array.isArray(settings.blockedSenders) ? settings.blockedSenders : [],
    brandAccent: settings.brandAccent ?? null,
    design: settings.design ?? "classic",
    faviconUrl: typeof settings.faviconUrl === "string" ? settings.faviconUrl : null,
    faqs: Array.isArray(settings.faqs) ? settings.faqs : [],
    commitments: Array.isArray(settings.commitments) ? settings.commitments : [],
    hiddenSections: Array.isArray(settings.hiddenSections) ? settings.hiddenSections : [],
    customDomain: settings.customDomain ?? null,
  };
}

/** Where an operator downloads the PDF record of a requester's acceptance of the terms. */
export function ndaRecordPath(requestId: string): string {
  return `${TRUST_CENTER_PATH}/access-requests/${encodeURIComponent(requestId)}/nda-record`;
}

function withFrameworkDefaults(value: unknown, index: number): TrustCenterFramework {
  const framework = isRecord(value) ? value : {};
  return {
    packId: typeof framework.packId === "string" ? framework.packId : `unknown-${index}`,
    origin: framework.origin === "shipped" ? "shipped" : "custom",
    framework: typeof framework.framework === "string" ? framework.framework : "",
    name: typeof framework.name === "string" ? framework.name : "",
    status: framework.status === "in_progress" || framework.status === "compliant" ? framework.status : null,
    certificateId: typeof framework.certificateId === "string" ? framework.certificateId : null,
  };
}

function isTrustCenterDocument(value: unknown): value is TrustCenterDocument {
  return isRecord(value)
    && typeof value.id === "string" && value.id.length > 0
    && typeof value.documentId === "string" && value.documentId.length > 0
    && typeof value.documentTitle === "string"
    && isPositiveSafeInteger(value.documentVersion)
    && typeof value.fileName === "string"
    && typeof value.contentType === "string"
    && isNonNegativeSafeInteger(value.sizeBytes)
    && typeof value.digest === "string"
    && typeof value.publicTitle === "string"
    && (value.publicSummary === null || typeof value.publicSummary === "string")
    && isDocumentAccess(value.access)
    && (value.validUntil === null || isControlDate(value.validUntil))
    && typeof value.expired === "boolean"
    && isDocumentStatus(value.status)
    && isTimestamp(value.publishedAt)
    && isPerson(value.publishedBy)
    && (value.updatedAt === undefined || value.updatedAt === null || isTimestamp(value.updatedAt))
    && (value.updatedBy === undefined || value.updatedBy === null || isPerson(value.updatedBy))
    && (value.withdrawnAt === null || isTimestamp(value.withdrawnAt))
    && (value.withdrawnBy === null || isPerson(value.withdrawnBy));
}

function requireOperatorScope(payload: unknown, access: WorkspaceAccess): asserts payload is Record<string, unknown> {
  if (
    access.role !== "operator"
    || !isRecord(payload)
    || !isRecord(payload.access)
    || typeof payload.access.workspaceId !== "string"
    || typeof payload.access.memberId !== "string"
    || typeof payload.access.role !== "string"
    || !sameMemberScope(
      {
        workspaceId: payload.access.workspaceId,
        memberId: payload.access.memberId,
        role: payload.access.role as WorkspaceAccess["role"],
      },
      access,
    )
  ) {
    throw new TrustCenterScopeError();
  }
}

async function requestJson(
  path: string,
  access: WorkspaceAccess,
  options: RequestInit & { signal: AbortSignal },
  timeoutMs?: number,
) {
  if (access.role !== "operator") throw new TrustCenterScopeError();
  const response = await fetch(path, { ...options, cache: "no-store", signal: withRequestTimeout(options.signal, timeoutMs) });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  }
  requireOperatorScope(payload, access);
  return payload;
}

export type UpdateFeedPage = Pick<TrustCenterUpdatePage, "subscriberCount" | "emailEnabled"> & {
  items: TrustCenterUpdate[];
  nextBefore: string | null;
};

export async function loadTrustCenterUpdates(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<UpdateFeedPage> {
  const cursor = before ? `?before=${encodeURIComponent(before)}` : "";
  const { updates, nextBefore, subscriberCount, emailEnabled } = await requestJson(
    `${TRUST_CENTER_PATH}/updates${cursor}`, access, { method: "GET", signal },
  );
  if (
    !Array.isArray(updates) || !updates.every(isTrustCenterUpdate)
    || !isNonNegativeSafeInteger(subscriberCount) || typeof emailEnabled !== "boolean"
    || (nextBefore !== null && (typeof nextBefore !== "string" || nextBefore !== updates.at(-1)?.id))
  ) {
    throw new Error("Invalid Trust Center updates response");
  }
  return { items: updates, nextBefore, subscriberCount, emailEnabled };
}

export async function publishTrustCenterUpdate(
  access: WorkspaceAccess,
  input: PublishUpdateInput,
): Promise<TrustCenterUpdate> {
  const body: PublishTrustCenterUpdate = { ...input, memberId: access.memberId, workspaceId: access.workspaceId };
  const { update } = await requestJson(`${TRUST_CENTER_PATH}/updates`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: new AbortController().signal,
  });
  if (!isTrustCenterUpdate(update)) throw new Error("Invalid published Trust Center update");
  return update;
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
  const overview = payload as unknown as TrustCenterOverview;
  return {
    ...overview,
    settings: withSettingsDefaults(overview.settings),
    frameworks: Array.isArray(payload.frameworks) ? payload.frameworks.map(withFrameworkDefaults) : [],
    emailAvailable: payload.emailAvailable === true,
  };
}

/** Updates Trust Center settings, such as turning the public subprocessor list on or off. */
export async function updateTrustCenterSettings(
  access: WorkspaceAccess,
  /** The settings the change was made on; the server refuses it if they changed since. */
  read: TrustCenterSettings,
  input: UpdateSettingsInput,
  signal: AbortSignal,
): Promise<TrustCenterSettings> {
  const body: UpdateTrustCenterSettingsBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedUpdatedAt: read.updatedAt,
    subprocessorsEnabled: input.subprocessorsEnabled ?? read.subprocessorsEnabled,
    publicVisible: input.publicVisible,
    indexingEnabled: input.indexingEnabled,
    questionnaireUploadsEnabled: input.questionnaireUploadsEnabled,
    privacyRequestsEnabled: input.privacyRequestsEnabled,
    ...(input.title !== undefined ? { title: input.title } : {}),
    ...(input.summary !== undefined ? { summary: input.summary } : {}),
    ...(input.frameworksEnabled !== undefined ? { frameworksEnabled: input.frameworksEnabled } : {}),
    ...(input.ndaText !== undefined ? { ndaText: input.ndaText } : {}),
    ...(input.accessDays !== undefined ? { accessDays: input.accessDays } : {}),
    ...(input.contactEmail !== undefined ? { contactEmail: input.contactEmail } : {}),
    ...(input.privacyUrl !== undefined ? { privacyUrl: input.privacyUrl } : {}),
    ...(input.links !== undefined ? { links: input.links } : {}),
    ...(input.autoApproveDomains !== undefined ? { autoApproveDomains: input.autoApproveDomains } : {}),
    ...(input.frameworks !== undefined ? { frameworks: input.frameworks } : {}),
    ...(input.ndaExempt !== undefined ? { ndaExempt: input.ndaExempt } : {}),
    ...(input.blockedSenders !== undefined ? { blockedSenders: input.blockedSenders } : {}),
    ...(input.brandAccent !== undefined ? { brandAccent: input.brandAccent } : {}),
    ...(input.design !== undefined ? { design: input.design } : {}),
    ...(input.favicon !== undefined ? { favicon: input.favicon } : {}),
    ...(input.faqs !== undefined ? { faqs: input.faqs } : {}),
    ...(input.commitments !== undefined ? { commitments: input.commitments } : {}),
    ...(input.hiddenSections !== undefined ? { hiddenSections: input.hiddenSections } : {}),
    ...(input.customDomain !== undefined ? { customDomain: input.customDomain } : {}),
  };
  const payload = await requestJson(`${TRUST_CENTER_PATH}/settings`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isTrustCenterSettings(payload.settings)) throw new Error("Invalid Trust Center settings response");
  return withSettingsDefaults(payload.settings);
}

/** Reads the custom domain's DNS records now and returns the settings with what was found. */
export async function checkTrustCenterCustomDomain(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<TrustCenterSettings> {
  const body: CheckCustomDomainBody = { workspaceId: access.workspaceId, memberId: access.memberId };
  const payload = await requestJson(`${TRUST_CENTER_PATH}/custom-domain/check`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isTrustCenterSettings(payload.settings)) throw new Error("Invalid Trust Center settings response");
  return withSettingsDefaults(payload.settings);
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
    ...(input.confirmNonPublicDisclosure ? { confirmNonPublicDisclosure: true } : {}),
    ...(input.allowUnstamped ? { allowUnstamped: true } : {}),
    ...(input.access && input.access !== "public" ? { access: input.access } : {}),
    ...(input.validUntil ? { validUntil: input.validUntil } : {}),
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

/** Updates a published Trust Center document's display metadata or publishes a newer version in place. */
export async function updateTrustCenterDocument(
  access: WorkspaceAccess,
  input: UpdatePublishedDocumentInput,
  signal: AbortSignal,
): Promise<TrustCenterDocument> {
  const body: UpdateTrustCenterDocumentBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    ...(input.version !== undefined ? { version: input.version } : {}),
    ...(input.publicTitle !== undefined ? { publicTitle: input.publicTitle } : {}),
    ...(input.publicSummary !== undefined ? { publicSummary: input.publicSummary } : {}),
    ...(input.confirmNonPublicDisclosure ? { confirmNonPublicDisclosure: true } : {}),
    ...(input.allowUnstamped ? { allowUnstamped: true } : {}),
    ...(input.access !== undefined ? { access: input.access } : {}),
    ...(input.validUntil !== undefined ? { validUntil: input.validUntil } : {}),
    expectedUpdatedAt: input.expectedUpdatedAt,
  };
  const payload = await requestJson(`${TRUST_CENTER_PATH}/documents/${encodeURIComponent(input.id)}`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (!isTrustCenterDocument(payload.document) || payload.document.id !== input.id) {
    throw new Error("Invalid updated Trust Center document response");
  }
  return payload.document;
}

/**
 * Withdraws a published document from the public Trust Center immediately. `frameworkStatus` is what the frameworks
 * shown as compliant with it as their proof read from now on, and is required while there is one.
 */
export async function withdrawTrustCenterDocument(
  access: WorkspaceAccess,
  id: string,
  frameworkStatus: UnprovenStatus | undefined,
  signal: AbortSignal,
): Promise<TrustCenterDocument> {
  const body: WithdrawTrustCenterDocumentBody = {
    frameworkStatus,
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

function isPolicyStatus(value: unknown): value is TrustCenterPolicy["status"] {
  return value === "not_public" || value === "public" || value === "waiting_for_revision" || value === "not_in_force";
}

function isTrustCenterPolicy(value: unknown): value is TrustCenterPolicy {
  return isRecord(value)
    && isProgramRecordId(value.policyId)
    && typeof value.title === "string"
    && isPolicyStatus(value.status)
    && (value.inForceRevision === null || isPositiveSafeInteger(value.inForceRevision))
    && (value.effectiveFrom === null || isControlDate(value.effectiveFrom))
    && (value.scheduledRevision === null || isPositiveSafeInteger(value.scheduledRevision))
    && (value.scheduledOn === null || isControlDate(value.scheduledOn))
    && (value.publishedRevision === null || isPositiveSafeInteger(value.publishedRevision))
    && (value.automaticUpdates === null || typeof value.automaticUpdates === "boolean")
    && (value.publicSummary === null || typeof value.publicSummary === "string")
    && isNullableTimestamp(value.updatedAt)
    && (value.updatedBy === null || isPerson(value.updatedBy));
}

/** Loads the policies that can be published on the Trust Center or are, with what visitors see of each. */
export async function loadTrustCenterPolicies(access: WorkspaceAccess, signal: AbortSignal): Promise<TrustCenterPolicy[]> {
  const { policies } = await requestJson(`${TRUST_CENTER_PATH}/policies`, access, { method: "GET", signal });
  if (!Array.isArray(policies) || !policies.every(isTrustCenterPolicy)) {
    throw new Error("Invalid Trust Center policies response");
  }
  return policies;
}

async function writeTrustCenterPolicy(
  access: WorkspaceAccess,
  policyId: string,
  path: string,
  method: "PUT" | "POST",
  body: PublishTrustCenterPolicyBody | WithdrawTrustCenterPolicyBody,
): Promise<TrustCenterPolicy> {
  const { policy } = await requestJson(`${TRUST_CENTER_PATH}/policies/${encodeURIComponent(policyId)}${path}`, access, {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: new AbortController().signal,
  });
  if (!isTrustCenterPolicy(policy) || policy.policyId !== policyId) {
    throw new Error("Invalid Trust Center policy response");
  }
  return policy;
}

/** Publishes the revision in force as `read` showed it, or changes how the policy is published. */
export function publishTrustCenterPolicy(
  access: WorkspaceAccess,
  read: TrustCenterPolicy & { inForceRevision: number },
  input: PublishPolicyInput,
): Promise<TrustCenterPolicy> {
  return writeTrustCenterPolicy(access, read.policyId, "", "PUT", {
    ...input,
    revision: read.inForceRevision,
    expectedUpdatedAt: read.updatedAt,
    workspaceId: access.workspaceId,
    memberId: access.memberId,
  });
}

/** Takes a policy off the public Trust Center immediately. */
export function withdrawTrustCenterPolicy(access: WorkspaceAccess, policyId: string): Promise<TrustCenterPolicy> {
  return writeTrustCenterPolicy(access, policyId, "/withdraw", "POST", {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
  });
}

/** Public anonymous download path for a published Trust Center document. */
export function publicDocumentDownloadHref(slug: string, id: string): string {
  return `/api/public/trust-center/${encodeURIComponent(slug)}/documents/${encodeURIComponent(id)}/download`;
}

export interface AccessRequestList {
  requests: TrustCenterAccessRequest[];
  /** Unconfirmed requests that join the list once the team has decided on others. */
  keptCount: number;
}

/** Loads every waiting access request, then the most recent decided ones. */
export async function loadAccessRequests(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<AccessRequestList> {
  const payload = await requestJson(`${TRUST_CENTER_PATH}/access-requests`, access, { method: "GET", signal });
  if (!Array.isArray(payload.requests) || !payload.requests.every(isAccessRequest) || typeof payload.keptCount !== "number") {
    throw new Error("Invalid Trust Center access request list");
  }
  return { requests: payload.requests, keptCount: payload.keptCount };
}

/** The most requests the server declines in one call; more can wait once unconfirmed ones were handed over. */
const DECLINE_WAITING_MAX = 200;

/** Declines the named requests that still wait and returns how many that were. */
export async function declineWaitingRequests(
  access: WorkspaceAccess,
  requestIds: readonly string[],
  signal: AbortSignal,
): Promise<number> {
  let declined = 0;
  for (let start = 0; start < requestIds.length; start += DECLINE_WAITING_MAX) {
    const payload = await requestJson(`${TRUST_CENTER_PATH}/access-requests/decline-waiting`, access, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestIds: requestIds.slice(start, start + DECLINE_WAITING_MAX),
      }),
      signal,
    });
    if (typeof payload.declined !== "number") throw new Error("Invalid declined Trust Center access requests");
    declined += payload.declined;
  }
  return declined;
}

export type AccessRequestAction = "approve" | "decline" | "revoke" | "link" | "erase-requester";

/** Records an operator decision on an access request. */
export async function decideAccessRequest(
  access: WorkspaceAccess,
  id: string,
  action: AccessRequestAction,
  extra: { days?: number; reason?: string; expectedRequestedAt?: string },
  signal: AbortSignal,
): Promise<AccessRequestDecisionResult> {
  const body = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    ...(action === "approve" && extra.days !== undefined ? { days: extra.days } : {}),
    ...(action === "approve" && extra.expectedRequestedAt ? { expectedRequestedAt: extra.expectedRequestedAt } : {}),
    ...(action === "decline" && extra.reason ? { reason: extra.reason } : {}),
  };
  const payload = await requestJson(
    `${TRUST_CENTER_PATH}/access-requests/${encodeURIComponent(id)}/${action}`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      signal,
    },
    // An approval and a new link answer once the server has tried to email the link. It is shown only in that answer.
    action === "approve" || action === "link" ? EMAILED_WRITE_TIMEOUT_MS : undefined,
  );
  if (
    !isAccessRequest(payload.request)
    || payload.request.id !== id
    || (payload.accessUrl !== undefined && (typeof payload.accessUrl !== "string" || !/^https?:\/\/\S+$/.test(payload.accessUrl)))
    || (payload.linkEmail !== undefined && !isOneOf(ACCESS_LINK_EMAILS, payload.linkEmail))
    || (payload.accessUrl === undefined) !== (payload.linkEmail === undefined)
  ) {
    throw new Error("Invalid Trust Center access request decision");
  }
  return {
    request: payload.request,
    ...(typeof payload.accessUrl === "string" ? { accessUrl: payload.accessUrl, linkEmail: payload.linkEmail } : {}),
  };
}
