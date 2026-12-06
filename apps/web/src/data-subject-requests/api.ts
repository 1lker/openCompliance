import { ApiError, decodeWorkspaceAccess, isNonNegativeSafeInteger, isRecord, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { REQUEST_TIMEOUT_MS } from "../evidence-documents/transport";
import { personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import type { PersonRecord } from "../ui/Person";
import { meets } from "../workspace-session/capabilities";
import {
  DSR_ART19_STATUSES,
  DSR_INTAKE_CHANNELS,
  DSR_OUTCOMES,
  DSR_PROCESSING_ROLES,
  DSR_QUEUE_STATES,
  DSR_REQUESTER_TYPES,
  DSR_RIGHT_TYPES,
  DSR_SYSTEM_EXECUTION_STATUSES,
  DSR_VERIFICATION_STATUSES,
} from "./format";
import { dsrApiQuery } from "./route";
import type {
  ChangeDsrOwnerInput,
  CreateDsrInput,
  DataSubjectRequestDetail,
  DataSubjectRequestDetailResponse,
  DataSubjectRequestPage,
  DataSubjectRequestSummary,
  DsrAffectedSystem,
  DsrAuditEvent,
  DsrClockPause,
  DsrCounts,
  DsrDueSoonSource,
  DsrExportRow,
  DsrListFilters,
  DsrPeriodExport,
  DsrRequesterDetails,
  DsrRequesterResponse,
  DsrRetentionRunResponse,
  DsrRightType,
  DsrSettings,
  DsrSettingsResponse,
  DsrTimelinessSummary,
  DsrWorkflowSteps,
  ExportDsrInput,
  ExtendDsrDeadlineInput,
  PauseDsrClockInput,
  RecordDsrResponseInput,
  ResumeDsrClockInput,
  UpdateDsrIdentityInput,
  UpdateDsrInput,
  UpdateDsrSettingsInput,
  UpdateDsrWorkflowInput,
} from "./types";

/** Exact `x-required-capability` strings matching the OpenAPI contract. */
export const DSR_READ_REQUIRES =
  "privacy:workspace | program_management:workspace | workspace_administration:workspace | contribution:own_controls | reviewer";
export const DSR_MANAGE_REQUIRES = "privacy:workspace";

/** Whether the signed-in session may log, edit, or read restricted requester details. */
export function hasPrivacyAccess(access: WorkspaceAccess): boolean {
  if (access.role !== "operator") return false;
  return meets(access, DSR_MANAGE_REQUIRES);
}

/** Query keys for Data subject requests, all scoped to the signed-in session. */
export const dsrKeys = {
  all: (access: WorkspaceAccess) => ["data-subject-requests", ...sessionScopeKey(access)] as const,
  lists: (access: WorkspaceAccess) => [...dsrKeys.all(access), "list"] as const,
  list: (access: WorkspaceAccess, query: string) => [...dsrKeys.lists(access), query] as const,
  details: (access: WorkspaceAccess) => [...dsrKeys.all(access), "detail"] as const,
  detail: (access: WorkspaceAccess, id: string) => [...dsrKeys.details(access), id] as const,
  requester: (access: WorkspaceAccess, id: string) => [...dsrKeys.detail(access, id), "requester"] as const,
};

/** API error carrying the server's structured refusal code (`error`). */
export class DsrApiError extends ApiError {
  constructor(status: number, readonly reason?: string) {
    super(status);
    this.name = "DsrApiError";
  }
}

export const dsrReasonMessages: Record<string, string> = {
  role_not_allowed: "Your role does not have permission to change data subject requests or view identifying details.",
  extension_reason_required: "Enter the reason for extending the statutory deadline.",
  extension_notification_date_required: "Enter the date the requester was notified of the extension.",
  extension_notice_outside_initial_month:
    "The requester must be notified of the extension on or before the initial one-month deadline.",
  invalid_extension_months: "An extension can add 1 or 2 calendar months.",
  extension_already_applied: "An extension has already been recorded for this request.",
  refusal_reason_required: "Enter the reason for refusing this request.",
  invalid_response_date: "The response date cannot be earlier than the received date.",
  clock_paused: "Resume the identity-verification pause before recording the final response.",
  request_already_closed: "This request is already closed.",
  request_not_closed: "Only closed requests can be anonymised.",
  already_anonymised: "This request's identifying details have already been anonymised.",
  clock_already_paused: "The statutory clock is already paused for identity verification.",
  clock_not_paused: "The statutory clock is not currently paused.",
  invalid_pause_date: "Enter a valid UTC pause date on or after the received date.",
  invalid_resume_date: "The resume date cannot be earlier than the pause date.",
  invalid_period: "The period start date must be on or before the end date.",
  request_id_reused: "This request conflicts with an earlier submission. Try saving again.",
};

export function dsrErrorMessage(failure: unknown, fallback: string): string {
  if (failure instanceof DsrApiError && failure.reason && Object.hasOwn(dsrReasonMessages, failure.reason)) {
    return dsrReasonMessages[failure.reason]!;
  }
  return fallback;
}

/** Fresh 32-hex idempotency token for creating a data subject request. */
export function dsrRequestId(): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function timed(signal: AbortSignal): AbortSignal {
  return AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT_MS)]);
}

function requireRecord(value: unknown, label: string): Record<string, unknown> {
  if (!isRecord(value)) throw new Error(`Invalid ${label}`);
  return value;
}

function requireString(value: unknown, label: string): string {
  if (typeof value !== "string") throw new Error(`Invalid ${label}`);
  return value;
}

function optionalString(value: unknown, label: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw new Error(`Invalid ${label}`);
  return value;
}

function requireBool(value: unknown, label: string): boolean {
  if (typeof value !== "boolean") throw new Error(`Invalid ${label}`);
  return value;
}

function requireCount(value: unknown, label: string): number {
  if (!isNonNegativeSafeInteger(value)) throw new Error(`Invalid ${label}`);
  return value;
}

function requireEnum<T extends string>(value: unknown, allowed: readonly T[], label: string): T {
  if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
    throw new Error(`Invalid ${label}`);
  }
  return value as T;
}

function optionalEnum<T extends string>(value: unknown, allowed: readonly T[], label: string): T | null {
  if (value === undefined || value === null) return null;
  return requireEnum(value, allowed, label);
}

function decodePerson(value: unknown, fallbackId?: string | null): PersonRecord | null {
  if (value === undefined || value === null) return null;
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.displayName !== "string") {
    throw new Error("Invalid person reference");
  }
  if (fallbackId !== undefined && fallbackId !== null) {
    const checked = personOf(value, fallbackId);
    if (checked === undefined) throw new Error("Mismatched person reference");
    return checked;
  }
  return value.active === undefined
    ? { id: value.id, displayName: value.displayName }
    : { id: value.id, displayName: value.displayName, active: Boolean(value.active) };
}

const DUE_SOON_SOURCES: readonly DsrDueSoonSource[] = ["workspace", "server_env", "default"];

function decodeSettings(value: unknown): DsrSettings {
  const row = requireRecord(value, "DSR settings");
  return {
    dueSoonDays: requireCount(row.dueSoonDays, "dueSoonDays"),
    retentionDays: requireCount(row.retentionDays, "retentionDays"),
    dueSoonSource: requireEnum(row.dueSoonSource, DUE_SOON_SOURCES, "dueSoonSource"),
    updatedAt: optionalString(row.updatedAt, "settings.updatedAt"),
  };
}

function decodeCounts(value: unknown): DsrCounts {
  const row = requireRecord(value, "DSR counts");
  return {
    total: requireCount(row.total, "counts.total"),
    open: requireCount(row.open, "counts.open"),
    onTrack: requireCount(row.onTrack, "counts.onTrack"),
    dueSoon: requireCount(row.dueSoon, "counts.dueSoon"),
    overdue: requireCount(row.overdue, "counts.overdue"),
    closedOnTime: requireCount(row.closedOnTime, "counts.closedOnTime"),
    closedLate: requireCount(row.closedLate, "counts.closedLate"),
    eligibleForRetention: requireCount(row.eligibleForRetention, "counts.eligibleForRetention"),
  };
}

function decodeRequesterDetails(value: unknown): DsrRequesterDetails | null {
  if (value === undefined || value === null) return null;
  const row = requireRecord(value, "requesterDetails");
  const updatedAt = optionalString(row.updatedAt, "requesterDetails.updatedAt");
  return {
    fullName: optionalString(row.fullName, "requesterDetails.fullName"),
    contactEmail: optionalString(row.contactEmail, "requesterDetails.contactEmail"),
    contactDetails: optionalString(row.contactDetails, "requesterDetails.contactDetails"),
    identifyingNotes: optionalString(row.identifyingNotes, "requesterDetails.identifyingNotes"),
    ...(updatedAt !== null ? { updatedAt } : {}),
  };
}

function decodePause(value: unknown): DsrClockPause {
  const row = requireRecord(value, "clock pause");
  return {
    id: requireString(row.id, "pause.id"),
    reason: requireEnum(row.reason, ["identity_verification_wait"] as const, "pause.reason"),
    note: optionalString(row.note, "pause.note"),
    pausedOn: requireString(row.pausedOn, "pause.pausedOn"),
    resumedOn: optionalString(row.resumedOn, "pause.resumedOn"),
    pausedDays: row.pausedDays === null || row.pausedDays === undefined ? 0 : requireCount(row.pausedDays, "pause.pausedDays"),
    pausedBy: decodePerson(row.pausedBy),
    resumedBy: decodePerson(row.resumedBy),
    createdAt: requireString(row.createdAt, "pause.createdAt"),
  };
}

function decodeWorkflowSteps(value: unknown): DsrWorkflowSteps {
  const row = requireRecord(value, "workflow steps");
  return {
    intakeDone: requireBool(row.intakeDone, "steps.intakeDone"),
    verificationDone: requireBool(row.verificationDone, "steps.verificationDone"),
    assessmentDone: requireBool(row.assessmentDone, "steps.assessmentDone"),
    executionDone: requireBool(row.executionDone, "steps.executionDone"),
    deliveryDone: requireBool(row.deliveryDone, "steps.deliveryDone"),
  };
}

function decodeAffectedSystem(value: unknown): DsrAffectedSystem {
  const row = requireRecord(value, "affected system");
  return {
    scopeEntryId: requireString(row.scopeEntryId, "affectedSystem.scopeEntryId"),
    name: requireString(row.name, "affectedSystem.name"),
    kind: requireString(row.kind, "affectedSystem.kind"),
    executionStatus: requireEnum(row.executionStatus, DSR_SYSTEM_EXECUTION_STATUSES, "affectedSystem.executionStatus"),
    completedOn: optionalString(row.completedOn, "affectedSystem.completedOn"),
    note: optionalString(row.note, "affectedSystem.note"),
  };
}

function decodeAuditDetail(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value === "string") return value;
  if (isRecord(value)) {
    const parts = Object.entries(value)
      .filter(([, entry]) => entry !== null && entry !== undefined && entry !== "")
      .map(([key, entry]) => `${key}: ${typeof entry === "object" ? JSON.stringify(entry) : String(entry)}`);
    return parts.length > 0 ? parts.join(" · ") : null;
  }
  return String(value);
}

function decodeAuditEvent(value: unknown): DsrAuditEvent {
  const row = requireRecord(value, "audit event");
  return {
    id: requireString(row.id, "event.id"),
    kind: requireString(row.kind, "event.kind"),
    actor: decodePerson(row.actor),
    occurredAt: requireString(row.occurredAt, "event.occurredAt"),
    detail: decodeAuditDetail(row.detail),
  };
}

function decodeRightTypes(value: unknown): DsrRightType[] {
  if (!Array.isArray(value)) throw new Error("Invalid requestTypes");
  return value.map((item) => requireEnum(item, DSR_RIGHT_TYPES, "requestType"));
}

function decodeSummary(value: unknown): DataSubjectRequestSummary {
  const row = requireRecord(value, "DSR summary");
  const ownerMemberId = optionalString(row.ownerMemberId, "ownerMemberId");
  return {
    id: requireString(row.id, "id"),
    requesterRef: requireString(row.requesterRef, "requesterRef"),
    receivedOn: requireString(row.receivedOn, "receivedOn"),
    intakeChannel: requireEnum(row.intakeChannel, DSR_INTAKE_CHANNELS, "intakeChannel"),
    processingRole: requireEnum(row.processingRole, DSR_PROCESSING_ROLES, "processingRole"),
    requesterType: requireEnum(row.requesterType, DSR_REQUESTER_TYPES, "requesterType"),
    requestTypes: decodeRightTypes(row.requestTypes),
    summary: requireString(row.summary, "summary"),
    ownerMemberId,
    owner: decodePerson(row.owner, ownerMemberId),
    identityVerificationStatus: requireEnum(
      row.identityVerificationStatus,
      DSR_VERIFICATION_STATUSES,
      "identityVerificationStatus",
    ),
    initialDueOn: requireString(row.initialDueOn, "initialDueOn"),
    effectiveDueOn: requireString(row.effectiveDueOn, "effectiveDueOn"),
    extensionApplied: requireBool(row.extensionApplied, "extensionApplied"),
    extensionMonths: requireCount(row.extensionMonths, "extensionMonths"),
    clockPaused: requireBool(row.clockPaused, "clockPaused"),
    totalPausedDays: requireCount(row.totalPausedDays, "totalPausedDays"),
    queueState: requireEnum(row.queueState, DSR_QUEUE_STATES, "queueState"),
    outcome: optionalEnum(row.outcome, DSR_OUTCOMES, "outcome"),
    respondedOn: optionalString(row.respondedOn, "respondedOn"),
    answeredLate: requireBool(row.answeredLate, "answeredLate"),
    closedAt: optionalString(row.closedAt, "closedAt"),
    anonymisedAt: optionalString(row.anonymisedAt, "anonymisedAt"),
    art19Applicable: requireBool(row.art19Applicable, "art19Applicable"),
    art19NoticeStatus: requireEnum(row.art19NoticeStatus, DSR_ART19_STATUSES, "art19NoticeStatus"),
    createdAt: requireString(row.createdAt, "createdAt"),
    updatedAt: requireString(row.updatedAt, "updatedAt"),
  };
}

function decodeDetail(value: unknown): DataSubjectRequestDetail {
  const summary = decodeSummary(value);
  const row = requireRecord(value, "DSR detail");
  if (!Array.isArray(row.pauses) || !Array.isArray(row.affectedSystems) || !Array.isArray(row.events)) {
    throw new Error("Invalid DSR detail lists");
  }
  const selectedEngagementIds = Array.isArray(row.selectedEngagementIds)
    ? row.selectedEngagementIds.map((item) => requireString(item, "selectedEngagementId"))
    : [];
  const hasRequesterDetails = Object.hasOwn(row, "requesterDetails") && row.requesterDetails !== undefined;
  return {
    ...summary,
    identityVerificationMethod: optionalString(row.identityVerificationMethod, "identityVerificationMethod"),
    identityVerifiedOn: optionalString(row.identityVerifiedOn, "identityVerifiedOn"),
    extensionReason: optionalString(row.extensionReason, "extensionReason"),
    extensionNotifiedOn: optionalString(row.extensionNotifiedOn, "extensionNotifiedOn"),
    extendedDueOn: optionalString(row.extendedDueOn, "extendedDueOn"),
    deadlineRuleSummary: requireString(row.deadlineRuleSummary, "deadlineRuleSummary"),
    pauses: row.pauses.map(decodePause),
    activePause: row.activePause === null || row.activePause === undefined ? null : decodePause(row.activePause),
    steps: decodeWorkflowSteps(row.steps),
    art19RecipientsNote: optionalString(row.art19RecipientsNote, "art19RecipientsNote"),
    art19NotifiedOn: optionalString(row.art19NotifiedOn, "art19NotifiedOn"),
    thirdPartyRightsRedacted: requireBool(row.thirdPartyRightsRedacted, "thirdPartyRightsRedacted"),
    refusalReason: optionalString(row.refusalReason, "refusalReason"),
    refusalLegalBasis: optionalString(row.refusalLegalBasis, "refusalLegalBasis"),
    responseEvidenceRef: optionalString(row.responseEvidenceRef, "responseEvidenceRef"),
    effectiveDueOnAtClose: optionalString(row.effectiveDueOnAtClose, "effectiveDueOnAtClose"),
    closedBy: decodePerson(row.closedBy),
    anonymisedBy: decodePerson(row.anonymisedBy),
    createdBy: decodePerson(row.createdBy),
    updatedBy: decodePerson(row.updatedBy),
    affectedSystems: row.affectedSystems.map(decodeAffectedSystem),
    selectedEngagementIds,
    events: row.events.map(decodeAuditEvent),
    ...(hasRequesterDetails ? { requesterDetails: decodeRequesterDetails(row.requesterDetails) } : {}),
  };
}

function decodePage(value: unknown): DataSubjectRequestPage {
  const row = requireRecord(value, "DSR page");
  if (!Array.isArray(row.requests)) throw new Error("Invalid DSR page requests");
  const nextBefore = row.nextBefore === null || row.nextBefore === undefined
    ? null
    : requireString(row.nextBefore, "nextBefore");
  if (nextBefore !== null && !isProgramRecordId(nextBefore)) {
    throw new Error("Invalid nextBefore cursor");
  }
  return {
    access: decodeWorkspaceAccess(row.access),
    canReadRequesterDetails: requireBool(row.canReadRequesterDetails, "canReadRequesterDetails"),
    canManage: requireBool(row.canManage, "canManage"),
    settings: decodeSettings(row.settings),
    counts: decodeCounts(row.counts),
    requests: row.requests.map(decodeSummary),
    total: requireCount(row.total, "total"),
    nextBefore,
  };
}

function decodeDetailResponse(value: unknown): DataSubjectRequestDetailResponse {
  const row = requireRecord(value, "DSR detail response");
  return {
    access: decodeWorkspaceAccess(row.access),
    canReadRequesterDetails: requireBool(row.canReadRequesterDetails, "canReadRequesterDetails"),
    canManage: requireBool(row.canManage, "canManage"),
    settings: decodeSettings(row.settings),
    request: decodeDetail(row.request),
  };
}

function decodeRequesterResponse(value: unknown): DsrRequesterResponse {
  const row = requireRecord(value, "DSR requester response");
  return {
    access: decodeWorkspaceAccess(row.access),
    dsrId: requireString(row.dsrId, "dsrId"),
    requesterRef: requireString(row.requesterRef, "requesterRef"),
    anonymisedAt: optionalString(row.anonymisedAt, "anonymisedAt"),
    requesterDetails: decodeRequesterDetails(row.requesterDetails),
  };
}

function decodeRetentionRunResponse(value: unknown): DsrRetentionRunResponse {
  const row = requireRecord(value, "DSR retention run response");
  if (!Array.isArray(row.anonymisedIds)) throw new Error("Invalid anonymisedIds");
  return {
    access: decodeWorkspaceAccess(row.access),
    retentionDays: requireCount(row.retentionDays, "retentionDays"),
    cutoffDate: requireString(row.cutoffDate, "cutoffDate"),
    anonymisedCount: requireCount(row.anonymisedCount, "anonymisedCount"),
    anonymisedIds: row.anonymisedIds.map((item) => requireString(item, "anonymisedId")),
  };
}

function decodeSettingsResponse(value: unknown): DsrSettingsResponse {
  const row = requireRecord(value, "DSR settings response");
  return {
    access: decodeWorkspaceAccess(row.access),
    settings: decodeSettings(row.settings),
  };
}

function decodeTimelinessSummary(value: unknown): DsrTimelinessSummary {
  const row = requireRecord(value, "timelinessSummary");
  const onTimeRatePercent =
    row.onTimeRatePercent === null || row.onTimeRatePercent === undefined
      ? null
      : typeof row.onTimeRatePercent === "number" && Number.isFinite(row.onTimeRatePercent)
        ? row.onTimeRatePercent
        : null;
  return {
    totalReceived: requireCount(row.totalReceived, "timelinessSummary.totalReceived"),
    closedTotal: requireCount(row.closedTotal, "timelinessSummary.closedTotal"),
    closedOnTime: requireCount(row.closedOnTime, "timelinessSummary.closedOnTime"),
    closedLate: requireCount(row.closedLate, "timelinessSummary.closedLate"),
    openOnTrack: requireCount(row.openOnTrack, "timelinessSummary.openOnTrack"),
    openDueSoon: requireCount(row.openDueSoon, "timelinessSummary.openDueSoon"),
    openOverdue: requireCount(row.openOverdue, "timelinessSummary.openOverdue"),
    extendedCount: requireCount(row.extendedCount, "timelinessSummary.extendedCount"),
    pausedCount: requireCount(row.pausedCount, "timelinessSummary.pausedCount"),
    anonymisedCount: requireCount(row.anonymisedCount, "timelinessSummary.anonymisedCount"),
    onTimeRatePercent,
  };
}

function decodeExportRow(value: unknown): DsrExportRow {
  const row = requireRecord(value, "export row");
  return {
    id: requireString(row.id, "exportRow.id"),
    requesterRef: requireString(row.requesterRef, "exportRow.requesterRef"),
    receivedOn: requireString(row.receivedOn, "exportRow.receivedOn"),
    intakeChannel: requireEnum(row.intakeChannel, DSR_INTAKE_CHANNELS, "exportRow.intakeChannel"),
    processingRole: requireEnum(row.processingRole, DSR_PROCESSING_ROLES, "exportRow.processingRole"),
    requesterType: requireEnum(row.requesterType, DSR_REQUESTER_TYPES, "exportRow.requesterType"),
    requestTypes: decodeRightTypes(row.requestTypes),
    identityVerificationStatus: requireEnum(
      row.identityVerificationStatus,
      DSR_VERIFICATION_STATUSES,
      "exportRow.identityVerificationStatus",
    ),
    initialDueOn: requireString(row.initialDueOn, "exportRow.initialDueOn"),
    effectiveDueOn: requireString(row.effectiveDueOn, "exportRow.effectiveDueOn"),
    extendedDueOn: optionalString(row.extendedDueOn, "exportRow.extendedDueOn"),
    extensionMonths: requireCount(row.extensionMonths, "exportRow.extensionMonths"),
    extensionNotifiedOn: optionalString(row.extensionNotifiedOn, "exportRow.extensionNotifiedOn"),
    totalPausedDays: requireCount(row.totalPausedDays, "exportRow.totalPausedDays"),
    queueState: requireEnum(row.queueState, DSR_QUEUE_STATES, "exportRow.queueState"),
    outcome: optionalEnum(row.outcome, DSR_OUTCOMES, "exportRow.outcome"),
    respondedOn: optionalString(row.respondedOn, "exportRow.respondedOn"),
    answeredLate: requireBool(row.answeredLate, "exportRow.answeredLate"),
    anonymisedAt: optionalString(row.anonymisedAt, "exportRow.anonymisedAt"),
    art19Applicable: requireBool(row.art19Applicable, "exportRow.art19Applicable"),
    art19NoticeStatus: requireEnum(row.art19NoticeStatus, DSR_ART19_STATUSES, "exportRow.art19NoticeStatus"),
    responseEvidenceRef: optionalString(row.responseEvidenceRef, "exportRow.responseEvidenceRef"),
  };
}

function extractFileName(disposition: string | null, fallback: string): string {
  if (!disposition) return fallback;
  const match = /filename="?([^";\r\n]+)"?/i.exec(disposition);
  const candidate = match?.[1]?.trim();
  return candidate && candidate.length > 0 ? candidate : fallback;
}

async function readError(response: Response): Promise<DsrApiError> {
  let reason: string | undefined;
  try {
    const body: unknown = await response.json();
    if (isRecord(body) && typeof body.error === "string") reason = body.error;
  } catch {
    reason = undefined;
  }
  return new DsrApiError(response.status, reason);
}

async function requestJson<T>(
  path: string,
  decode: (value: unknown) => T,
  init: RequestInit,
  signal: AbortSignal,
): Promise<T> {
  const response = await fetch(path, { ...init, cache: "no-store", signal: timed(signal) });
  if (!response.ok) throw await readError(response);
  return decode(await response.json());
}

function postJson<T>(
  path: string,
  body: Record<string, unknown>,
  decode: (value: unknown) => T,
  signal: AbortSignal,
  method: "POST" | "PUT" = "POST",
): Promise<T> {
  return requestJson(
    path,
    decode,
    {
      method,
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
}

export function listDataSubjectRequests(
  filters: DsrListFilters,
  before: string | null,
  signal: AbortSignal,
): Promise<DataSubjectRequestPage> {
  const query = dsrApiQuery(filters, before).toString();
  const suffix = query ? `?${query}` : "";
  return requestJson(`/api/data-subject-requests${suffix}`, decodePage, { method: "GET" }, signal);
}

export function getDataSubjectRequest(
  id: string,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return requestJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}`,
    decodeDetailResponse,
    { method: "GET" },
    signal,
  );
}

export function getDataSubjectRequestRequester(
  id: string,
  signal: AbortSignal,
): Promise<DsrRequesterResponse> {
  return requestJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/requester`,
    decodeRequesterResponse,
    { method: "GET" },
    signal,
  );
}

export function createDataSubjectRequest(
  access: WorkspaceAccess,
  requestId: string,
  input: CreateDsrInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    "/api/data-subject-requests",
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    decodeDetailResponse,
    signal,
  );
}

export function updateDataSubjectRequest(
  access: WorkspaceAccess,
  id: string,
  input: UpdateDsrInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeDetailResponse,
    signal,
    "PUT",
  );
}

export function changeDataSubjectRequestOwner(
  access: WorkspaceAccess,
  id: string,
  input: ChangeDsrOwnerInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/owner`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeDetailResponse,
    signal,
  );
}

export function updateDataSubjectRequestIdentity(
  access: WorkspaceAccess,
  id: string,
  input: UpdateDsrIdentityInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/identity`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeDetailResponse,
    signal,
  );
}

export function pauseDataSubjectRequestClock(
  access: WorkspaceAccess,
  id: string,
  input: PauseDsrClockInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/pause`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeDetailResponse,
    signal,
  );
}

export function resumeDataSubjectRequestClock(
  access: WorkspaceAccess,
  id: string,
  input: ResumeDsrClockInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/resume`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeDetailResponse,
    signal,
  );
}

export function extendDataSubjectRequestDeadline(
  access: WorkspaceAccess,
  id: string,
  input: ExtendDsrDeadlineInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/extension`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeDetailResponse,
    signal,
  );
}

export function updateDataSubjectRequestWorkflow(
  access: WorkspaceAccess,
  id: string,
  input: UpdateDsrWorkflowInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/workflow`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeDetailResponse,
    signal,
  );
}

export function recordDataSubjectRequestResponse(
  access: WorkspaceAccess,
  id: string,
  input: RecordDsrResponseInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/response`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeDetailResponse,
    signal,
  );
}

export function anonymiseDataSubjectRequest(
  access: WorkspaceAccess,
  id: string,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/anonymise`,
    { workspaceId: access.workspaceId, memberId: access.memberId },
    decodeDetailResponse,
    signal,
  );
}

export function runDataSubjectRequestRetention(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<DsrRetentionRunResponse> {
  return postJson(
    "/api/data-subject-requests/retention/run",
    { workspaceId: access.workspaceId, memberId: access.memberId },
    decodeRetentionRunResponse,
    signal,
  );
}

export function updateDataSubjectRequestSettings(
  access: WorkspaceAccess,
  input: UpdateDsrSettingsInput,
  signal: AbortSignal,
): Promise<DsrSettingsResponse> {
  return postJson(
    "/api/data-subject-requests/settings",
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    decodeSettingsResponse,
    signal,
    "PUT",
  );
}

export function selectDataSubjectRequestForEngagement(
  access: WorkspaceAccess,
  id: string,
  engagementId: string,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/engagements`,
    { workspaceId: access.workspaceId, memberId: access.memberId, engagementId },
    decodeDetailResponse,
    signal,
  );
}

export function removeDataSubjectRequestFromEngagement(
  _access: WorkspaceAccess,
  id: string,
  engagementId: string,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return requestJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/engagements/${encodeURIComponent(engagementId)}`,
    decodeDetailResponse,
    { method: "DELETE" },
    signal,
  );
}

/** Exports the strictly pseudonymised DSR register log and quarterly timeliness summary for a UTC date period. */
export async function exportDataSubjectRequests(
  access: WorkspaceAccess,
  input: ExportDsrInput,
  signal: AbortSignal,
): Promise<DsrPeriodExport> {
  const response = await fetch("/api/data-subject-requests/export", {
    method: "POST",
    cache: "no-store",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      periodFrom: input.periodFrom,
      periodUntil: input.periodUntil,
    }),
    signal: timed(signal),
  });
  if (!response.ok) throw await readError(response);
  const rawJson = await response.text();
  const parsed: unknown = JSON.parse(rawJson);
  const row = requireRecord(parsed, "DSR period export");
  if (!Array.isArray(row.rows)) throw new Error("Invalid export rows");
  const periodFrom = requireString(row.periodFrom, "export.periodFrom");
  const periodUntil = requireString(row.periodUntil, "export.periodUntil");
  const fallbackName = `data-subject-requests-${periodFrom}-to-${periodUntil}.json`;
  return {
    formatVersion: requireCount(row.formatVersion, "export.formatVersion"),
    pseudonymisedOnly: requireBool(row.pseudonymisedOnly, "export.pseudonymisedOnly"),
    workspaceId: requireString(row.workspaceId, "export.workspaceId"),
    periodFrom,
    periodUntil,
    exportedAt: requireString(row.exportedAt, "export.exportedAt"),
    timelinessSummary: decodeTimelinessSummary(row.timelinessSummary),
    rows: row.rows.map(decodeExportRow),
    fileName: extractFileName(response.headers.get("content-disposition"), fallbackName),
    rawJson,
  };
}
