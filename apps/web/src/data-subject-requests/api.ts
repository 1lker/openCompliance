import type { QueryClient } from "@tanstack/react-query";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError, readApiError } from "../shared/apiError";
import { isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import { personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { TRUST_CENTER_ACTOR, trustCenterActor } from "../trust-center/privacyActor";
import { formatDate } from "../ui/format";
import type { PersonRecord } from "../ui/Person";
import { meets } from "../workspace-session/capabilities";
import {
  addUtcDays,
  art19StatusLabel,
  DSR_ART19_STATUSES,
  DSR_EVENT_KINDS,
  DSR_INTAKE_CHANNELS,
  DSR_OUTCOMES,
  DSR_PROCESSING_ROLES,
  DSR_QUEUE_STATES,
  DSR_REQUESTER_TYPES,
  DSR_RIGHT_TYPES,
  DSR_SYSTEM_EXECUTION_STATUSES,
  DSR_VERIFICATION_STATUSES,
  formatRightTypes,
  outcomeLabel,
  verificationStatusLabel,
} from "./format";
import { dsrApiQuery } from "./route";
import type {
  AcceptDsrInput,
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
  DsrErasureBlockedItem,
  DsrErasureRetainedItem,
  DsrErasureResultResponse,
  DsrErasureTombstone,
  DsrEventKind,
  DsrEventPage,
  DsrEvidenceClass,
  DsrExportRow,
  DsrListFilters,
  DsrPeriodExport,
  DsrRequesterDetails,
  DsrRequesterResponse,
  DsrRetentionBlocker,
  DsrRetentionRunResponse,
  DsrRightType,
  DsrSettings,
  DsrSettingsResponse,
  DsrSystemRemediationTask,
  DsrTimelinessSummary,
  DsrWorkflowSteps,
  ExecuteDsrErasureInput,
  ExportDsrInput,
  ExtendDsrDeadlineInput,
  PauseDsrClockInput,
  ReassignDsrSystemTaskOwnerInput,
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
  events: (access: WorkspaceAccess, id: string, before: string | null) =>
    [...dsrKeys.detail(access, id), "events", before ?? ""] as const,
  /** Page `page` (2 or later) of the audit timeline, counted from the first page the request record carries. */
  eventPage: (access: WorkspaceAccess, id: string, page: number, firstPageEnd: string | null, total: number) =>
    [...dsrKeys.detail(access, id), "event-page", page, firstPageEnd ?? "", total] as const,
  requester: (access: WorkspaceAccess, id: string) => [...dsrKeys.detail(access, id), "requester"] as const,
};

/** Extracts structured retention hold blockers returned by `POST /erasure/execute` on HTTP 409. */
export function dsrBlockedItemsFromError(failure: unknown): DsrErasureBlockedItem[] {
  if (!(failure instanceof ApiError) || !isRecord(failure.payload) || !Array.isArray(failure.payload.blockedItems)) {
    return [];
  }
  return failure.payload.blockedItems
    .map(decodeBlockedItem)
    .filter((item): item is DsrErasureBlockedItem => item !== null);
}

export const dsrReasonMessages: Record<string, string> = {
  role_not_allowed: "Your role does not have permission to change data subject requests or view identifying details.",
  extension_reason_required: "Enter the reason for extending the statutory deadline.",
  extension_notification_date_required: "Enter the date the requester was notified of the extension.",
  extension_notice_outside_initial_month:
    "The requester must be notified of the extension on or before the pause-adjusted initial one-month deadline.",
  invalid_extension_months: "An extension can add 1 or 2 calendar months.",
  extension_already_applied: "An extension has already been recorded for this request.",
  refusal_reason_required: "Enter the reason for refusing this request.",
  invalid_response_date: "The response date cannot be earlier than the received date.",
  clock_paused: "Resume the identity-verification pause before continuing.",
  request_already_closed: "This request is already closed.",
  request_not_closed: "Only closed requests can be anonymized.",
  already_anonymised: "This request's identifying details have already been anonymized.",
  clock_already_paused: "The statutory clock is already paused for identity verification.",
  clock_not_paused: "The statutory clock is not currently paused.",
  identity_already_verified:
    "The clock cannot be paused for identity verification once identity is verified or not needed.",
  pause_interval_overlaps: "A pause cannot overlap or start before a previously completed pause.",
  invalid_pause_date: "Enter a valid UTC pause date on or after the received date.",
  invalid_resume_date: "The resume date cannot be earlier than the pause date.",
  requester_ref_already_exists: "A request with this pseudonymous reference already exists.",
  dsr_export_too_large: "This period export exceeds the 8 MiB limit. Choose a shorter period and try again.",
  dsr_not_erasure: "Evidence erasure can only be executed for requests that include the right to erasure.",
  dsr_not_actionable: "Only erasure, rectification, or restriction requests open per-system remediation tasks.",
  dsr_affected_systems_required: "Link at least one affected system before accepting this request.",
  dsr_open_remediation_tasks: "Close every open system remediation task before recording the final response.",
  dsr_system_has_task: "An affected system with a linked remediation task cannot be removed from an accepted request.",
  dsr_task_controls_system_status: "A system backed by a remediation task updates automatically when its task closes.",
  identity_verification_required: "Verify the requester's identity or mark verification not needed before accepting this request.",
  already_accepted: "This request has already been accepted and its system remediation tasks are open.",
  invalid_remediation_owner: "Choose an operator who can own remediation tasks.",
  remediation_conflict: "This remediation task is already closed.",
  remediation_fix_recorded: "A fix document is already waiting for verification on this task. Verify or send it back first.",
  retention_legal_basis_required: "One or more targeted records are held. Record a legal basis for retaining each held record before submitting.",
  evidence_tombstoned: "This record has already been removed and a deletion receipt is on file.",
  request_id_reused: "This request conflicts with an earlier submission. Try saving again.",
};

export function dsrErrorMessage(failure: unknown, fallback: string): string {
  if (failure instanceof ApiError && failure.reason && Object.hasOwn(dsrReasonMessages, failure.reason)) {
    return dsrReasonMessages[failure.reason]!;
  }
  return fallback;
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

function optionalCount(value: unknown, label: string): number | null {
  if (value === undefined || value === null) return null;
  return requireCount(value, label);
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
  if (value.id === TRUST_CENTER_ACTOR) return trustCenterActor();
  return value.active === undefined
    ? { id: value.id, displayName: value.displayName }
    : { id: value.id, displayName: value.displayName, active: Boolean(value.active) };
}

function decodeSettings(value: unknown): DsrSettings {
  const row = requireRecord(value, "DSR settings");
  return {
    dueSoonDays: optionalCount(row.dueSoonDays, "dueSoonDays"),
    retentionDays: optionalCount(row.retentionDays, "retentionDays"),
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

const SYSTEM_TASK_STATUSES: readonly DsrSystemRemediationTask["status"][] = ["open", "fixed", "verified"];
const SYSTEM_TASK_SEVERITIES = ["critical", "high", "medium", "low"] as const;

function decodeSystemRemediationTask(value: unknown): DsrSystemRemediationTask | null {
  if (value === undefined || value === null) return null;
  const row = requireRecord(value, "affectedSystem.remediationTask");
  return {
    id: requireString(row.id, "remediationTask.id"),
    status: requireEnum(row.status, SYSTEM_TASK_STATUSES, "remediationTask.status"),
    owner: decodePerson(row.owner),
    unowned: requireBool(row.unowned, "remediationTask.unowned"),
    severity: optionalEnum(row.severity, SYSTEM_TASK_SEVERITIES, "remediationTask.severity"),
    dueOn: optionalString(row.dueOn, "remediationTask.dueOn"),
    overdue: requireBool(row.overdue, "remediationTask.overdue"),
    closureNote: optionalString(row.closureNote, "remediationTask.closureNote"),
  };
}

function decodeAffectedSystem(value: unknown): DsrAffectedSystem {
  const row = requireRecord(value, "affected system");
  const hasTask = Object.hasOwn(row, "remediationTask") && row.remediationTask !== undefined;
  return {
    scopeEntryId: requireString(row.scopeEntryId, "affectedSystem.scopeEntryId"),
    name: requireString(row.name, "affectedSystem.name"),
    kind: requireString(row.kind, "affectedSystem.kind"),
    executionStatus: requireEnum(row.executionStatus, DSR_SYSTEM_EXECUTION_STATUSES, "affectedSystem.executionStatus"),
    completedOn: optionalString(row.completedOn, "affectedSystem.completedOn"),
    note: optionalString(row.note, "affectedSystem.note"),
    ...(hasTask ? { remediationTask: decodeSystemRemediationTask(row.remediationTask) } : {}),
  };
}

function formatDateField(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? formatDate(value) : null;
}

function formatRightArray(value: unknown): string | null {
  if (!Array.isArray(value)) return null;
  const rights = value.filter(
    (item): item is DsrRightType => typeof item === "string" && (DSR_RIGHT_TYPES as readonly string[]).includes(item),
  );
  return rights.length > 0 ? formatRightTypes(rights) : null;
}

/**
 * Turns structured `dsr_events.detail` JSON objects into plain human-readable prose:
 * never prints raw member IDs, engagement IDs, ISO dates, camelCase keys, or JSON brackets.
 */
function decodeAuditDetail(kind: DsrEventKind, value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value === "string") return value.trim() || null;
  if (!isRecord(value)) return null;

  switch (kind) {
    case "created": {
      const received = formatDateField(value.receivedOn);
      const due = formatDateField(value.initialDueOn);
      const rights = formatRightArray(value.requestTypes);
      const parts = [
        received ? `Received ${received}` : null,
        due ? `initial deadline ${due}` : null,
        rights ? `rights: ${rights}` : null,
      ].filter(Boolean);
      return parts.length > 0 ? `${parts.join("; ")}.` : null;
    }
    case "edited": {
      const rights = formatRightArray(value.requestTypes);
      return rights ? `Rights: ${rights}.` : null;
    }
    case "owner_changed":
    case "engagement_selected":
    case "engagement_removed":
      return null;
    case "identity_updated": {
      const status =
        typeof value.status === "string" && (DSR_VERIFICATION_STATUSES as readonly string[]).includes(value.status)
          ? verificationStatusLabel(value.status as (typeof DSR_VERIFICATION_STATUSES)[number])
          : null;
      const verifiedOn = formatDateField(value.verifiedOn);
      if (status && verifiedOn) return `Status set to ${status} (verified ${verifiedOn}).`;
      if (status) return `Status set to ${status}.`;
      return null;
    }
    case "clock_paused": {
      const pausedOn = formatDateField(value.pausedOn);
      return pausedOn
        ? `Paused on ${pausedOn} while awaiting identity verification.`
        : "Paused while awaiting identity verification.";
    }
    case "clock_resumed": {
      const resumedOn = formatDateField(value.resumedOn);
      const days = isNonNegativeSafeInteger(value.pausedDays)
        ? value.pausedDays === 1
          ? "1 day paused"
          : `${value.pausedDays} days paused`
        : null;
      if (resumedOn && days) return `Resumed on ${resumedOn} (${days}).`;
      if (resumedOn) return `Resumed on ${resumedOn}.`;
      return days ? `${days}.` : null;
    }
    case "deadline_extended": {
      const months = isNonNegativeSafeInteger(value.additionalMonths)
        ? value.additionalMonths === 1
          ? "1 month"
          : `${value.additionalMonths} months`
        : null;
      const fromDue = formatDateField(value.fromDueOn);
      const toDue = formatDateField(value.toDueOn);
      const notified = formatDateField(value.notifiedOn);
      const lead = months ? `Extended by ${months}` : "Deadline extended";
      const range = fromDue && toDue ? ` from ${fromDue} to ${toDue}` : toDue ? ` to ${toDue}` : "";
      const notice = notified ? ` (requester notified ${notified})` : "";
      return `${lead}${range}${notice}.`;
    }
    case "workflow_updated": {
      const status =
        typeof value.art19NoticeStatus === "string"
        && (DSR_ART19_STATUSES as readonly string[]).includes(value.art19NoticeStatus)
          ? art19StatusLabel(value.art19NoticeStatus as (typeof DSR_ART19_STATUSES)[number])
          : null;
      return status ? `Article 19 recipient notice set to ${status}.` : null;
    }
    case "accepted": {
      const count = isNonNegativeSafeInteger(value.taskCount) ? value.taskCount : null;
      const due = formatDateField(value.dueOn);
      const opened = count === null
        ? "Opened system remediation tasks"
        : count === 1
          ? "Opened 1 system remediation task"
          : `Opened ${count} system remediation tasks`;
      return due ? `${opened} due ${due}.` : `${opened}.`;
    }
    case "system_task_closed": {
      if (value.closedBy === "evidence") {
        return "System remediation task verified with fix evidence.";
      }
      if (value.closedBy === "decision") {
        return "System remediation task closed with a recorded note.";
      }
      return "System remediation task closed.";
    }
    case "closed": {
      const outcome =
        typeof value.outcome === "string" && (DSR_OUTCOMES as readonly string[]).includes(value.outcome)
          ? outcomeLabel(value.outcome as (typeof DSR_OUTCOMES)[number])
          : "Response recorded";
      const respondedOn = formatDateField(value.respondedOn);
      const due = formatDateField(value.effectiveDueOn);
      const late = value.answeredLate === true ? "answered late" : "on time";
      const when = respondedOn ? ` on ${respondedOn}` : "";
      const clock = due ? ` (deadline ${due}, ${late})` : ` (${late})`;
      return `${outcome}${when}${clock}.`;
    }
    case "anonymised": {
      if (value.reason === "retention_policy") {
        const days = isNonNegativeSafeInteger(value.retentionDays) ? `${value.retentionDays}-day ` : "";
        const cutoff = formatDateField(value.cutoffDate);
        return cutoff
          ? `Anonymized under ${days}retention policy (cutoff ${cutoff}).`
          : `Anonymized under ${days}retention policy.`;
      }
      return "Anonymized manually; deadline audit trail retained.";
    }
  }
}

function decodeAuditEvent(value: unknown): DsrAuditEvent {
  const row = requireRecord(value, "audit event");
  const kind = requireEnum(row.kind, DSR_EVENT_KINDS, "event.kind");
  return {
    id: requireString(row.id, "event.id"),
    kind,
    actor: decodePerson(row.actor),
    occurredAt: requireString(row.occurredAt, "event.occurredAt"),
    detail: decodeAuditDetail(kind, row.detail),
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

const EVIDENCE_CLASSES: readonly DsrEvidenceClass[] = [
  "connector_receipts",
  "uploaded_documents",
  "people_records",
  "activity_log",
];

const BLOCKER_KINDS: readonly DsrRetentionBlocker["kind"][] = [
  "control_pin",
  "open_engagement",
  "open_remediation",
  "trust_center_publication",
  "legal_hold",
  "active_member",
];

const DELETION_TRIGGERS: readonly DsrErasureTombstone["deletionTrigger"][] = [
  "schedule",
  "manual",
  "dsr_erasure",
];

function decodeRetentionBlocker(value: unknown): DsrRetentionBlocker {
  const row = requireRecord(value, "retention blocker");
  return {
    id: requireString(row.id, "blocker.id"),
    kind: requireEnum(row.kind, BLOCKER_KINDS, "blocker.kind"),
    label: requireString(row.label, "blocker.label"),
    reason: optionalString(row.reason, "blocker.reason"),
  };
}

function decodeErasureTombstone(value: unknown): DsrErasureTombstone {
  const row = requireRecord(value, "erasure tombstone");
  return {
    id: requireString(row.id, "tombstone.id"),
    evidenceClass: requireEnum(row.evidenceClass, EVIDENCE_CLASSES, "tombstone.evidenceClass"),
    recordId: requireString(row.recordId, "tombstone.recordId"),
    originalDigest: requireString(row.originalDigest, "tombstone.originalDigest"),
    recordedAt: requireString(row.recordedAt, "tombstone.recordedAt"),
    retentionDueAt: optionalString(row.retentionDueAt, "tombstone.retentionDueAt"),
    deletedAt: requireString(row.deletedAt, "tombstone.deletedAt"),
    deletedBy: decodePerson(row.deletedBy),
    deletionTrigger: requireEnum(row.deletionTrigger, DELETION_TRIGGERS, "tombstone.deletionTrigger"),
    deletionReason: requireString(row.deletionReason, "tombstone.deletionReason"),
    dsrRequestId: optionalString(row.dsrRequestId, "tombstone.dsrRequestId"),
  };
}

function decodeErasureRetainedItem(value: unknown): DsrErasureRetainedItem {
  const row = requireRecord(value, "erasure retained item");
  if (!Array.isArray(row.holdBlockers)) throw new Error("Invalid holdBlockers");
  return {
    id: requireString(row.id, "retainedItem.id"),
    evidenceClass: requireEnum(row.evidenceClass, EVIDENCE_CLASSES, "retainedItem.evidenceClass"),
    recordId: requireString(row.recordId, "retainedItem.recordId"),
    originalDigest: requireString(row.originalDigest, "retainedItem.originalDigest"),
    holdBlockers: row.holdBlockers.map(decodeRetentionBlocker),
    legalBasis: requireString(row.legalBasis, "retainedItem.legalBasis"),
    recordedAt: requireString(row.recordedAt, "retainedItem.recordedAt"),
    recordedBy: decodePerson(row.recordedBy),
  };
}

function decodeBlockedItem(value: unknown): DsrErasureBlockedItem | null {
  try {
    const row = requireRecord(value, "blocked item");
    if (!Array.isArray(row.blockers)) return null;
    return {
      evidenceClass: requireEnum(row.evidenceClass, EVIDENCE_CLASSES, "blockedItem.evidenceClass"),
      recordId: requireString(row.recordId, "blockedItem.recordId"),
      blockers: row.blockers.map(decodeRetentionBlocker),
    };
  } catch {
    return null;
  }
}

function decodeErasureResultResponse(value: unknown): DsrErasureResultResponse {
  const row = requireRecord(value, "DSR erasure result");
  if (!Array.isArray(row.tombstones) || !Array.isArray(row.retainedItems)) {
    throw new Error("Invalid DSR erasure result lists");
  }
  return {
    access: decodeWorkspaceAccess(row.access),
    dsrId: requireString(row.dsrId, "dsrId"),
    tombstones: row.tombstones.map(decodeErasureTombstone),
    retainedItems: row.retainedItems.map(decodeErasureRetainedItem),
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
  const pauses = row.pauses.map(decodePause);
  const completedPauseDays = pauses.reduce(
    (sum, pause) => sum + (pause.resumedOn !== null ? pause.pausedDays : 0),
    0,
  );
  const extensionNoticeDueOn = optionalString(row.extensionNoticeDueOn, "extensionNoticeDueOn")
    ?? addUtcDays(summary.initialDueOn, completedPauseDays);
  const events = row.events.map(decodeAuditEvent);
  const eventsNextBefore = optionalString(row.eventsNextBefore, "eventsNextBefore");
  const eventsTotal = row.eventsTotal === undefined || row.eventsTotal === null
    ? events.length
    : requireCount(row.eventsTotal, "eventsTotal");
  const erasureTombstones = Array.isArray(row.erasureTombstones)
    ? row.erasureTombstones.map(decodeErasureTombstone)
    : [];
  const erasureRetainedItems = Array.isArray(row.erasureRetainedItems)
    ? row.erasureRetainedItems.map(decodeErasureRetainedItem)
    : [];
  const hasRequesterDetails = Object.hasOwn(row, "requesterDetails") && row.requesterDetails !== undefined;
  return {
    ...summary,
    identityVerificationMethod: optionalString(row.identityVerificationMethod, "identityVerificationMethod"),
    identityVerifiedOn: optionalString(row.identityVerifiedOn, "identityVerifiedOn"),
    extensionReason: optionalString(row.extensionReason, "extensionReason"),
    extensionNotifiedOn: optionalString(row.extensionNotifiedOn, "extensionNotifiedOn"),
    extendedDueOn: optionalString(row.extendedDueOn, "extendedDueOn"),
    extensionNoticeDueOn,
    deadlineRuleSummary: requireString(row.deadlineRuleSummary, "deadlineRuleSummary"),
    pauses,
    activePause: row.activePause === null || row.activePause === undefined ? null : decodePause(row.activePause),
    steps: decodeWorkflowSteps(row.steps),
    art19RecipientsNote: optionalString(row.art19RecipientsNote, "art19RecipientsNote"),
    art19NotifiedOn: optionalString(row.art19NotifiedOn, "art19NotifiedOn"),
    thirdPartyRightsRedacted: requireBool(row.thirdPartyRightsRedacted, "thirdPartyRightsRedacted"),
    refusalReason: optionalString(row.refusalReason, "refusalReason"),
    refusalLegalBasis: optionalString(row.refusalLegalBasis, "refusalLegalBasis"),
    responseEvidenceRef: optionalString(row.responseEvidenceRef, "responseEvidenceRef"),
    effectiveDueOnAtClose: optionalString(row.effectiveDueOnAtClose, "effectiveDueOnAtClose"),
    ...(row.acceptedAt !== undefined ? { acceptedAt: optionalString(row.acceptedAt, "acceptedAt") } : {}),
    ...(row.acceptedBy !== undefined ? { acceptedBy: decodePerson(row.acceptedBy) } : {}),
    closedBy: decodePerson(row.closedBy),
    anonymisedBy: decodePerson(row.anonymisedBy),
    createdBy: decodePerson(row.createdBy),
    updatedBy: decodePerson(row.updatedBy),
    affectedSystems: row.affectedSystems.map(decodeAffectedSystem),
    selectedEngagementIds,
    events,
    eventsTotal,
    eventsNextBefore,
    erasureTombstones,
    erasureRetainedItems,
    ...(hasRequesterDetails ? { requesterDetails: decodeRequesterDetails(row.requesterDetails) } : {}),
  };
}

function decodeEventPage(value: unknown): DsrEventPage {
  const row = requireRecord(value, "DSR event page");
  if (!Array.isArray(row.events)) throw new Error("Invalid DSR event page");
  const nextBefore = optionalString(row.nextBefore, "events.nextBefore");
  if (nextBefore !== null && !isProgramRecordId(nextBefore)) {
    throw new Error("Invalid events nextBefore cursor");
  }
  return {
    access: decodeWorkspaceAccess(row.access),
    events: row.events.map(decodeAuditEvent),
    total: requireCount(row.total, "events.total"),
    nextBefore,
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
    retentionDays: optionalCount(row.retentionDays, "retentionDays"),
    cutoffDate: optionalString(row.cutoffDate, "cutoffDate"),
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

async function requestJson<T>(
  path: string,
  decode: (value: unknown) => T,
  init: RequestInit,
  signal: AbortSignal,
  includePayload = false,
): Promise<T> {
  const response = await fetch(path, { ...init, cache: "no-store", signal: withRequestTimeout(signal) });
  if (!response.ok) throw await readApiError(response, includePayload ? { includePayload: true } : undefined);
  return decode(await response.json());
}

function postJson<T>(
  path: string,
  body: Record<string, unknown>,
  decode: (value: unknown) => T,
  signal: AbortSignal,
  method: "POST" | "PUT" = "POST",
  includePayload = false,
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
    includePayload,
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

export function listDataSubjectRequestEvents(
  id: string,
  before: string | null,
  signal: AbortSignal,
): Promise<DsrEventPage> {
  const suffix = before ? `?before=${encodeURIComponent(before)}` : "";
  return requestJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/events${suffix}`,
    decodeEventPage,
    { method: "GET" },
    signal,
  );
}

/**
 * Page `page` (2 or later) of a request's audit timeline, newest first. The first page is the one the request record
 * carries, which ends on `firstPageEnd`; each later page starts where the one before it ended. The pages in between
 * are read once per cursor: the events before a cursor never change, so only the page asked for is read fresh.
 */
export async function readDataSubjectRequestEventPage(
  queryClient: QueryClient,
  access: WorkspaceAccess,
  id: string,
  page: number,
  firstPageEnd: string | null,
  signal: AbortSignal,
): Promise<DsrEventPage> {
  let before = firstPageEnd;
  for (let next = 2; next < page; next += 1) {
    if (before === null) break;
    const cursor = before;
    const between = await queryClient.fetchQuery({
      queryKey: dsrKeys.events(access, id, cursor),
      queryFn: ({ signal: pageSignal }) => listDataSubjectRequestEvents(id, cursor, pageSignal),
      staleTime: Infinity,
    });
    before = between.nextBefore;
  }
  if (before === null) throw new Error("The audit timeline has no such page");
  return listDataSubjectRequestEvents(id, before, signal);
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

export function acceptDataSubjectRequest(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  input: AcceptDsrInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/accept`,
    {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      requestId,
      ...(input.systemAssignments && input.systemAssignments.length > 0
        ? { systemAssignments: input.systemAssignments }
        : {}),
    },
    decodeDetailResponse,
    signal,
  );
}

export function reassignDsrSystemTaskOwner(
  access: WorkspaceAccess,
  id: string,
  scopeEntryId: string,
  input: ReassignDsrSystemTaskOwnerInput,
  signal: AbortSignal,
): Promise<DataSubjectRequestDetailResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/systems/${encodeURIComponent(scopeEntryId)}/owner`,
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

export function executeDsrErasure(
  access: WorkspaceAccess,
  id: string,
  requestId: string,
  input: ExecuteDsrErasureInput,
  signal: AbortSignal,
): Promise<DsrErasureResultResponse> {
  return postJson(
    `/api/data-subject-requests/${encodeURIComponent(id)}/erasure/execute`,
    {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      requestId,
      targets: input.targets,
      ...(input.retainedLegalBases && input.retainedLegalBases.length > 0
        ? { retainedLegalBases: input.retainedLegalBases }
        : {}),
    },
    decodeErasureResultResponse,
    signal,
    "POST",
    true,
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
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await readApiError(response);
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
