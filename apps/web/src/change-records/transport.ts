import type { WorkspaceAccess } from "../api";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";
import {
  CHANGE_CATEGORIES,
  CHANGE_CHECKLIST_STEPS,
  CHANGE_OUTCOMES,
  CHANGE_SOURCES,
  CHANGE_STATES,
  CHANGE_TYPES,
  EMERGENCY_WINDOW_MIN_HOURS,
} from "./constants";
import { isValidChangeId } from "./route";
import type {
  ChangeCategory,
  ChangeEvidenceDocument,
  ChangeHistoryAction,
  ChangeHistoryEvent,
  ChangeListFilters,
  ChangeListPage,
  ChangeOutcome,
  ChangeRecord,
  ChangeRecordDetail,
  ChangeSettings,
  ChangeSource,
  ChangeState,
  ChangeSystemChoice,
  ChangeSystemKind,
  ChangeType,
  CreateChangeInput,
  CsvImportPreviewResult,
  CsvImportPreviewRow,
  CsvImportResult,
  CsvImportRowStatus,
  EmergencyApprovalStatus,
  ImplementChangeInput,
  UpdateChangeInput,
} from "./types";

const CHANGES_PATH = "/api/changes";

const VALID_TYPES = new Set<string>(CHANGE_TYPES);
const VALID_CATEGORIES = new Set<string>(CHANGE_CATEGORIES);
const VALID_STATES = new Set<string>(CHANGE_STATES);
const VALID_OUTCOMES = new Set<string>(CHANGE_OUTCOMES);
const VALID_SOURCES = new Set<string>(CHANGE_SOURCES);
const VALID_SYSTEM_KINDS = new Set<string>(["system", "entity", "environment"]);
const VALID_EMERGENCY_STATUSES = new Set<string>([
  "not_applicable",
  "pending",
  "overdue",
  "approved",
  "approved_on_time",
  "approved_late",
  "rejected",
]);
const VALID_HISTORY_ACTIONS = new Set<string>([
  "created",
  "edited",
  "submitted",
  "returned_to_draft",
  "approved",
  "rejected",
  "implemented",
  "implemented_without_approval",
  "closed",
  "closed_without_approval",
  "imported",
  "api_recorded",
]);
const VALID_CSV_ROW_STATUSES = new Set<string>(["new", "duplicate", "invalid"]);

/** Domain-specific API errors that must NOT trigger session expiry or role-refusal view drop. */
export class ChangeApiError extends Error {
  constructor(
    readonly status: number,
    readonly code?: string,
    readonly payload?: unknown,
  ) {
    super("");
    this.name = "ChangeApiError";
  }
}

/** Raised when a response does not match the signed-in workspace/member/role scope. */
export class ChangeScopeError extends Error {
  constructor() {
    super("Change register response did not match the signed-in workspace scope");
    this.name = "ChangeScopeError";
  }
}

const CHANGE_ERROR_MESSAGES: Readonly<Record<string, string>> = {
  emergency_type_permanent:
    "Emergency changes stay marked emergency permanently and cannot be changed to another type.",
  unknown_system:
    "The selected Program scope system is no longer available. Choose another system or clear it.",
  unknown_evidence_document:
    "One or more selected evidence documents are no longer available. Review your selection and try again.",
  evidence_tombstoned:
    "One or more selected evidence documents have been deleted under retention. Review your selection and try again.",
  self_approval_not_allowed:
    "The requester cannot approve their own change. Ask another operator with approval rights to approve it.",
  self_rejection_not_allowed:
    "The requester cannot reject their own emergency change. Ask another operator with approval rights to review it.",
  emergency_approval_required:
    "Approve this emergency change before closing it so both implementation and approval times are recorded.",
  empty_csv:
    "The CSV contains no data rows to import.",
  missing_required_columns:
    "Include the required CSV columns: title, category, and change_type.",
  invalid_csv:
    "The CSV could not be read. Check the format and try again.",
  csv_has_invalid_rows:
    "Fix the invalid rows shown in the preview before importing.",
  import_too_large:
    "The CSV exceeds the server import size limit (2 MiB). Split it into smaller files.",
  invalid_request:
    "Check the entered fields and try again.",
  invalid_state_transition:
    "This change record can no longer be updated in its current state. Refresh and try again.",
  request_id_reused:
    "This request conflicted with an earlier save. Try again.",
  not_found:
    "This change record could not be found in this workspace. Refresh and try again.",
};

/** Maps a change-record failure to a plain, actionable message without HTTP codes or server text. */
export function changeErrorMessage(
  failure: unknown,
  fallback: string,
  overrides?: Readonly<Record<string, string>>,
): string {
  if (failure instanceof ChangeApiError) {
    if (failure.code) {
      if (overrides && Object.hasOwn(overrides, failure.code)) {
        return overrides[failure.code]!;
      }
      if (Object.hasOwn(CHANGE_ERROR_MESSAGES, failure.code)) {
        return CHANGE_ERROR_MESSAGES[failure.code]!;
      }
    }
    if (failure.status === 413) {
      return (overrides && Object.hasOwn(overrides, "import_too_large") ? overrides.import_too_large : undefined)
        ?? "The request exceeds the server size limit. Shorten your input and try again.";
    }
    if (failure.status === 404) {
      return (overrides && Object.hasOwn(overrides, "not_found") ? overrides.not_found : undefined)
        ?? CHANGE_ERROR_MESSAGES.not_found!;
    }
  }
  return fallback;
}

function optionalString(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") throw new Error("Expected string or null");
  return value.trim().length > 0 ? value : null;
}

function optionalTimestamp(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (!isTimestamp(value)) throw new Error("Expected timestamp or null");
  return value;
}

function decodePerson(value: unknown): PersonRecord | null {
  if (value === undefined || value === null) return null;
  if (
    !isRecord(value)
    || typeof value.id !== "string"
    || value.id.length === 0
    || typeof value.displayName !== "string"
    || (value.active !== undefined && typeof value.active !== "boolean")
  ) {
    throw new Error("Invalid person reference");
  }
  return value.active === undefined
    ? { id: value.id, displayName: value.displayName }
    : { id: value.id, displayName: value.displayName, active: value.active };
}

function decodeChecklist(value: unknown): boolean[] {
  if (!Array.isArray(value)) return CHANGE_CHECKLIST_STEPS.map(() => false);
  const items = value.map((item) => {
    if (typeof item !== "boolean") throw new Error("Invalid checklist entry");
    return item;
  });
  while (items.length < CHANGE_CHECKLIST_STEPS.length) items.push(false);
  return items.slice(0, CHANGE_CHECKLIST_STEPS.length);
}

export function decodeChangeRecord(value: unknown): ChangeRecord {
  if (!isRecord(value)) throw new Error("Invalid change record");
  if (
    !isValidChangeId(typeof value.id === "string" ? value.id : null)
    || typeof value.title !== "string"
    || typeof value.description !== "string"
    || typeof value.category !== "string" || !VALID_CATEGORIES.has(value.category)
    || typeof value.changeType !== "string" || !VALID_TYPES.has(value.changeType)
    || typeof value.state !== "string" || !VALID_STATES.has(value.state)
    || typeof value.implementedWithoutApproval !== "boolean"
    || typeof value.requesterMemberId !== "string"
    || typeof value.source !== "string" || !VALID_SOURCES.has(value.source)
    || !isTimestamp(value.createdAt)
    || !isTimestamp(value.updatedAt)
  ) {
    throw new Error("Invalid change record fields");
  }
  const systemKind = value.systemKind === undefined || value.systemKind === null
    ? null
    : typeof value.systemKind === "string" && VALID_SYSTEM_KINDS.has(value.systemKind)
      ? (value.systemKind as ChangeSystemKind)
      : (() => { throw new Error("Invalid system kind"); })();
  const outcome = value.outcome === undefined || value.outcome === null
    ? null
    : typeof value.outcome === "string" && VALID_OUTCOMES.has(value.outcome)
      ? (value.outcome as ChangeOutcome)
      : (() => { throw new Error("Invalid outcome"); })();
  const emergencyApprovalStatus = typeof value.emergencyApprovalStatus === "string"
    && VALID_EMERGENCY_STATUSES.has(value.emergencyApprovalStatus)
    ? (value.emergencyApprovalStatus as EmergencyApprovalStatus)
    : "not_applicable";
  const emergencyApprovalWindowHours = value.emergencyApprovalWindowHours === undefined
    || value.emergencyApprovalWindowHours === null
    ? null
    : typeof value.emergencyApprovalWindowHours === "number" && Number.isSafeInteger(value.emergencyApprovalWindowHours)
      ? value.emergencyApprovalWindowHours
      : (() => { throw new Error("Invalid emergency approval window hours"); })();
  const evidenceDocumentCount = value.evidenceDocumentCount === undefined
    ? 0
    : isNonNegativeSafeInteger(value.evidenceDocumentCount)
      ? value.evidenceDocumentCount
      : (() => { throw new Error("Invalid evidence document count"); })();

  return {
    id: value.id as string,
    title: value.title,
    description: value.description,
    systemScopeEntryId: optionalString(value.systemScopeEntryId),
    systemName: optionalString(value.systemName),
    systemKind,
    category: value.category as ChangeCategory,
    changeType: value.changeType as ChangeType,
    state: value.state as ChangeState,
    implementedWithoutApproval: value.implementedWithoutApproval,
    requesterMemberId: value.requesterMemberId,
    requester: decodePerson(value.requester),
    plannedAt: optionalTimestamp(value.plannedAt),
    actualAt: optionalTimestamp(value.actualAt),
    riskImpactNote: optionalString(value.riskImpactNote),
    testingNote: optionalString(value.testingNote),
    rollbackPlan: optionalString(value.rollbackPlan),
    linkedTicketRef: optionalString(value.linkedTicketRef),
    checklist: decodeChecklist(value.checklist),
    source: value.source as ChangeSource,
    sourceName: optionalString(value.sourceName),
    importedAt: optionalTimestamp(value.importedAt),
    externalRef: optionalString(value.externalRef),
    submittedAt: optionalTimestamp(value.submittedAt),
    submittedBy: decodePerson(value.submittedBy),
    approvedAt: optionalTimestamp(value.approvedAt),
    approvedBy: decodePerson(value.approvedBy),
    approvalNote: optionalString(value.approvalNote),
    rejectedAt: optionalTimestamp(value.rejectedAt),
    rejectedBy: decodePerson(value.rejectedBy),
    rejectionReason: optionalString(value.rejectionReason),
    implementedAt: optionalTimestamp(value.implementedAt),
    implementedBy: decodePerson(value.implementedBy),
    outcome,
    implementationNotes: optionalString(value.implementationNotes),
    closedAt: optionalTimestamp(value.closedAt),
    closedBy: decodePerson(value.closedBy),
    closureNote: optionalString(value.closureNote),
    emergencyApprovalWindowHours,
    emergencyApprovalDueAt: optionalTimestamp(value.emergencyApprovalDueAt),
    emergencyApprovalStatus,
    evidenceDocumentCount,
    createdAt: value.createdAt,
    updatedAt: value.updatedAt,
  };
}

export function decodeChangeSettings(value: unknown): ChangeSettings {
  if (value === undefined || value === null) {
    return {
      emergencyApprovalWindowHours: null,
      updatedAt: null,
      updatedBy: null,
    };
  }
  if (!isRecord(value)) {
    throw new Error("Invalid change settings");
  }
  const rawHours = value.emergencyApprovalWindowHours;
  let emergencyApprovalWindowHours: number | null;
  if (rawHours === undefined || rawHours === null) {
    emergencyApprovalWindowHours = null;
  } else if (
    typeof rawHours === "number"
    && Number.isSafeInteger(rawHours)
    && rawHours >= EMERGENCY_WINDOW_MIN_HOURS
  ) {
    emergencyApprovalWindowHours = rawHours;
  } else {
    throw new Error("Invalid change settings");
  }
  return {
    emergencyApprovalWindowHours,
    updatedAt: optionalTimestamp(value.updatedAt),
    updatedBy: decodePerson(value.updatedBy),
  };
}

function decodeSystemChoice(value: unknown): ChangeSystemChoice {
  if (
    !isRecord(value)
    || typeof value.id !== "string" || value.id.length === 0
    || typeof value.name !== "string"
    || typeof value.kind !== "string" || !VALID_SYSTEM_KINDS.has(value.kind)
  ) {
    throw new Error("Invalid system choice");
  }
  return { id: value.id, name: value.name, kind: value.kind as ChangeSystemKind };
}

function decodeEvidenceDocument(value: unknown): ChangeEvidenceDocument {
  if (
    !isRecord(value)
    || typeof value.documentId !== "string" || value.documentId.length === 0
    || typeof value.title !== "string"
    || typeof value.classification !== "string"
    || !isNonNegativeSafeInteger(value.version)
    || !isTimestamp(value.linkedAt)
  ) {
    throw new Error("Invalid linked evidence document");
  }
  return {
    documentId: value.documentId,
    title: value.title,
    classification: value.classification,
    fileName: optionalString(value.fileName),
    version: value.version,
    digest: optionalString(value.digest),
    linkedAt: value.linkedAt,
    linkedBy: decodePerson(value.linkedBy),
  };
}

function decodeHistoryEvent(value: unknown): ChangeHistoryEvent {
  if (
    !isRecord(value)
    || typeof value.id !== "string" || value.id.length === 0
    || typeof value.action !== "string" || !VALID_HISTORY_ACTIONS.has(value.action)
    || !isTimestamp(value.occurredAt)
  ) {
    throw new Error("Invalid history event");
  }
  const fromState = value.fromState === undefined || value.fromState === null
    ? null
    : typeof value.fromState === "string" && VALID_STATES.has(value.fromState)
      ? (value.fromState as ChangeState)
      : (() => { throw new Error("Invalid history fromState"); })();
  const toState = value.toState === undefined || value.toState === null
    ? null
    : typeof value.toState === "string" && VALID_STATES.has(value.toState)
      ? (value.toState as ChangeState)
      : (() => { throw new Error("Invalid history toState"); })();
  return {
    id: value.id,
    action: value.action as ChangeHistoryAction,
    actor: decodePerson(value.actor),
    occurredAt: value.occurredAt,
    fromState,
    toState,
    note: optionalString(value.note),
  };
}

function decodeCsvPreviewRow(value: unknown): CsvImportPreviewRow {
  if (
    !isRecord(value)
    || !isNonNegativeSafeInteger(value.rowNumber)
    || typeof value.status !== "string" || !VALID_CSV_ROW_STATUSES.has(value.status)
  ) {
    throw new Error("Invalid CSV preview row");
  }
  const category = value.category === undefined || value.category === null
    ? null
    : typeof value.category === "string" && VALID_CATEGORIES.has(value.category)
      ? (value.category as ChangeCategory)
      : null;
  const changeType = value.changeType === undefined || value.changeType === null
    ? null
    : typeof value.changeType === "string" && VALID_TYPES.has(value.changeType)
      ? (value.changeType as ChangeType)
      : null;
  return {
    rowNumber: value.rowNumber,
    status: value.status as CsvImportRowStatus,
    title: optionalString(value.title),
    category,
    changeType,
    externalRef: optionalString(value.externalRef),
    systemName: optionalString(value.systemName),
    existingChangeId: optionalString(value.existingChangeId),
    error: optionalString(value.error),
  };
}

function requireScope(payload: unknown, access: WorkspaceAccess): asserts payload is Record<string, unknown> {
  if (
    !isRecord(payload)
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
    throw new ChangeScopeError();
  }
}

const DOMAIN_FORBIDDEN_CODES = new Set<string>([
  "self_approval_not_allowed",
  "self_rejection_not_allowed",
]);
const TRANSIENT_STATUSES = new Set<number>([502, 503, 504]);

async function requestChangeJson(
  path: string,
  access: WorkspaceAccess,
  options: RequestInit,
): Promise<Record<string, unknown>> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const code = errorCodeFromPayload(payload);
    // Domain-level 403s (self-approval / self-rejection) must NOT trigger session role refusal in useQuerySessionScope.
    // Transient gateway errors (502/503/504) surface as ApiError so QueryClient's isTransientFailure retries once.
    if (
      response.status === 401
      || (response.status === 403 && (!code || !DOMAIN_FORBIDDEN_CODES.has(code)))
      || TRANSIENT_STATUSES.has(response.status)
    ) {
      throw new ApiError(response.status);
    }
    throw new ChangeApiError(response.status, code, payload);
  }
  requireScope(payload, access);
  return payload;
}

export async function listChanges(
  access: WorkspaceAccess,
  filters: ChangeListFilters,
  signal: AbortSignal,
): Promise<ChangeListPage> {
  const params = new URLSearchParams();
  if (filters.q?.trim()) params.set("q", filters.q.trim());
  if (filters.from) params.set("from", filters.from);
  if (filters.to) params.set("to", filters.to);
  if (filters.state) params.set("state", filters.state);
  if (filters.changeType) params.set("changeType", filters.changeType);
  if (filters.category) params.set("category", filters.category);
  if (filters.systemId) params.set("systemId", filters.systemId);
  if (filters.source) params.set("source", filters.source);
  if (filters.sort && filters.sort !== "newest") params.set("sort", filters.sort);
  if (filters.after) params.set("after", filters.after);
  else if (filters.page && filters.page > 1) params.set("page", String(filters.page));
  const url = params.size > 0 ? `${CHANGES_PATH}?${params}` : CHANGES_PATH;
  const payload = await requestChangeJson(url, access, { signal });
  if (!Array.isArray(payload.changes) || !isNonNegativeSafeInteger(payload.total)) {
    throw new Error("Invalid changes list payload");
  }
  const nextAfter = payload.nextAfter === undefined || payload.nextAfter === null
    ? null
    : typeof payload.nextAfter === "string" && payload.nextAfter.length > 0
      ? payload.nextAfter
      : (() => { throw new Error("Invalid nextAfter cursor"); })();
  // A payload without the field reads whether more follow from the cursor.
  const hasMore = payload.hasMore === undefined
    ? nextAfter !== null
    : typeof payload.hasMore === "boolean"
      ? payload.hasMore
      : (() => { throw new Error("Invalid hasMore flag"); })();
  return {
    changes: payload.changes.map(decodeChangeRecord),
    total: payload.total,
    nextAfter,
    hasMore,
    settings: decodeChangeSettings(payload.settings),
  };
}

export async function getChangeRecord(
  access: WorkspaceAccess,
  changeId: string,
  signal: AbortSignal,
  beforeHistory?: string | null,
): Promise<ChangeRecordDetail> {
  const params = new URLSearchParams();
  if (beforeHistory) params.set("before", beforeHistory);
  const url = `${CHANGES_PATH}/${encodeURIComponent(changeId)}${params.size > 0 ? `?${params}` : ""}`;
  const payload = await requestChangeJson(url, access, { signal });
  const container = isRecord(payload.detail) ? payload.detail : payload;
  const changeRaw = container.change;
  const evidenceRaw = container.evidenceDocuments ?? (isRecord(changeRaw) ? changeRaw.evidenceDocuments : undefined);
  const historyRaw = container.history ?? (isRecord(changeRaw) ? changeRaw.history : undefined);
  if (!Array.isArray(evidenceRaw) || !Array.isArray(historyRaw)) {
    throw new Error("Invalid change detail payload");
  }
  const nextHistoryBefore = optionalString(container.nextHistoryBefore);
  return {
    change: decodeChangeRecord(changeRaw),
    evidenceDocuments: evidenceRaw.map(decodeEvidenceDocument),
    history: historyRaw.map(decodeHistoryEvent),
    nextHistoryBefore,
  };
}

export async function listChangeSystems(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<ChangeSystemChoice[]> {
  const all: ChangeSystemChoice[] = [];
  const seenCursors = new Set<string>();
  let after: string | null = null;
  while (true) {
    const url = after ? `${CHANGES_PATH}/systems?${new URLSearchParams({ after })}` : `${CHANGES_PATH}/systems`;
    const payload = await requestChangeJson(url, access, { signal });
    if (!Array.isArray(payload.systems)) throw new Error("Invalid change systems payload");
    all.push(...payload.systems.map(decodeSystemChoice));
    const nextAfter = optionalString(payload.nextAfter);
    if (!nextAfter || seenCursors.has(nextAfter)) break;
    seenCursors.add(nextAfter);
    after = nextAfter;
  }
  return all;
}

export async function getChangeSettings(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<ChangeSettings> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/settings`, access, { signal });
  return decodeChangeSettings(payload.settings);
}

export async function updateChangeSettings(
  access: WorkspaceAccess,
  emergencyApprovalWindowHours: number,
  signal: AbortSignal,
): Promise<ChangeSettings> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/settings`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ emergencyApprovalWindowHours }),
    signal,
  });
  return decodeChangeSettings(payload.settings);
}

export async function createChangeRecord(
  access: WorkspaceAccess,
  input: CreateChangeInput,
  signal: AbortSignal,
): Promise<ChangeRecord> {
  const payload = await requestChangeJson(CHANGES_PATH, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  });
  return decodeChangeRecord(payload.change);
}

export async function updateChangeRecord(
  access: WorkspaceAccess,
  changeId: string,
  input: UpdateChangeInput,
  signal: AbortSignal,
): Promise<ChangeRecord> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/${encodeURIComponent(changeId)}`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  });
  return decodeChangeRecord(payload.change);
}

export async function submitChangeForApproval(
  access: WorkspaceAccess,
  changeId: string,
  requestId: string,
  signal: AbortSignal,
): Promise<ChangeRecord> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/${encodeURIComponent(changeId)}/submit`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ requestId }),
    signal,
  });
  return decodeChangeRecord(payload.change);
}

export async function returnChangeToDraft(
  access: WorkspaceAccess,
  changeId: string,
  requestId: string,
  note: string | null,
  signal: AbortSignal,
): Promise<ChangeRecord> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/${encodeURIComponent(changeId)}/return-to-draft`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ requestId, ...(note ? { note } : {}) }),
    signal,
  });
  return decodeChangeRecord(payload.change);
}

export async function approveChangeRecord(
  access: WorkspaceAccess,
  changeId: string,
  requestId: string,
  note: string | null,
  signal: AbortSignal,
): Promise<ChangeRecord> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/${encodeURIComponent(changeId)}/approve`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ requestId, ...(note ? { note } : {}) }),
    signal,
  });
  return decodeChangeRecord(payload.change);
}

export async function rejectChangeRecord(
  access: WorkspaceAccess,
  changeId: string,
  requestId: string,
  reason: string,
  signal: AbortSignal,
): Promise<ChangeRecord> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/${encodeURIComponent(changeId)}/reject`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ requestId, reason }),
    signal,
  });
  return decodeChangeRecord(payload.change);
}

export async function implementChangeRecord(
  access: WorkspaceAccess,
  changeId: string,
  input: ImplementChangeInput,
  signal: AbortSignal,
): Promise<{ change: ChangeRecord; evidenceDocuments: ChangeEvidenceDocument[] }> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/${encodeURIComponent(changeId)}/implement`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  });
  const evidenceRaw = Array.isArray(payload.evidenceDocuments) ? payload.evidenceDocuments : [];
  return {
    change: decodeChangeRecord(payload.change),
    evidenceDocuments: evidenceRaw.map(decodeEvidenceDocument),
  };
}

export async function closeChangeRecord(
  access: WorkspaceAccess,
  changeId: string,
  requestId: string,
  note: string | null,
  signal: AbortSignal,
): Promise<ChangeRecord> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/${encodeURIComponent(changeId)}/close`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ requestId, ...(note ? { note } : {}) }),
    signal,
  });
  return decodeChangeRecord(payload.change);
}

export async function previewChangeCsvImport(
  access: WorkspaceAccess,
  sourceName: string,
  csvText: string,
  signal: AbortSignal,
): Promise<CsvImportPreviewResult> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/imports/preview`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ sourceName, csvText }),
    signal,
  });
  if (
    typeof payload.sourceName !== "string"
    || !isRecord(payload.summary)
    || !isNonNegativeSafeInteger(payload.summary.totalRows)
    || !isNonNegativeSafeInteger(payload.summary.newCount)
    || !isNonNegativeSafeInteger(payload.summary.duplicateCount)
    || !isNonNegativeSafeInteger(payload.summary.invalidCount)
    || !Array.isArray(payload.rows)
  ) {
    throw new Error("Invalid CSV import preview payload");
  }
  return {
    sourceName: payload.sourceName,
    summary: {
      totalRows: payload.summary.totalRows,
      newCount: payload.summary.newCount,
      duplicateCount: payload.summary.duplicateCount,
      invalidCount: payload.summary.invalidCount,
    },
    rows: payload.rows.map(decodeCsvPreviewRow),
  };
}

export async function commitChangeCsvImport(
  access: WorkspaceAccess,
  requestId: string,
  sourceName: string,
  csvText: string,
  signal: AbortSignal,
): Promise<CsvImportResult> {
  const payload = await requestChangeJson(`${CHANGES_PATH}/imports`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ requestId, sourceName, csvText }),
    signal,
  });
  if (
    typeof payload.importId !== "string"
    || typeof payload.sourceName !== "string"
    || !isTimestamp(payload.importedAt)
    || !isNonNegativeSafeInteger(payload.totalRows)
    || !isNonNegativeSafeInteger(payload.createdCount)
    || !isNonNegativeSafeInteger(payload.duplicateCount)
    || !Array.isArray(payload.createdChangeIds)
    || !payload.createdChangeIds.every((id) => typeof id === "string")
  ) {
    throw new Error("Invalid CSV import result payload");
  }
  return {
    importId: payload.importId,
    sourceName: payload.sourceName,
    importedAt: payload.importedAt,
    totalRows: payload.totalRows,
    createdCount: payload.createdCount,
    duplicateCount: payload.duplicateCount,
    createdChangeIds: payload.createdChangeIds as string[],
  };
}
