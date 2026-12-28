import { auditText } from "../i18n/audit-review";
import type { WorkspaceAccess } from "../api";
import { isPersonOf } from "../people/personRecord";
import { sameMemberScope } from "../shared/access";
import { errorCodeFromPayload, readErrorPayload } from "../shared/apiError";
import { isHandoverNote, isNonNegativeSafeInteger, isPositiveSafeInteger, isRecord } from "../shared/decoders";
import type { PersonRecord } from "../ui/Person";
import { DEFAULT_PERIODS } from "../shared/workspacePeriods";
import { defaultDueDateForSeverity, MANAGEMENT_REVIEW_INPUTS } from "./constants";
import {
  GovernanceApiError,
  GovernanceScopeError,
  type AddReviewActionInput,
  type AuditedControlRef,
  type AuditScopeEntryRef,
  type CadenceSchedule,
  type CadenceState,
  type CreateNonconformityInput,
  type EffectivenessOutcome,
  type EffectivenessReview,
  type EngagementNonconformityInput,
  type FindingGrade,
  type GovernanceCadence,
  type IndependenceConflictControl,
  type InternalAudit,
  type InternalAuditDetail,
  type InternalAuditFinding,
  type InternalAuditPage,
  type InternalAuditRevisionsPage,
  type InternalAuditStatus,
  type LinkedAuditSummary,
  type LinkedNonconformitySummary,
  type ManagementReview,
  type ManagementReviewAction,
  type ManagementReviewActionStatus,
  type ManagementReviewAttendee,
  type ManagementReviewDecision,
  type ManagementReviewDecisionCategory,
  type ManagementReviewDetail,
  type ManagementReviewInputItem,
  type ManagementReviewInputKey,
  type ManagementReviewInputStatus,
  type ManagementReviewPage,
  type ManagementReviewRevisionsPage,
  type ManagementReviewStatus,
  type Nonconformity,
  type NonconformityDetail,
  type NonconformityEngagementSource,
  type NonconformityPage,
  type NonconformityRevisionsPage,
  type NonconformitySourceKind,
  type NonconformityStatus,
  type PinnedGovernanceRead,
  type RecordEffectivenessReviewInput,
  type RecordFindingInput,
  type ReviseNonconformityInput,
  type SaveInternalAuditInput,
  type SaveManagementReviewInput,
  type SelectedInternalAudit,
  type SelectedManagementReview,
  type SelectedNonconformity,
  type Severity,
  type UpdateCadenceInput,
} from "./types";

const CADENCE_PATH = "/api/governance/cadence";
const AUDITS_PATH = "/api/internal-audits";
const REVIEWS_PATH = "/api/management-reviews";
const NONCONFORMITIES_PATH = "/api/nonconformities";

const VALID_INPUT_KEYS = new Set<string>(MANAGEMENT_REVIEW_INPUTS.map((item) => item.key));

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]*$/.test(value);
}

function isString(value: unknown): value is string {
  return typeof value === "string";
}

function nullableString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function nullableNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) ? value : null;
}

function decodeRevisionCursor(value: unknown): string | null {
  if (typeof value === "string" && value.length > 0) return value;
  if (isPositiveSafeInteger(value)) return String(value);
  return null;
}

function decodePerson(value: unknown): PersonRecord | null {
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.displayName !== "string") return null;
  return {
    id: value.id,
    displayName: value.displayName,
    ...(typeof value.active === "boolean" ? { active: value.active } : {}),
  };
}

function decodePersonFor(value: unknown, memberId: string | null): PersonRecord | null {
  if (value == null) return null;
  if (memberId) {
    if (!isPersonOf(value, memberId)) {
      throw new GovernanceScopeError("Person record does not match member ID");
    }
    return value;
  }
  const person = decodePerson(value);
  if (!person) throw new GovernanceScopeError("Invalid person record");
  return person;
}

function decodeTotal(value: unknown, fallback: number): number {
  return isNonNegativeSafeInteger(value) ? value : fallback;
}

function appendPinnedParams(base: string, pinned?: PinnedGovernanceRead): string {
  if (!pinned) return base;
  const query = new URLSearchParams();
  if (pinned.revision !== undefined) query.set("revision", String(pinned.revision));
  if (pinned.engagementId) query.set("engagementId", pinned.engagementId);
  return query.size ? `${base}?${query}` : base;
}

function requireAccess(payload: unknown, access: WorkspaceAccess): Record<string, unknown> {
  if (
    !isRecord(payload)
    || !isRecord(payload.access)
    || typeof payload.access.workspaceId !== "string"
    || typeof payload.access.memberId !== "string"
    || (payload.access.role !== "operator" && payload.access.role !== "reviewer" && payload.access.role !== "tester")
    || !sameMemberScope(
      { workspaceId: payload.access.workspaceId, memberId: payload.access.memberId, role: payload.access.role },
      access,
    )
  ) {
    throw new GovernanceScopeError();
  }
  return payload;
}

/** A response without today's lateness, at any depth. */
function withoutLateness(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(withoutLateness);
  if (!isRecord(value)) return value;
  return Object.fromEntries(Object.entries(value).map(([key, entry]) => [key, key === "overdue" ? false : withoutLateness(entry)]));
}

/**
 * Reads a record or a list of them. The server counts lateness from today also for a shared revision, which a later one may
 * have settled, so such a revision is read without it: whoever is not an operator only ever gets shared revisions.
 */
async function readRecords(path: string, access: WorkspaceAccess, signal?: AbortSignal, pinned?: PinnedGovernanceRead) {
  const payload = requireAccess(await requestJson(path, { method: "GET", signal }), access);
  const isShared = access.role !== "operator" || pinned?.revision !== undefined || Boolean(pinned?.engagementId);
  return isShared ? withoutLateness(payload) as Record<string, unknown> : payload;
}

function decodeConflictControls(raw: unknown): IndependenceConflictControl[] {
  if (!Array.isArray(raw)) return [];
  const items: IndependenceConflictControl[] = [];
  for (const entry of raw) {
    if (!isRecord(entry)) continue;
    const controlId = isString(entry.controlId) ? entry.controlId : isString(entry.id) ? entry.id : null;
    if (!controlId || !isString(entry.title)) continue;
    items.push({ controlId, title: entry.title, owner: decodePerson(entry.owner) });
  }
  return items;
}

function decodeMissingInputKeys(raw: unknown): ManagementReviewInputKey[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter((item): item is ManagementReviewInputKey => typeof item === "string" && VALID_INPUT_KEYS.has(item));
}

async function requestJson(path: string, init: RequestInit): Promise<unknown> {
  const response = await fetch(path, { ...init, cache: "no-store" });
  const payload = await readErrorPayload(response);
  if (!response.ok) {
    const code = errorCodeFromPayload(payload);
    const conflicts = isRecord(payload) ? decodeConflictControls(payload.conflictedControls) : [];
    const missing = isRecord(payload) ? decodeMissingInputKeys(payload.missingInputKeys) : [];
    throw new GovernanceApiError(response.status, code, conflicts, missing);
  }
  return payload;
}

function decodeCadenceState(value: unknown): CadenceState {
  if (value === "not_set" || value === "overdue" || value === "due_soon" || value === "upcoming") return value;
  throw new GovernanceScopeError("Invalid cadence state");
}

function decodeCadenceSchedule(value: unknown): CadenceSchedule {
  if (!isRecord(value)) throw new GovernanceScopeError("Invalid cadence schedule");
  return {
    intervalMonths: nullableNumber(value.intervalMonths),
    nextDueOn: nullableString(value.nextDueOn),
    lastCompletedOn: nullableString(value.lastCompletedOn),
    state: decodeCadenceState(value.state),
  };
}

function decodeAuditStatus(value: unknown): InternalAuditStatus {
  if (value === "planned" || value === "in_progress" || value === "completed") return value;
  throw new GovernanceScopeError("Invalid internal audit status");
}

function decodeFindingGrade(value: unknown): FindingGrade {
  if (
    value === "major_nonconformity"
    || value === "minor_nonconformity"
    || value === "observation"
    || value === "opportunity"
  ) {
    return value;
  }
  throw new GovernanceScopeError("Invalid finding grade");
}

export function decodeInternalAudit(value: unknown): InternalAudit {
  if (!isRecord(value) || !isId(value.id) || !isString(value.title)) {
    throw new GovernanceScopeError("Invalid internal audit");
  }
  const auditorMemberId = nullableString(value.auditorMemberId);
  const completedByMemberId = nullableString(value.completedByMemberId);
  const ackByMemberId = nullableString(value.independenceAcknowledgedByMemberId);
  const createdByMemberId = isString(value.createdByMemberId) ? value.createdByMemberId : "";
  const revisedByMemberId = isString(value.revisedByMemberId) ? value.revisedByMemberId : createdByMemberId;
  return {
    id: value.id,
    revision: typeof value.revision === "number" ? value.revision : 1,
    title: value.title,
    scope: isString(value.scope) ? value.scope : "",
    criteria: isString(value.criteria) ? value.criteria : "",
    frameworkCodes: Array.isArray(value.frameworkCodes) ? value.frameworkCodes.filter(isString) : [],
    plannedDate: isString(value.plannedDate) ? value.plannedDate : "",
    status: decodeAuditStatus(value.status),
    overdue: value.overdue === true,
    auditorMemberId,
    auditor: decodePersonFor(value.auditor, auditorMemberId),
    auditorName: isString(value.auditorName) ? value.auditorName : "",
    auditorAffiliation: nullableString(value.auditorAffiliation),
    independenceNote: isString(value.independenceNote) ? value.independenceNote : "",
    independenceConflictControlIds: Array.isArray(value.independenceConflictControlIds)
      ? value.independenceConflictControlIds.filter(isString)
      : [],
    independenceConflictReason: nullableString(value.independenceConflictReason),
    independenceAcknowledgedByMemberId: ackByMemberId,
    independenceAcknowledgedBy: decodePersonFor(value.independenceAcknowledgedBy, ackByMemberId),
    independenceAcknowledgedAt: nullableString(value.independenceAcknowledgedAt),
    testingGuardrails: nullableString(value.testingGuardrails),
    auditDate: nullableString(value.auditDate),
    areasCovered: nullableString(value.areasCovered),
    evidenceReviewed: nullableString(value.evidenceReviewed),
    summary: nullableString(value.summary),
    completedByMemberId,
    completedBy: decodePersonFor(value.completedBy, completedByMemberId),
    completedAt: nullableString(value.completedAt),
    createdByMemberId,
    createdBy: decodePersonFor(value.createdBy, createdByMemberId),
    createdAt: isString(value.createdAt) ? value.createdAt : "",
    revisedByMemberId,
    revisedBy: decodePersonFor(value.revisedBy, revisedByMemberId),
    revisedAt: isString(value.revisedAt) ? value.revisedAt : "",
    findingCount: typeof value.findingsCount === "number"
      ? value.findingsCount
      : typeof value.findingCount === "number"
        ? value.findingCount
        : Array.isArray(value.findings)
          ? value.findings.length
          : 0,
    auditedControlIds: Array.isArray(value.auditedControlIds)
      ? value.auditedControlIds.filter(isString)
      : Array.isArray(value.auditedControls)
        ? value.auditedControls
          .filter(isRecord)
          .map((entry) => (isString(entry.id) ? entry.id : isString(entry.controlId) ? entry.controlId : null))
          .filter(isString)
        : null,
    scopeEntryIds: Array.isArray(value.scopeEntryIds)
      ? value.scopeEntryIds.filter(isString)
      : Array.isArray(value.scopeEntries)
        ? value.scopeEntries.filter(isRecord).map((entry) => entry.id).filter(isString)
        : null,
  };
}

function decodeAuditedControl(value: unknown): AuditedControlRef {
  if (!isRecord(value) || !isString(value.title)) throw new GovernanceScopeError("Invalid audited control");
  const id = isString(value.id) ? value.id : isString(value.controlId) ? value.controlId : "";
  if (!id) throw new GovernanceScopeError("Invalid audited control id");
  const ownerMemberId = isString(value.ownerMemberId) ? value.ownerMemberId : "";
  return {
    id,
    title: value.title,
    ownerMemberId,
    owner: decodePersonFor(value.owner, ownerMemberId || null),
    independenceConflict: value.independenceConflict === true,
  };
}

function decodeScopeEntryRef(value: unknown): AuditScopeEntryRef {
  if (!isRecord(value) || !isString(value.id) || !isString(value.name)) {
    throw new GovernanceScopeError("Invalid scope entry reference");
  }
  return { id: value.id, kind: isString(value.kind) ? value.kind : "", name: value.name };
}

function decodeFinding(value: unknown): InternalAuditFinding {
  if (!isRecord(value) || !isId(value.id) || !isString(value.title)) {
    throw new GovernanceScopeError("Invalid internal audit finding");
  }
  let nonconformityIds: string[] = [];
  if (value.nonconformityIds !== undefined) {
    if (!Array.isArray(value.nonconformityIds) || !value.nonconformityIds.every(isId)) {
      throw new GovernanceScopeError("Invalid finding nonconformity IDs");
    }
    nonconformityIds = [...new Set(value.nonconformityIds)];
  } else if (value.nonconformityId != null) {
    if (!isId(value.nonconformityId)) {
      throw new GovernanceScopeError("Invalid finding nonconformity ID");
    }
    nonconformityIds = [value.nonconformityId];
  }
  const recordedByMemberId = isString(value.recordedByMemberId) ? value.recordedByMemberId : "";
  return {
    id: value.id,
    auditId: isString(value.auditId) ? value.auditId : "",
    auditRevision: typeof value.auditRevision === "number" ? value.auditRevision : 1,
    grade: decodeFindingGrade(value.grade),
    title: value.title,
    description: isString(value.description) ? value.description : "",
    controlId: nullableString(value.controlId),
    controlTitle: nullableString(value.controlTitle),
    clauseRef: nullableString(value.clauseRef),
    nonconformityIds,
    recordedByMemberId,
    recordedBy: decodePersonFor(value.recordedBy, recordedByMemberId || null),
    recordedAt: isString(value.recordedAt) ? value.recordedAt : "",
  };
}

export function decodeSelectedInternalAudit(value: unknown): SelectedInternalAudit {
  if (!isRecord(value)) throw new GovernanceScopeError("Invalid selected internal audit");
  if (value.findings !== undefined && !Array.isArray(value.findings)) {
    throw new GovernanceScopeError("Invalid selected internal audit findings");
  }
  return {
    ...decodeInternalAudit(value),
    findings: Array.isArray(value.findings) ? value.findings.map(decodeFinding) : [],
  };
}

function decodeReviewStatus(value: unknown): ManagementReviewStatus {
  if (value === "draft" || value === "completed") return value;
  throw new GovernanceScopeError("Invalid management review status");
}

function decodeInputStatus(value: unknown): ManagementReviewInputStatus {
  if (value === "pending" || value === "addressed" || value === "not_applicable") return value;
  throw new GovernanceScopeError("Invalid management review input status");
}

function decodeDecisionCategory(value: unknown): ManagementReviewDecisionCategory {
  if (
    value === "continual_improvement"
    || value === "isms_changes"
    || value === "resource_allocation"
    || value === "general"
  ) {
    return value;
  }
  throw new GovernanceScopeError("Invalid management review decision category");
}

function decodeAttendee(value: unknown): ManagementReviewAttendee {
  if (!isRecord(value) || !isString(value.name)) throw new GovernanceScopeError("Invalid attendee");
  return {
    ...(isString(value.memberId) ? { memberId: value.memberId } : {}),
    name: value.name,
    roleTitle: isString(value.roleTitle) ? value.roleTitle : "",
  };
}

function decodeReviewInput(value: unknown): ManagementReviewInputItem {
  if (!isRecord(value) || !isString(value.key) || !VALID_INPUT_KEYS.has(value.key)) {
    throw new GovernanceScopeError("Invalid management review input");
  }
  return {
    key: value.key as ManagementReviewInputKey,
    status: decodeInputStatus(value.status),
    summary: nullableString(value.summary),
    notApplicableReason: nullableString(value.notApplicableReason),
  };
}

function decodeDecision(value: unknown): ManagementReviewDecision {
  if (!isRecord(value) || !isString(value.summary)) {
    throw new GovernanceScopeError("Invalid management review decision");
  }
  return { category: decodeDecisionCategory(value.category), summary: value.summary };
}

export function decodeManagementReview(value: unknown): ManagementReview {
  if (!isRecord(value) || !isId(value.id) || !isString(value.title)) {
    throw new GovernanceScopeError("Invalid management review");
  }
  if (value.inputs !== undefined && !Array.isArray(value.inputs)) {
    throw new GovernanceScopeError("Invalid management review inputs");
  }
  if (value.decisions !== undefined && !Array.isArray(value.decisions)) {
    throw new GovernanceScopeError("Invalid management review decisions");
  }
  const rawInputs = Array.isArray(value.inputs) ? value.inputs.map(decodeReviewInput) : [];
  const inputByKey = new Map(rawInputs.map((item) => [item.key, item]));
  const inputs: ManagementReviewInputItem[] = MANAGEMENT_REVIEW_INPUTS.map((canonical) => (
    inputByKey.get(canonical.key) ?? { key: canonical.key, status: "pending", summary: null, notApplicableReason: null }
  ));
  const addressedCount = typeof value.addressedCount === "number"
    ? value.addressedCount
    : inputs.filter((item) => item.status === "addressed").length;
  const notApplicableCount = typeof value.notApplicableCount === "number"
    ? value.notApplicableCount
    : inputs.filter((item) => item.status === "not_applicable").length;
  const pendingCount = typeof value.pendingCount === "number"
    ? value.pendingCount
    : inputs.filter((item) => item.status === "pending").length;
  const createdByMemberId = isString(value.createdByMemberId) ? value.createdByMemberId : "";
  const revisedByMemberId = isString(value.revisedByMemberId) ? value.revisedByMemberId : createdByMemberId;
  const completedByMemberId = nullableString(value.completedByMemberId);
  const rawActions = Array.isArray(value.actions) ? value.actions : null;
  const actionsCount = isNonNegativeSafeInteger(value.actionsCount)
    ? value.actionsCount
    : rawActions
      ? rawActions.length
      : null;
  const openActionsCount = isNonNegativeSafeInteger(value.openActionsCount)
    ? value.openActionsCount
    : rawActions
      ? rawActions.filter((entry) => isRecord(entry) && entry.status === "open").length
      : null;
  const internalAuditIds = Array.isArray(value.internalAuditIds)
    ? value.internalAuditIds.filter(isString)
    : Array.isArray(value.linkedAudits)
      ? value.linkedAudits.filter(isRecord).map((entry) => entry.id).filter(isString)
      : null;
  const nonconformityIds = Array.isArray(value.nonconformityIds)
    ? value.nonconformityIds.filter(isString)
    : Array.isArray(value.linkedNonconformities)
      ? value.linkedNonconformities.filter(isRecord).map((entry) => entry.id).filter(isString)
      : null;
  return {
    id: value.id,
    revision: typeof value.revision === "number" ? value.revision : 1,
    title: value.title,
    reviewDate: isString(value.reviewDate) ? value.reviewDate : "",
    status: decodeReviewStatus(value.status),
    overdue: value.overdue === true,
    attendees: Array.isArray(value.attendees) ? value.attendees.map(decodeAttendee) : [],
    inputs,
    addressedCount,
    notApplicableCount,
    pendingCount,
    decisions: Array.isArray(value.decisions) ? value.decisions.map(decodeDecision) : [],
    summary: nullableString(value.summary),
    completedByMemberId,
    completedBy: decodePersonFor(value.completedBy, completedByMemberId),
    completedAt: nullableString(value.completedAt),
    createdByMemberId,
    createdBy: decodePersonFor(value.createdBy, createdByMemberId || null),
    createdAt: isString(value.createdAt) ? value.createdAt : "",
    revisedByMemberId,
    revisedBy: decodePersonFor(value.revisedBy, revisedByMemberId || null),
    revisedAt: isString(value.revisedAt) ? value.revisedAt : "",
    actionsCount,
    openActionsCount,
    internalAuditIds,
    nonconformityIds,
  };
}

function decodeReviewActionStatus(value: unknown): ManagementReviewActionStatus {
  if (value === "open" || value === "completed") return value;
  throw new GovernanceScopeError("Invalid management review action status");
}

function decodeReviewAction(value: unknown): ManagementReviewAction {
  if (!isRecord(value) || !isId(value.id) || !isString(value.title)) {
    throw new GovernanceScopeError("Invalid management review action");
  }
  const ownerMemberId = isString(value.ownerMemberId) ? value.ownerMemberId : "";
  const createdByMemberId = isString(value.createdByMemberId) ? value.createdByMemberId : "";
  const completedByMemberId = nullableString(value.completedByMemberId);
  return {
    id: value.id,
    reviewId: isString(value.reviewId) ? value.reviewId : "",
    title: value.title,
    description: nullableString(value.description),
    ownerMemberId,
    owner: decodePersonFor(value.owner, ownerMemberId || null),
    dueOn: isString(value.dueOn) ? value.dueOn : "",
    overdue: value.overdue === true,
    status: decodeReviewActionStatus(value.status),
    completedByMemberId,
    completedBy: decodePersonFor(value.completedBy, completedByMemberId),
    completedAt: nullableString(value.completedAt),
    createdByMemberId,
    createdBy: decodePersonFor(value.createdBy, createdByMemberId || null),
    createdAt: isString(value.createdAt) ? value.createdAt : "",
  };
}

export function decodeSelectedManagementReview(value: unknown): SelectedManagementReview {
  if (!isRecord(value)) throw new GovernanceScopeError("Invalid selected management review");
  if (value.actions !== undefined && !Array.isArray(value.actions)) {
    throw new GovernanceScopeError("Invalid selected management review actions");
  }
  if (value.linkedAudits !== undefined && !Array.isArray(value.linkedAudits)) {
    throw new GovernanceScopeError("Invalid selected management review linked audits");
  }
  if (value.linkedNonconformities !== undefined && !Array.isArray(value.linkedNonconformities)) {
    throw new GovernanceScopeError("Invalid selected management review linked nonconformities");
  }
  return {
    ...decodeManagementReview(value),
    actions: Array.isArray(value.actions) ? value.actions.map(decodeReviewAction) : [],
    linkedAudits: Array.isArray(value.linkedAudits) ? value.linkedAudits.map(decodeLinkedAudit) : [],
    linkedNonconformities: Array.isArray(value.linkedNonconformities)
      ? value.linkedNonconformities.map(decodeLinkedNonconformity)
      : [],
  };
}

function decodeNonconformityStatus(value: unknown): NonconformityStatus {
  if (value === "open" || value === "action_completed" || value === "closed") return value;
  throw new GovernanceScopeError("Invalid nonconformity status");
}

function decodeSourceKind(value: unknown): NonconformitySourceKind {
  if (
    value === "internal_audit"
    || value === "external_audit"
    || value === "incident"
    || value === "failed_check"
    || value === "review"
  ) {
    return value;
  }
  throw new GovernanceScopeError("Invalid nonconformity source");
}

function decodeSeverity(value: unknown): Severity {
  if (value === "critical" || value === "high" || value === "medium" || value === "low") return value;
  throw new GovernanceScopeError("Invalid nonconformity severity");
}

function decodeEffectivenessOutcome(value: unknown): EffectivenessOutcome {
  if (value === "effective" || value === "not_effective") return value;
  throw new GovernanceScopeError("Invalid effectiveness outcome");
}

export function decodeNonconformity(value: unknown): Nonconformity {
  if (!isRecord(value) || !isId(value.id) || !isString(value.title)) {
    throw new GovernanceScopeError("Invalid nonconformity");
  }
  const ownerMemberId = isString(value.ownerMemberId) ? value.ownerMemberId : "";
  const createdByMemberId = isString(value.createdByMemberId) ? value.createdByMemberId : "";
  const revisedByMemberId = isString(value.revisedByMemberId) ? value.revisedByMemberId : createdByMemberId;
  const discoveredOn = isString(value.discoveredOn) ? value.discoveredOn : "";
  const severity = decodeSeverity(value.severity);
  const defaultDueOn = isString(value.defaultDueOn) && value.defaultDueOn.length > 0
    ? value.defaultDueOn
    : defaultDueDateForSeverity(discoveredOn, severity, DEFAULT_PERIODS);
  return {
    id: value.id,
    revision: typeof value.revision === "number" ? value.revision : 1,
    remediationTaskId: nullableString(value.remediationTaskId),
    sourceKind: decodeSourceKind(value.sourceKind),
    title: value.title,
    description: isString(value.description) ? value.description : "",
    correction: nullableString(value.correction),
    rootCause: nullableString(value.rootCause),
    correctiveAction: nullableString(value.correctiveAction),
    severity,
    ownerMemberId,
    owner: decodePersonFor(value.owner, ownerMemberId || null),
    discoveredOn,
    defaultDueOn,
    dueOn: isString(value.dueOn) ? value.dueOn : "",
    dueReason: nullableString(value.dueReason),
    overdue: value.overdue === true,
    status: decodeNonconformityStatus(value.status),
    controlId: nullableString(value.controlId),
    controlTitle: nullableString(value.controlTitle),
    internalAuditId: nullableString(value.internalAuditId),
    internalAuditFindingId: nullableString(value.internalAuditFindingId),
    auditEngagementId: nullableString(value.auditEngagementId),
    auditFeedbackId: nullableString(value.auditFeedbackId),
    checkId: nullableString(value.checkId),
    managementReviewId: nullableString(value.managementReviewId),
    createdByMemberId,
    createdBy: decodePersonFor(value.createdBy, createdByMemberId || null),
    createdAt: isString(value.createdAt) ? value.createdAt : "",
    revisedByMemberId,
    revisedBy: decodePersonFor(value.revisedBy, revisedByMemberId || null),
    revisedAt: isString(value.revisedAt) ? value.revisedAt : "",
    effectivenessReviewsCount: isNonNegativeSafeInteger(value.effectivenessReviewsCount)
      ? value.effectivenessReviewsCount
      : Array.isArray(value.effectivenessReviews)
        ? value.effectivenessReviews.length
        : null,
  };
}

function decodeEffectivenessReview(value: unknown): EffectivenessReview {
  if (!isRecord(value) || !isId(value.id)) throw new GovernanceScopeError("Invalid effectiveness review");
  const reviewedOwnerMemberId = isString(value.reviewedOwnerMemberId) ? value.reviewedOwnerMemberId : "";
  const reviewerMemberId = isString(value.reviewerMemberId) ? value.reviewerMemberId : "";
  return {
    id: value.id,
    nonconformityId: isString(value.nonconformityId) ? value.nonconformityId : "",
    nonconformityRevision: typeof value.nonconformityRevision === "number" ? value.nonconformityRevision : 1,
    reviewedOwnerMemberId,
    reviewedOwner: decodePersonFor(value.reviewedOwner, reviewedOwnerMemberId || null),
    reviewerMemberId,
    reviewer: decodePersonFor(value.reviewer, reviewerMemberId || null),
    reviewedOn: isString(value.reviewedOn) ? value.reviewedOn : "",
    outcome: decodeEffectivenessOutcome(value.outcome),
    notes: isString(value.notes) ? value.notes : "",
    evidenceDocumentId: isRecord(value.evidenceDocument)
      ? nullableString(value.evidenceDocument.documentId)
      : nullableString(value.evidenceDocumentId),
    evidenceDocumentVersion: isRecord(value.evidenceDocument)
      ? nullableNumber(value.evidenceDocument.version)
      : nullableNumber(value.evidenceDocumentVersion),
    recordedAt: isString(value.recordedAt) ? value.recordedAt : "",
  };
}

function decodeLinkedAudit(value: unknown): LinkedAuditSummary {
  if (!isRecord(value) || !isId(value.id) || !isString(value.title)) {
    throw new GovernanceScopeError("Invalid linked audit");
  }
  return {
    id: value.id,
    title: value.title,
    status: decodeAuditStatus(value.status),
    plannedDate: isString(value.plannedDate) ? value.plannedDate : "",
    auditDate: nullableString(value.auditDate),
  };
}

function decodeLinkedNonconformity(value: unknown): LinkedNonconformitySummary {
  if (!isRecord(value) || !isId(value.id) || !isString(value.title)) {
    throw new GovernanceScopeError("Invalid linked nonconformity");
  }
  return {
    id: value.id,
    title: value.title,
    status: decodeNonconformityStatus(value.status),
    severity: decodeSeverity(value.severity),
    dueOn: isString(value.dueOn) ? value.dueOn : "",
    overdue: value.overdue === true,
  };
}

function decodeEngagementSource(value: unknown): NonconformityEngagementSource | null {
  if (!isRecord(value) || !isString(value.engagementId) || !isString(value.feedbackId)) return null;
  let selectionKind = isString(value.selectionKind) ? value.selectionKind : "";
  let selectionLabel = isString(value.selectionLabel) ? value.selectionLabel : "";
  if (!selectionLabel && isRecord(value.selection)) {
    if (value.selection.kind === "check" && isString(value.selection.checkId)) {
      selectionKind = "check";
      selectionLabel = auditText("checkReference", { id: value.selection.checkId });
    } else if (value.selection.kind === "report" && isString(value.selection.findingId)) {
      selectionKind = "report";
      selectionLabel = auditText("findingReference", { id: value.selection.findingId });
    }
  }
  return {
    engagementId: value.engagementId,
    engagementTitle: isString(value.engagementTitle) ? value.engagementTitle : value.engagementId,
    feedbackId: value.feedbackId,
    selectionKind,
    selectionLabel,
    auditor: decodePerson(value.auditor),
    recordedAt: isString(value.recordedAt) ? value.recordedAt : "",
  };
}

// --- Cadence ---

function decodeCadence(payload: Record<string, unknown>, access: WorkspaceAccess): GovernanceCadence {
  const cadenceObj = isRecord(payload.cadence) ? payload.cadence : payload;
  return {
    access,
    internalAudit: decodeCadenceSchedule(cadenceObj.internalAudit),
    managementReview: decodeCadenceSchedule(cadenceObj.managementReview),
    effectivenessCheckDays: nullableNumber(cadenceObj.effectivenessCheckDays),
    dueSoonDays: nullableNumber(cadenceObj.dueSoonDays),
    asOf: isString(cadenceObj.asOf) ? cadenceObj.asOf : "",
    updatedAt: nullableString(cadenceObj.updatedAt),
    updatedBy: decodePerson(cadenceObj.updatedBy),
  };
}

export async function readGovernanceCadence(
  access: WorkspaceAccess,
  signal?: AbortSignal,
): Promise<GovernanceCadence> {
  const payload = requireAccess(await requestJson(CADENCE_PATH, { method: "GET", signal }), access);
  return decodeCadence(payload, access);
}

export async function updateGovernanceCadence(
  access: WorkspaceAccess,
  input: UpdateCadenceInput,
  signal?: AbortSignal,
): Promise<GovernanceCadence> {
  const payload = requireAccess(
    await requestJson(CADENCE_PATH, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
      signal,
    }),
    access,
  );
  return decodeCadence(payload, access);
}

// --- Internal Audits ---

export async function listInternalAudits(
  access: WorkspaceAccess,
  params: { before?: string | null; status?: string },
  signal?: AbortSignal,
): Promise<InternalAuditPage> {
  const query = new URLSearchParams();
  if (params.before) query.set("before", params.before);
  if (params.status) query.set("status", params.status);
  const path = query.size ? `${AUDITS_PATH}?${query}` : AUDITS_PATH;
  const payload = await readRecords(path, access, signal);
  if (!Array.isArray(payload.audits)) throw new GovernanceScopeError("Invalid internal audits list");
  const audits = payload.audits.map(decodeInternalAudit);
  return {
    access,
    audits,
    total: decodeTotal(payload.total, audits.length),
    nextBefore: nullableString(payload.nextBefore),
  };
}

function decodeAuditDetailResponse(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
  fallbackRevisions = 1,
): InternalAuditDetail {
  const raw = isRecord(payload.audit) ? payload.audit : payload;
  const auditedControlsRaw = Array.isArray(raw.auditedControls) ? raw.auditedControls : payload.auditedControls;
  const scopeEntriesRaw = Array.isArray(raw.scopeEntries) ? raw.scopeEntries : payload.scopeEntries;
  const findingsRaw = Array.isArray(raw.findings) ? raw.findings : payload.findings;
  const revisionCount = typeof raw.revisionCount === "number"
    ? raw.revisionCount
    : typeof payload.revisionCount === "number"
      ? payload.revisionCount
      : fallbackRevisions;
  const auditedControls = Array.isArray(auditedControlsRaw) ? auditedControlsRaw.map(decodeAuditedControl) : [];
  const scopeEntries = Array.isArray(scopeEntriesRaw) ? scopeEntriesRaw.map(decodeScopeEntryRef) : [];
  const decodedAudit = decodeInternalAudit(raw);
  return {
    access,
    audit: {
      ...decodedAudit,
      auditedControlIds: decodedAudit.auditedControlIds ?? auditedControls.map((control) => control.id),
      scopeEntryIds: decodedAudit.scopeEntryIds ?? scopeEntries.map((entry) => entry.id),
    },
    auditedControls,
    scopeEntries,
    findings: Array.isArray(findingsRaw) ? findingsRaw.map(decodeFinding) : [],
    revisionCount,
  };
}

export async function readInternalAudit(
  access: WorkspaceAccess,
  id: string,
  signal?: AbortSignal,
  pinned?: PinnedGovernanceRead,
): Promise<InternalAuditDetail> {
  const path = appendPinnedParams(`${AUDITS_PATH}/${encodeURIComponent(id)}`, pinned);
  const payload = await readRecords(path, access, signal, pinned);
  return decodeAuditDetailResponse(payload, access);
}

export async function listInternalAuditRevisions(
  access: WorkspaceAccess,
  id: string,
  before?: string | null,
  signal?: AbortSignal,
  pinned?: PinnedGovernanceRead,
): Promise<InternalAuditRevisionsPage> {
  const query = new URLSearchParams();
  if (before) query.set("before", before);
  if (pinned?.revision !== undefined) query.set("revision", String(pinned.revision));
  if (pinned?.engagementId) query.set("engagementId", pinned.engagementId);
  const base = `${AUDITS_PATH}/${encodeURIComponent(id)}/revisions`;
  const path = query.size ? `${base}?${query}` : base;
  const payload = await readRecords(path, access, signal, pinned);
  if (!Array.isArray(payload.revisions)) throw new GovernanceScopeError("Invalid internal audit revisions");
  return {
    access,
    revisions: payload.revisions.map(decodeInternalAudit),
    nextBefore: decodeRevisionCursor(payload.nextBefore),
  };
}

export async function createInternalAudit(
  access: WorkspaceAccess,
  input: SaveInternalAuditInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<InternalAuditDetail> {
  const payload = requireAccess(
    await requestJson(AUDITS_PATH, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
      signal,
    }),
    access,
  );
  return decodeAuditDetailResponse(payload, access);
}

export async function reviseInternalAudit(
  access: WorkspaceAccess,
  id: string,
  expectedRevision: number,
  input: SaveInternalAuditInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<InternalAuditDetail> {
  const payload = requireAccess(
    await requestJson(`${AUDITS_PATH}/${encodeURIComponent(id)}/revisions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        expectedRevision,
        ...input,
      }),
      signal,
    }),
    access,
  );
  return decodeAuditDetailResponse(payload, access, expectedRevision + 1);
}

export async function recordInternalAuditFinding(
  access: WorkspaceAccess,
  auditId: string,
  input: RecordFindingInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<InternalAuditDetail> {
  const payload = requireAccess(
    await requestJson(`${AUDITS_PATH}/${encodeURIComponent(auditId)}/findings`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
      signal,
    }),
    access,
  );
  return decodeAuditDetailResponse(payload, access);
}

// --- Management Reviews ---

export async function listManagementReviews(
  access: WorkspaceAccess,
  params: { before?: string | null; status?: string },
  signal?: AbortSignal,
): Promise<ManagementReviewPage> {
  const query = new URLSearchParams();
  if (params.before) query.set("before", params.before);
  if (params.status) query.set("status", params.status);
  const path = query.size ? `${REVIEWS_PATH}?${query}` : REVIEWS_PATH;
  const payload = await readRecords(path, access, signal);
  if (!Array.isArray(payload.reviews)) throw new GovernanceScopeError("Invalid management reviews list");
  const reviews = payload.reviews.map(decodeManagementReview);
  return {
    access,
    reviews,
    total: decodeTotal(payload.total, reviews.length),
    nextBefore: nullableString(payload.nextBefore),
  };
}

function decodeReviewDetailResponse(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
  fallbackRevisions = 1,
): ManagementReviewDetail {
  const raw = isRecord(payload.review) ? payload.review : payload;
  const actionsRaw = Array.isArray(raw.actions) ? raw.actions : payload.actions;
  const linkedAuditsRaw = Array.isArray(raw.linkedAudits) ? raw.linkedAudits : payload.linkedAudits;
  const linkedNonconformitiesRaw = Array.isArray(raw.linkedNonconformities)
    ? raw.linkedNonconformities
    : payload.linkedNonconformities;
  const revisionCount = typeof raw.revisionCount === "number"
    ? raw.revisionCount
    : typeof payload.revisionCount === "number"
      ? payload.revisionCount
      : fallbackRevisions;
  const actions = Array.isArray(actionsRaw) ? actionsRaw.map(decodeReviewAction) : [];
  const linkedAudits = Array.isArray(linkedAuditsRaw) ? linkedAuditsRaw.map(decodeLinkedAudit) : [];
  const linkedNonconformities = Array.isArray(linkedNonconformitiesRaw)
    ? linkedNonconformitiesRaw.map(decodeLinkedNonconformity)
    : [];
  const decodedReview = decodeManagementReview(raw);
  return {
    access,
    review: {
      ...decodedReview,
      actionsCount: decodedReview.actionsCount ?? actions.length,
      openActionsCount: decodedReview.openActionsCount ?? actions.filter((action) => action.status === "open").length,
      internalAuditIds: decodedReview.internalAuditIds ?? linkedAudits.map((audit) => audit.id),
      nonconformityIds: decodedReview.nonconformityIds ?? linkedNonconformities.map((nc) => nc.id),
    },
    actions,
    linkedAudits,
    linkedNonconformities,
    revisionCount,
  };
}

export async function readManagementReview(
  access: WorkspaceAccess,
  id: string,
  signal?: AbortSignal,
  pinned?: PinnedGovernanceRead,
): Promise<ManagementReviewDetail> {
  const path = appendPinnedParams(`${REVIEWS_PATH}/${encodeURIComponent(id)}`, pinned);
  const payload = await readRecords(path, access, signal, pinned);
  return decodeReviewDetailResponse(payload, access);
}

export async function listManagementReviewRevisions(
  access: WorkspaceAccess,
  id: string,
  before?: string | null,
  signal?: AbortSignal,
  pinned?: PinnedGovernanceRead,
): Promise<ManagementReviewRevisionsPage> {
  const query = new URLSearchParams();
  if (before) query.set("before", before);
  if (pinned?.revision !== undefined) query.set("revision", String(pinned.revision));
  if (pinned?.engagementId) query.set("engagementId", pinned.engagementId);
  const base = `${REVIEWS_PATH}/${encodeURIComponent(id)}/revisions`;
  const path = query.size ? `${base}?${query}` : base;
  const payload = await readRecords(path, access, signal, pinned);
  if (!Array.isArray(payload.revisions)) throw new GovernanceScopeError("Invalid management review revisions");
  return {
    access,
    revisions: payload.revisions.map(decodeManagementReview),
    nextBefore: decodeRevisionCursor(payload.nextBefore),
  };
}

export async function createManagementReview(
  access: WorkspaceAccess,
  input: SaveManagementReviewInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<ManagementReviewDetail> {
  const payload = requireAccess(
    await requestJson(REVIEWS_PATH, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
      signal,
    }),
    access,
  );
  return decodeReviewDetailResponse(payload, access);
}

export async function reviseManagementReview(
  access: WorkspaceAccess,
  id: string,
  expectedRevision: number,
  input: SaveManagementReviewInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<ManagementReviewDetail> {
  const payload = requireAccess(
    await requestJson(`${REVIEWS_PATH}/${encodeURIComponent(id)}/revisions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        expectedRevision,
        ...input,
      }),
      signal,
    }),
    access,
  );
  return decodeReviewDetailResponse(payload, access, expectedRevision + 1);
}

export async function completeManagementReview(
  access: WorkspaceAccess,
  id: string,
  expectedRevision: number,
  requestId: string,
  signal?: AbortSignal,
): Promise<ManagementReviewDetail> {
  const payload = requireAccess(
    await requestJson(`${REVIEWS_PATH}/${encodeURIComponent(id)}/complete`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedRevision }),
      signal,
    }),
    access,
  );
  return decodeReviewDetailResponse(payload, access, expectedRevision + 1);
}

export async function addManagementReviewAction(
  access: WorkspaceAccess,
  reviewId: string,
  input: AddReviewActionInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<ManagementReviewDetail> {
  const payload = requireAccess(
    await requestJson(`${REVIEWS_PATH}/${encodeURIComponent(reviewId)}/actions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
      signal,
    }),
    access,
  );
  return decodeReviewDetailResponse(payload, access);
}

export async function completeManagementReviewAction(
  access: WorkspaceAccess,
  reviewId: string,
  actionId: string,
  signal?: AbortSignal,
): Promise<ManagementReviewDetail> {
  const payload = requireAccess(
    await requestJson(
      `${REVIEWS_PATH}/${encodeURIComponent(reviewId)}/actions/${encodeURIComponent(actionId)}/complete`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
        signal,
      },
    ),
    access,
  );
  return decodeReviewDetailResponse(payload, access);
}

// --- Nonconformities & Corrective Actions ---

export async function listNonconformities(
  access: WorkspaceAccess,
  params: { before?: string | null; status?: string; sourceKind?: string; auditEngagementId?: string },
  signal?: AbortSignal,
): Promise<NonconformityPage> {
  const query = new URLSearchParams();
  if (params.before) query.set("before", params.before);
  if (params.status) query.set("status", params.status);
  if (params.sourceKind) query.set("sourceKind", params.sourceKind);
  if (params.auditEngagementId) query.set("auditEngagementId", params.auditEngagementId);
  const path = query.size ? `${NONCONFORMITIES_PATH}?${query}` : NONCONFORMITIES_PATH;
  const payload = await readRecords(path, access, signal);
  if (!Array.isArray(payload.nonconformities)) throw new GovernanceScopeError("Invalid nonconformities list");
  const nonconformities = payload.nonconformities.map(decodeNonconformity);
  return {
    access,
    nonconformities,
    total: decodeTotal(payload.total, nonconformities.length),
    nextBefore: nullableString(payload.nextBefore),
  };
}

function decodeNonconformitySources(raw: Record<string, unknown>, payload: Record<string, unknown>) {
  const auditSrcRaw = isRecord(raw.internalAuditSource) ? raw.internalAuditSource : payload.internalAuditSource;
  const internalAuditSource = isRecord(auditSrcRaw) && isString(auditSrcRaw.auditId)
    ? {
        auditId: auditSrcRaw.auditId,
        auditTitle: isString(auditSrcRaw.auditTitle) ? auditSrcRaw.auditTitle : auditSrcRaw.auditId,
        findingId: nullableString(auditSrcRaw.findingId),
        findingTitle: nullableString(auditSrcRaw.findingTitle),
      }
    : null;
  const checkSrcRaw = isRecord(raw.checkSource) ? raw.checkSource : payload.checkSource;
  const checkSource = isRecord(checkSrcRaw) && isString(checkSrcRaw.checkId)
    ? { checkId: checkSrcRaw.checkId, title: nullableString(checkSrcRaw.title) }
    : null;
  const reviewSrcRaw = isRecord(raw.managementReviewSource) ? raw.managementReviewSource : payload.managementReviewSource;
  const managementReviewSource = isRecord(reviewSrcRaw) && isString(reviewSrcRaw.reviewId)
    ? {
        reviewId: reviewSrcRaw.reviewId,
        title: isString(reviewSrcRaw.title) ? reviewSrcRaw.title : reviewSrcRaw.reviewId,
      }
    : null;
  const engagementSrcRaw = isRecord(raw.engagementSource) ? raw.engagementSource : payload.engagementSource;
  return {
    internalAuditSource,
    engagementSource: decodeEngagementSource(engagementSrcRaw),
    checkSource,
    managementReviewSource,
  };
}

export function decodeSelectedNonconformity(value: unknown): SelectedNonconformity {
  if (!isRecord(value)) throw new GovernanceScopeError("Invalid selected nonconformity");
  if (value.effectivenessReviews !== undefined && !Array.isArray(value.effectivenessReviews)) {
    throw new GovernanceScopeError("Invalid selected nonconformity effectiveness reviews");
  }
  const sources = decodeNonconformitySources(value, value);
  return {
    ...decodeNonconformity(value),
    ...sources,
    effectivenessReviews: Array.isArray(value.effectivenessReviews)
      ? value.effectivenessReviews.map(decodeEffectivenessReview)
      : [],
  };
}

function decodeReportedDone(value: unknown): NonconformityDetail["reportedDone"] {
  if (!isRecord(value)) return null;
  const by = decodePerson(value.by);
  const owner = decodePerson(value.owner);
  return by && owner ? { by, owner } : null;
}

function decodeNonconformityDetail(payload: Record<string, unknown>, access: WorkspaceAccess): NonconformityDetail {
  const raw = isRecord(payload.nonconformity) ? payload.nonconformity : payload;
  const sources = decodeNonconformitySources(raw, payload);
  const effRaw = Array.isArray(raw.effectivenessReviews) ? raw.effectivenessReviews : payload.effectivenessReviews;
  const revisionCount = typeof raw.revisionCount === "number"
    ? raw.revisionCount
    : typeof payload.revisionCount === "number"
      ? payload.revisionCount
      : 1;
  const effectivenessReviews = Array.isArray(effRaw) ? effRaw.map(decodeEffectivenessReview) : [];
  const decoded = decodeNonconformity(raw);
  return {
    access,
    nonconformity: {
      ...decoded,
      effectivenessReviewsCount: decoded.effectivenessReviewsCount ?? effectivenessReviews.length,
    },
    ...sources,
    effectivenessReviews,
    reportedDone: decodeReportedDone(payload.reportedDone),
    revisionCount,
  };
}

export async function readNonconformity(
  access: WorkspaceAccess,
  id: string,
  signal?: AbortSignal,
  pinned?: PinnedGovernanceRead,
): Promise<NonconformityDetail> {
  const path = appendPinnedParams(`${NONCONFORMITIES_PATH}/${encodeURIComponent(id)}`, pinned);
  const payload = await readRecords(path, access, signal, pinned);
  return decodeNonconformityDetail(payload, access);
}

export async function listNonconformityRevisions(
  access: WorkspaceAccess,
  id: string,
  before?: string | null,
  signal?: AbortSignal,
  pinned?: PinnedGovernanceRead,
): Promise<NonconformityRevisionsPage> {
  const query = new URLSearchParams();
  if (before) query.set("before", before);
  if (pinned?.revision !== undefined) query.set("revision", String(pinned.revision));
  if (pinned?.engagementId) query.set("engagementId", pinned.engagementId);
  const base = `${NONCONFORMITIES_PATH}/${encodeURIComponent(id)}/revisions`;
  const path = query.size ? `${base}?${query}` : base;
  const payload = await readRecords(path, access, signal, pinned);
  if (!Array.isArray(payload.revisions)) throw new GovernanceScopeError("Invalid nonconformity revisions");
  return {
    access,
    revisions: payload.revisions.map((raw) => ({ ...decodeNonconformity(raw), ...decodeRevisionHandover(raw) })),
    nextBefore: decodeRevisionCursor(payload.nextBefore),
  };
}

function decodeRevisionHandover(raw: unknown): { handover?: { reason: string } } {
  const handover = isRecord(raw) ? raw.handover : undefined;
  if (handover === undefined || handover === null) return {};
  if (!isHandoverNote(handover)) throw new GovernanceScopeError("Invalid nonconformity revisions");
  return { handover: { reason: handover.reason } };
}

export async function createNonconformity(
  access: WorkspaceAccess,
  input: CreateNonconformityInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<NonconformityDetail> {
  const payload = requireAccess(
    await requestJson(NONCONFORMITIES_PATH, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
      signal,
    }),
    access,
  );
  return decodeNonconformityDetail(payload, access);
}

export async function reviseNonconformity(
  access: WorkspaceAccess,
  id: string,
  input: ReviseNonconformityInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<NonconformityDetail> {
  const payload = requireAccess(
    await requestJson(`${NONCONFORMITIES_PATH}/${encodeURIComponent(id)}/revisions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
      signal,
    }),
    access,
  );
  return decodeNonconformityDetail(payload, access);
}

export async function recordEffectivenessReview(
  access: WorkspaceAccess,
  nonconformityId: string,
  input: RecordEffectivenessReviewInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<NonconformityDetail> {
  const payload = requireAccess(
    await requestJson(`${NONCONFORMITIES_PATH}/${encodeURIComponent(nonconformityId)}/effectiveness-reviews`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
      signal,
    }),
    access,
  );
  return decodeNonconformityDetail(payload, access);
}

export async function createNonconformityFromEngagementFeedback(
  access: WorkspaceAccess,
  engagementId: string,
  feedbackId: string,
  input: EngagementNonconformityInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<NonconformityDetail> {
  const path = `/api/audit-engagements/${encodeURIComponent(engagementId)}/feedback/${encodeURIComponent(feedbackId)}/nonconformity`;
  const payload = requireAccess(
    await requestJson(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input }),
      signal,
    }),
    access,
  );
  return decodeNonconformityDetail(payload, access);
}
