import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { isProgramRecordId } from "../program-scope/transport";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import {
  isNonNegativeSafeInteger,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import type {
  BulkVulnerabilityResult,
  CreateVulnerabilityInput,
  DecideAcceptanceInput,
  DecideFalsePositiveInput,
  ExploitedList,
  FalsePositiveDecision,
  FalsePositiveDecisionKind,
  FalsePositiveProposal,
  FalsePositiveProposalState,
  FixVulnerabilityInput,
  KnownExploited,
  ExploitLikelihood,
  LikelihoodList,
  ProposeAcceptanceInput,
  ProposeFalsePositiveInput,
  ReopenVulnerabilityInput,
  ScopeEntryKind,
  SkippedVulnerability,
  UpdateVulnerabilityInput,
  UpdateVulnerabilityPolicyInput,
  Vulnerability,
  VulnerabilityAcceptance,
  VulnerabilityAcceptanceDecision,
  VulnerabilityAcceptanceDecisionKind,
  VulnerabilityAcceptanceState,
  VulnerabilityBatchSkipReason,
  VulnerabilityClosedTimeliness,
  VulnerabilityDetail,
  VulnerabilityDetailWriteResult,
  VulnerabilityEditableStatus,
  VulnerabilityHistoryEntry,
  VulnerabilityHistoryPage,
  VulnerabilityImportApplyResult,
  VulnerabilityImportMissingItem,
  VulnerabilityImportPreview,
  VulnerabilityImportPreviewInput,
  VulnerabilityImportPreviewRow,
  VulnerabilityImportRowAction,
  VulnerabilityImportSource,
  VulnerabilityListFilters,
  VulnerabilityListPage,
  VulnerabilityPolicy,
  VulnerabilityPolicyResponse,
  VulnerabilityReviewerSelection,
  VulnerabilityScopeRef,
  VulnerabilitySeverity,
  VulnerabilitySeverityScale,
  VulnerabilitySource,
  VulnerabilityStatus,
  VulnerabilitySummary,
  VulnerabilityTimeliness,
  VulnerabilityWriteResult,
} from "./types";

const BASE_PATH = "/api/vulnerabilities";
export const VULNERABILITY_PAGE_SIZE = REGISTER_PAGE_SIZE;

export class VulnerabilityApiError extends ApiError {
  constructor(
    status: number,
    code?: string,
    readonly serverMessage?: string,
    payload?: unknown,
  ) {
    super(status, code, payload);
    this.name = "VulnerabilityApiError";
  }
}

const SOURCES = new Set<VulnerabilitySource>(["scanner_import", "penetration_test", "manual"]);
const IMPORT_SOURCES = new Set<VulnerabilityImportSource>(["scanner_import", "penetration_test"]);
const SEVERITIES = new Set<VulnerabilitySeverity>(["critical", "high", "medium", "low"]);
const SEVERITY_SCALES = new Set<VulnerabilitySeverityScale>(["cvss_v3", "cvss_v4", "qualitative"]);
const STATUSES = new Set<VulnerabilityStatus>(["open", "in_progress", "fixed", "accepted", "false_positive"]);
const EDITABLE_STATUSES = new Set<VulnerabilityEditableStatus>(["open", "in_progress"]);
const TIMELINESS = new Set<VulnerabilityTimeliness>([
  "within_deadline",
  "due_soon",
  "open_past_due",
  "on_time",
  "late",
  "accepted",
  "false_positive",
]);
const CLOSED_TIMELINESS = new Set<VulnerabilityClosedTimeliness>(["on_time", "late"]);
const ACCEPTANCE_STATES = new Set<VulnerabilityAcceptanceState>(["pending", "approved", "rejected", "expired", "lapsed"]);
const ACCEPTANCE_DECISIONS = new Set<VulnerabilityAcceptanceDecisionKind>(["approved", "rejected"]);
const FP_STATES = new Set<FalsePositiveProposalState>(["pending", "confirmed", "rejected"]);
const FP_DECISIONS = new Set<FalsePositiveDecisionKind>(["confirmed", "rejected"]);
const SCOPE_KINDS = new Set<ScopeEntryKind>(["system", "entity", "environment"]);
const IMPORT_ACTIONS = new Set<VulnerabilityImportRowAction>(["new", "updated", "unchanged", "error"]);

function failDecode(context: string): never {
  throw new Error(`Invalid vulnerability response: ${context}`);
}

function asRecord(value: unknown, context: string): Record<string, unknown> {
  if (!isRecord(value)) failDecode(context);
  return value;
}

function asString(value: unknown, context: string): string {
  if (typeof value !== "string") failDecode(context);
  return value;
}

function asNullableString(value: unknown, context: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") failDecode(context);
  return value;
}

function asBoolean(value: unknown, context: string): boolean {
  if (typeof value !== "boolean") failDecode(context);
  return value;
}

function asTimestamp(value: unknown, context: string): string {
  if (!isTimestamp(value)) failDecode(context);
  return value;
}

function asDate(value: unknown, context: string): string {
  if (!isControlDate(value)) failDecode(context);
  return value;
}

function asCount(value: unknown, context: string): number {
  if (!isNonNegativeSafeInteger(value)) failDecode(context);
  return value;
}

function asPositiveInt(value: unknown, context: string): number {
  if (!isPositiveSafeInteger(value)) failDecode(context);
  return value;
}

function asEnum<T extends string>(value: unknown, allowed: ReadonlySet<T>, context: string): T {
  if (typeof value !== "string" || !allowed.has(value as T)) failDecode(context);
  return value as T;
}

function decodePerson(value: unknown, expectedId: string, context: string): PersonRecord {
  const rec = asRecord(value, context);
  if (rec.id !== expectedId || typeof rec.displayName !== "string") failDecode(context);
  if (rec.active !== undefined && rec.active !== null && typeof rec.active !== "boolean") failDecode(context);
  if (rec.canOpen !== undefined && typeof rec.canOpen !== "boolean") failDecode(context);
  return {
    id: expectedId,
    displayName: rec.displayName,
    ...(typeof rec.active === "boolean" ? { active: rec.active } : {}),
    ...(typeof rec.canOpen === "boolean" ? { canOpen: rec.canOpen } : {}),
  };
}

function decodeNullablePerson(value: unknown, expectedId: string | null, context: string): PersonRecord | null {
  if (expectedId === null) {
    if (value !== undefined && value !== null) failDecode(context);
    return null;
  }
  return decodePerson(value, expectedId, context);
}

function decodeScopeRef(value: unknown): VulnerabilityScopeRef | null {
  if (value === undefined || value === null) return null;
  const rec = asRecord(value, "affectedScope");
  return {
    id: asString(rec.id, "affectedScope.id"),
    kind: asEnum(rec.kind, SCOPE_KINDS, "affectedScope.kind"),
    name: asString(rec.name, "affectedScope.name"),
  };
}

function decodeAcceptanceDecision(value: unknown): VulnerabilityAcceptanceDecision | null {
  if (value === undefined || value === null) return null;
  const rec = asRecord(value, "acceptance.decision");
  const decidedByMemberId = asString(rec.decidedByMemberId, "acceptance.decision.decidedByMemberId");
  return {
    decision: asEnum(rec.decision, ACCEPTANCE_DECISIONS, "acceptance.decision.decision"),
    reason: asString(rec.reason, "acceptance.decision.reason"),
    decidedAt: asTimestamp(rec.decidedAt, "acceptance.decision.decidedAt"),
    decidedByMemberId,
    decidedBy: decodePerson(rec.decidedBy, decidedByMemberId, "acceptance.decision.decidedBy"),
  };
}

function decodeAcceptance(value: unknown): VulnerabilityAcceptance {
  const rec = asRecord(value, "acceptance");
  const proposedByMemberId = asString(rec.proposedByMemberId, "acceptance.proposedByMemberId");
  return {
    id: asString(rec.id, "acceptance.id"),
    reason: asString(rec.reason, "acceptance.reason"),
    expiresOn: asDate(rec.expiresOn, "acceptance.expiresOn"),
    proposedAt: asTimestamp(rec.proposedAt, "acceptance.proposedAt"),
    proposedByMemberId,
    proposedBy: decodePerson(rec.proposedBy, proposedByMemberId, "acceptance.proposedBy"),
    state: asEnum(rec.state, ACCEPTANCE_STATES, "acceptance.state"),
    decision: decodeAcceptanceDecision(rec.decision),
  };
}

function decodeFalsePositiveDecision(value: unknown): FalsePositiveDecision | null {
  if (value === undefined || value === null) return null;
  const rec = asRecord(value, "falsePositive.decision");
  const decidedByMemberId = asString(rec.decidedByMemberId, "falsePositive.decision.decidedByMemberId");
  return {
    decision: asEnum(rec.decision, FP_DECISIONS, "falsePositive.decision.decision"),
    reason: asString(rec.reason, "falsePositive.decision.reason"),
    decidedAt: asTimestamp(rec.decidedAt, "falsePositive.decision.decidedAt"),
    decidedByMemberId,
    decidedBy: decodePerson(rec.decidedBy, decidedByMemberId, "falsePositive.decision.decidedBy"),
  };
}

function decodeFalsePositiveProposal(value: unknown): FalsePositiveProposal {
  const rec = asRecord(value, "falsePositiveProposal");
  const proposedByMemberId = asString(rec.proposedByMemberId, "falsePositiveProposal.proposedByMemberId");
  return {
    id: asString(rec.id, "falsePositiveProposal.id"),
    reason: asString(rec.reason, "falsePositiveProposal.reason"),
    proposedAt: asTimestamp(rec.proposedAt, "falsePositiveProposal.proposedAt"),
    proposedByMemberId,
    proposedBy: decodePerson(rec.proposedBy, proposedByMemberId, "falsePositiveProposal.proposedBy"),
    state: asEnum(rec.state, FP_STATES, "falsePositiveProposal.state"),
    decision: decodeFalsePositiveDecision(rec.decision),
  };
}

function decodeHistoryEntry(value: unknown): VulnerabilityHistoryEntry {
  const rec = asRecord(value, "historyEntry");
  const actorMemberId = asString(rec.actorMemberId, "historyEntry.actorMemberId");
  return {
    id: asString(rec.id, "historyEntry.id"),
    kind: asString(rec.kind, "historyEntry.kind"),
    summary: asString(rec.summary, "historyEntry.summary"),
    actorMemberId,
    actor: decodePerson(rec.actor, actorMemberId, "historyEntry.actor"),
    recordedAt: asTimestamp(rec.recordedAt, "historyEntry.recordedAt"),
  };
}

function decodeReviewerSelection(value: unknown): VulnerabilityReviewerSelection {
  const rec = asRecord(value, "reviewerSelection");
  const selectedByMemberId = asString(rec.selectedByMemberId, "reviewerSelection.selectedByMemberId");
  return {
    engagementId: asString(rec.engagementId, "reviewerSelection.engagementId"),
    engagementTitle: asString(rec.engagementTitle, "reviewerSelection.engagementTitle"),
    selectedAt: asTimestamp(rec.selectedAt, "reviewerSelection.selectedAt"),
    selectedByMemberId,
    selectedBy: decodePerson(rec.selectedBy, selectedByMemberId, "reviewerSelection.selectedBy"),
  };
}

export function decodeVulnerability(value: unknown): Vulnerability {
  const rec = asRecord(value, "vulnerability");
  const id = asString(rec.id, "vulnerability.id");
  if (!isProgramRecordId(id)) failDecode("vulnerability.id");
  const ownerMemberId = asString(rec.ownerMemberId, "vulnerability.ownerMemberId");
  const createdByMemberId = asString(rec.createdByMemberId, "vulnerability.createdByMemberId");
  const updatedByMemberId = asString(rec.updatedByMemberId, "vulnerability.updatedByMemberId");
  const closedByMemberId = asNullableString(rec.closedByMemberId, "vulnerability.closedByMemberId");
  const rawScore = rec.cvssScore;
  const cvssScore = rawScore === undefined || rawScore === null
    ? null
    : typeof rawScore === "number" && Number.isFinite(rawScore) && rawScore >= 0 && rawScore <= 10
      ? rawScore
      : failDecode("vulnerability.cvssScore");
  const rawRefs = rec.references;
  const references = rawRefs === undefined || rawRefs === null
    ? []
    : Array.isArray(rawRefs) && rawRefs.every((entry) => typeof entry === "string")
      ? rawRefs
      : failDecode("vulnerability.references");
  const closedTimeliness = rec.closedTimeliness === undefined || rec.closedTimeliness === null
    ? null
    : asEnum(rec.closedTimeliness, CLOSED_TIMELINESS, "vulnerability.closedTimeliness");
  const closedAt = rec.closedAt === undefined || rec.closedAt === null
    ? null
    : asTimestamp(rec.closedAt, "vulnerability.closedAt");
  const ownerActive = rec.ownerActive === undefined || rec.ownerActive === null
    ? undefined
    : asBoolean(rec.ownerActive, "vulnerability.ownerActive");

  return {
    id,
    source: asEnum(rec.source, SOURCES, "vulnerability.source"),
    title: asString(rec.title, "vulnerability.title"),
    description: asNullableString(rec.description, "vulnerability.description"),
    affectedScopeId: asNullableString(rec.affectedScopeId, "vulnerability.affectedScopeId"),
    affectedScope: decodeScopeRef(rec.affectedScope),
    severity: asEnum(rec.severity, SEVERITIES, "vulnerability.severity"),
    sourceSeverity: rec.sourceSeverity === undefined || rec.sourceSeverity === null
      ? null
      : asEnum(rec.sourceSeverity, SEVERITIES, "vulnerability.sourceSeverity"),
    sourceSeverityAt: typeof rec.sourceSeverityAt === "string" ? rec.sourceSeverityAt : null,
    sourceUnlistedAt: typeof rec.sourceUnlistedAt === "string" ? rec.sourceUnlistedAt : null,
    severityScale: asEnum(rec.severityScale, SEVERITY_SCALES, "vulnerability.severityScale"),
    cvssScore,
    cvssVector: asNullableString(rec.cvssVector, "vulnerability.cvssVector"),
    foundAt: asDate(rec.foundAt, "vulnerability.foundAt"),
    dueDate: asDate(rec.dueDate, "vulnerability.dueDate"),
    policyDaysAtRecording: asPositiveInt(rec.policyDaysAtRecording, "vulnerability.policyDaysAtRecording"),
    ownerMemberId,
    owner: decodePerson(rec.owner, ownerMemberId, "vulnerability.owner"),
    ...(ownerActive !== undefined ? { ownerActive } : {}),
    status: asEnum(rec.status, STATUSES, "vulnerability.status"),
    timeliness: asEnum(rec.timeliness, TIMELINESS, "vulnerability.timeliness"),
    closedTimeliness,
    everClosedLate: asBoolean(rec.everClosedLate, "vulnerability.everClosedLate"),
    closedAt,
    closedByMemberId,
    closedBy: decodeNullablePerson(rec.closedBy, closedByMemberId, "vulnerability.closedBy"),
    closureEvidenceNote: asNullableString(rec.closureEvidenceNote, "vulnerability.closureEvidenceNote"),
    closureEvidenceReference: asNullableString(rec.closureEvidenceReference, "vulnerability.closureEvidenceReference"),
    closureEvidenceDocumentId: asNullableString(rec.closureEvidenceDocumentId, "vulnerability.closureEvidenceDocumentId"),
    closureEvidenceDocumentTitle: asNullableString(rec.closureEvidenceDocumentTitle, "vulnerability.closureEvidenceDocumentTitle"),
    closureScanBatchId: asNullableString(rec.closureScanBatchId, "vulnerability.closureScanBatchId"),
    references,
    cveIds: decodeCveIds(rec.cveIds),
    knownExploited: decodeKnownExploited(rec.knownExploited),
    exploitLikelihood: rec.exploitLikelihood === null ? null : decodeLikelihood(rec.exploitLikelihood),
    scannerName: asNullableString(rec.scannerName, "vulnerability.scannerName"),
    externalKey: asNullableString(rec.externalKey, "vulnerability.externalKey"),
    importBatchId: asNullableString(rec.importBatchId, "vulnerability.importBatchId"),
    acceptance: rec.acceptance === undefined || rec.acceptance === null ? null : decodeAcceptance(rec.acceptance),
    acceptanceExpired: typeof rec.acceptanceExpired === "boolean" ? rec.acceptanceExpired : false,
    falsePositiveProposal: rec.falsePositiveProposal === undefined || rec.falsePositiveProposal === null
      ? null
      : decodeFalsePositiveProposal(rec.falsePositiveProposal),
    createdAt: asTimestamp(rec.createdAt, "vulnerability.createdAt"),
    createdByMemberId,
    createdBy: decodePerson(rec.createdBy, createdByMemberId, "vulnerability.createdBy"),
    updatedAt: asTimestamp(rec.updatedAt, "vulnerability.updatedAt"),
    updatedByMemberId,
    updatedBy: decodePerson(rec.updatedBy, updatedByMemberId, "vulnerability.updatedBy"),
  };
}

function decodeSummary(value: unknown): VulnerabilitySummary {
  const rec = asRecord(value, "summary");
  return {
    total: asCount(rec.total, "summary.total"),
    open: asCount(rec.open, "summary.open"),
    inProgress: asCount(rec.inProgress, "summary.inProgress"),
    openPastDue: asCount(rec.openPastDue, "summary.openPastDue"),
    fixedOnTime: asCount(rec.fixedOnTime, "summary.fixedOnTime"),
    fixedLate: asCount(rec.fixedLate, "summary.fixedLate"),
    accepted: asCount(rec.accepted, "summary.accepted"),
    falsePositive: asCount(rec.falsePositive, "summary.falsePositive"),
    openExploited: asCount(rec.openExploited, "summary.openExploited"),
  };
}

function decodeCveIds(value: unknown): string[] {
  return Array.isArray(value) && value.every((entry) => typeof entry === "string") ? value : failDecode("vulnerability.cveIds");
}

function decodeKnownExploited(value: unknown): KnownExploited[] {
  if (!Array.isArray(value)) failDecode("vulnerability.knownExploited");
  return value.map((entry) => {
    const rec = asRecord(entry, "knownExploited");
    return { cveId: asString(rec.cveId, "knownExploited.cveId"), addedOn: asDate(rec.addedOn, "knownExploited.addedOn") };
  });
}

function decodeExploitedList(value: unknown): ExploitedList {
  const rec = asRecord(value, "exploitedList");
  return {
    releasedAt: rec.releasedAt === null ? null : asTimestamp(rec.releasedAt, "exploitedList.releasedAt"),
    isOld: asBoolean(rec.isOld, "exploitedList.isOld"),
  };
}

function decodeLikelihood(value: unknown): ExploitLikelihood {
  const rec = asRecord(value, "exploitLikelihood");
  if (typeof rec.probability !== "number" || rec.probability < 0 || rec.probability > 1) failDecode("exploitLikelihood.probability");
  return {
    cveId: asString(rec.cveId, "exploitLikelihood.cveId"),
    probability: rec.probability,
    scoredAt: asTimestamp(rec.scoredAt, "exploitLikelihood.scoredAt"),
    scoredCves: asCount(rec.scoredCves, "exploitLikelihood.scoredCves"),
  };
}

function decodeLikelihoodList(value: unknown): LikelihoodList {
  const rec = asRecord(value, "likelihoodList");
  return {
    scoredAt: rec.scoredAt === null ? null : asTimestamp(rec.scoredAt, "likelihoodList.scoredAt"),
    isOld: asBoolean(rec.isOld, "likelihoodList.isOld"),
  };
}

function decodePolicy(value: unknown): VulnerabilityPolicy {
  const rec = asRecord(value, "policy");
  const updatedByMemberId = asNullableString(rec.updatedByMemberId, "policy.updatedByMemberId");
  const updatedAt = rec.updatedAt === undefined || rec.updatedAt === null
    ? null
    : asTimestamp(rec.updatedAt, "policy.updatedAt");
  return {
    criticalDays: asPositiveInt(rec.criticalDays, "policy.criticalDays"),
    highDays: asPositiveInt(rec.highDays, "policy.highDays"),
    mediumDays: asPositiveInt(rec.mediumDays, "policy.mediumDays"),
    lowDays: asPositiveInt(rec.lowDays, "policy.lowDays"),
    defaultSeverityScale: asEnum(rec.defaultSeverityScale, SEVERITY_SCALES, "policy.defaultSeverityScale"),
    closeMissingOnCompleteScan: asBoolean(rec.closeMissingOnCompleteScan, "policy.closeMissingOnCompleteScan"),
    isDefault: asBoolean(rec.isDefault, "policy.isDefault"),
    defaultSourceCitation: asString(rec.defaultSourceCitation, "policy.defaultSourceCitation"),
    updatedAt,
    updatedByMemberId,
    updatedBy: decodeNullablePerson(rec.updatedBy, updatedByMemberId, "policy.updatedBy"),
  };
}

function decodeDetail(payload: Record<string, unknown>, access: WorkspaceAccess): VulnerabilityDetail {
  const { vulnerability, acceptances, falsePositiveProposals, history, historyNextBefore, reviewerSelections } = payload;
  if (!Array.isArray(acceptances) || !Array.isArray(falsePositiveProposals)
    || !Array.isArray(history) || !Array.isArray(reviewerSelections)) {
    failDecode("detail collections");
  }
  return {
    access,
    vulnerability: decodeVulnerability(vulnerability),
    acceptances: acceptances.map(decodeAcceptance),
    falsePositiveProposals: falsePositiveProposals.map(decodeFalsePositiveProposal),
    history: history.map(decodeHistoryEntry),
    historyNextBefore: asNullableString(historyNextBefore, "detail.historyNextBefore"),
    reviewerSelections: reviewerSelections.map(decodeReviewerSelection),
    exploitedList: decodeExploitedList(payload.exploitedList),
    likelihoodList: decodeLikelihoodList(payload.likelihoodList),
  };
}

function decodePreviewRow(value: unknown): VulnerabilityImportPreviewRow {
  const rec = asRecord(value, "importPreviewRow");
  const errors = rec.errors;
  if (!Array.isArray(errors) || !errors.every((entry) => typeof entry === "string")) {
    failDecode("importPreviewRow.errors");
  }
  return {
    rowNumber: asPositiveInt(rec.rowNumber, "importPreviewRow.rowNumber"),
    externalKey: asNullableString(rec.externalKey, "importPreviewRow.externalKey"),
    title: asNullableString(rec.title, "importPreviewRow.title"),
    severity: rec.severity === undefined || rec.severity === null
      ? null
      : asEnum(rec.severity, SEVERITIES, "importPreviewRow.severity"),
    foundAt: rec.foundAt === undefined || rec.foundAt === null ? null : asDate(rec.foundAt, "importPreviewRow.foundAt"),
    computedDueDate: rec.computedDueDate === undefined || rec.computedDueDate === null
      ? null
      : asDate(rec.computedDueDate, "importPreviewRow.computedDueDate"),
    action: asEnum(rec.action, IMPORT_ACTIONS, "importPreviewRow.action"),
    existingId: asNullableString(rec.existingId, "importPreviewRow.existingId"),
    errors,
  };
}

function decodeMissingItem(value: unknown): VulnerabilityImportMissingItem {
  const rec = asRecord(value, "importMissingItem");
  return {
    id: asString(rec.id, "importMissingItem.id"),
    externalKey: asString(rec.externalKey, "importMissingItem.externalKey"),
    title: asString(rec.title, "importMissingItem.title"),
    severity: asEnum(rec.severity, SEVERITIES, "importMissingItem.severity"),
    status: asEnum(rec.status, EDITABLE_STATUSES, "importMissingItem.status"),
    dueDate: asDate(rec.dueDate, "importMissingItem.dueDate"),
    willCloseAsFixed: asBoolean(rec.willCloseAsFixed, "importMissingItem.willCloseAsFixed"),
  };
}

function requireMatchingScope(
  payload: unknown,
  access: WorkspaceAccess,
  allowedRoles: readonly WorkspaceAccess["role"][],
): asserts payload is Record<string, unknown> {
  if (!allowedRoles.includes(access.role)) throw new ControlScopeError();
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
    throw new ControlScopeError();
  }
}

async function requestJson(path: string, options: RequestInit): Promise<{ payload: unknown; status: number }> {
  const response = await fetch(path, {
    ...options,
    cache: "no-store",
    signal: withRequestTimeout(options.signal ?? undefined),
  });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const code = errorCodeFromPayload(payload);
    const message = isRecord(payload) && typeof payload.message === "string" ? payload.message : undefined;
    throw new VulnerabilityApiError(response.status, code, message, payload);
  }
  return { payload, status: response.status };
}

function postJson(path: string, body: Record<string, unknown>, signal?: AbortSignal) {
  return requestJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
}

function assertWriteStatus(status: number): 200 | 201 {
  if (status !== 200 && status !== 201) failDecode(`unexpected write status ${status}`);
  return status;
}

export function buildVulnerabilityListQuery(filters: VulnerabilityListFilters): URLSearchParams {
  const params = new URLSearchParams();
  if (filters.q?.trim()) params.set("q", filters.q.trim());
  if (filters.status) params.set("status", filters.status);
  if (filters.severity) params.set("severity", filters.severity);
  if (filters.source) params.set("source", filters.source);
  if (filters.timeliness) params.set("timeliness", filters.timeliness);
  if (filters.exploited !== undefined) params.set("exploited", String(filters.exploited));
  if (filters.scopeId) params.set("scopeId", filters.scopeId);
  if (filters.ownerMemberId) params.set("ownerMemberId", filters.ownerMemberId);
  if (filters.foundFrom) params.set("foundFrom", filters.foundFrom);
  if (filters.foundTo) params.set("foundTo", filters.foundTo);
  if (filters.sort) params.set("sort", filters.sort);
  if (filters.page && filters.page > 1) params.set("page", String(filters.page));
  return params;
}

/** 1. List vulnerabilities (operator with program_management or reviewer with engagement selections). */
export async function listVulnerabilities(
  access: WorkspaceAccess,
  filters: VulnerabilityListFilters,
  signal: AbortSignal,
): Promise<VulnerabilityListPage> {
  const params = buildVulnerabilityListQuery(filters);
  const path = params.size > 0 ? `${BASE_PATH}?${params}` : BASE_PATH;
  const { payload, status } = await requestJson(path, { signal });
  if (status !== 200) failDecode("list status");
  requireMatchingScope(payload, access, ["operator", "reviewer"]);
  const rawList = payload.vulnerabilities;
  const nextBefore = payload.nextBefore;
  if (!Array.isArray(rawList) || rawList.length > VULNERABILITY_PAGE_SIZE) failDecode("vulnerabilities array");
  const vulnerabilities = rawList.map(decodeVulnerability);
  if (nextBefore !== null && (!isProgramRecordId(nextBefore) || nextBefore !== vulnerabilities.at(-1)?.id)) {
    failDecode("nextBefore");
  }
  // A payload without the field reads whether more follow from the cursor.
  const hasMore = payload.hasMore === undefined ? nextBefore !== null : payload.hasMore;
  if (typeof hasMore !== "boolean") failDecode("hasMore");
  return {
    access,
    vulnerabilities,
    nextBefore,
    hasMore,
    summary: decodeSummary(payload.summary),
    exploitedList: decodeExploitedList(payload.exploitedList),
    likelihoodList: decodeLikelihoodList(payload.likelihoodList),
  };
}

/** 2. Create vulnerability (operator). */
export async function createVulnerability(
  access: WorkspaceAccess,
  input: CreateVulnerabilityInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityWriteResult> {
  const { payload, status } = await postJson(
    BASE_PATH,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), access, vulnerability: decodeVulnerability(payload.vulnerability) };
}

/** 3. Get vulnerability detail with acceptances, false positive proposals, history, and reviewer selections. */
export async function getVulnerability(
  access: WorkspaceAccess,
  id: string,
  signal: AbortSignal,
): Promise<VulnerabilityDetail> {
  const { payload, status } = await requestJson(`${BASE_PATH}/${encodeURIComponent(id)}`, { signal });
  if (status !== 200) failDecode("detail status");
  requireMatchingScope(payload, access, ["operator", "reviewer"]);
  return decodeDetail(payload, access);
}

/** 3b. Read older vulnerability history entries using the cursor from detail or the previous page. */
export async function listVulnerabilityHistory(
  access: WorkspaceAccess,
  id: string,
  before: string,
  signal: AbortSignal,
): Promise<VulnerabilityHistoryPage> {
  const params = new URLSearchParams({ before });
  const { payload, status } = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/history?${params}`,
    { signal },
  );
  if (status !== 200) failDecode("history status");
  requireMatchingScope(payload, access, ["operator", "reviewer"]);
  const rawHistory = payload.history;
  if (!Array.isArray(rawHistory) || rawHistory.length > VULNERABILITY_PAGE_SIZE) {
    failDecode("history array");
  }
  return {
    access,
    history: rawHistory.map(decodeHistoryEntry),
    nextBefore: asNullableString(payload.nextBefore, "history.nextBefore"),
  };
}

/** 4. Update the editable fields of `read`, the version the change was made on; foundAt, severity and dueDate stay. */
export async function updateVulnerability(
  access: WorkspaceAccess,
  read: Pick<Vulnerability, "id" | "updatedAt">,
  input: UpdateVulnerabilityInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityWriteResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(read.id)}`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, expectedUpdatedAt: read.updatedAt, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), access, vulnerability: decodeVulnerability(payload.vulnerability) };
}

/** Change only a vulnerability's owner (operator) without resending other editable fields. */
export async function changeVulnerabilityOwner(
  access: WorkspaceAccess,
  id: string,
  ownerMemberId: string,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityWriteResult> {
  const body: components["schemas"]["ChangeVulnerabilityOwner"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ownerMemberId,
  };
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/owner`,
    body,
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), access, vulnerability: decodeVulnerability(payload.vulnerability) };
}

const BATCH_SKIP_REASONS = new Set<VulnerabilityBatchSkipReason>(["unchanged", "closed"]);

/**
 * Reads a bulk answer against the IDs that were sent: every changed or skipped vulnerability is one of them,
 * and none is named twice.
 */
function decodeBulkOutcome(
  payload: Record<string, unknown>,
  sentIds: readonly string[],
): { updated: Vulnerability[]; skipped: SkippedVulnerability[] } {
  const updatedList: unknown = payload.updated;
  const skippedList: unknown = payload.skipped;
  if (!Array.isArray(updatedList) || !Array.isArray(skippedList)) failDecode("bulk change lists");
  const known = new Set(sentIds);
  const seen = new Set<string>();
  const name = (id: unknown, context: string): string => {
    if (typeof id !== "string" || !known.has(id) || seen.has(id)) failDecode(context);
    seen.add(id);
    return id;
  };
  const updated = updatedList.map((item: unknown) => {
    const vulnerability = decodeVulnerability(item);
    name(vulnerability.id, "bulk changed vulnerability");
    return vulnerability;
  });
  const skipped = skippedList.map((item: unknown): SkippedVulnerability => {
    const record = asRecord(item, "bulk skipped vulnerability");
    const reason = record.reason;
    if (!BATCH_SKIP_REASONS.has(reason as VulnerabilityBatchSkipReason)) failDecode("bulk skip reason");
    return { id: name(record.id, "bulk skipped vulnerability"), reason: reason as VulnerabilityBatchSkipReason };
  });
  return { updated, skipped };
}

/** Moves up to one page of vulnerabilities to one owner in one transaction; closed ones and ones already theirs are skipped. */
export async function reassignVulnerabilityOwners(
  access: WorkspaceAccess,
  ids: readonly string[],
  ownerMemberId: string,
  requestId: string,
  signal?: AbortSignal,
): Promise<BulkVulnerabilityResult> {
  const body: components["schemas"]["BulkReassignVulnerabilityOwner"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    vulnerabilityIds: [...ids],
    ownerMemberId,
  };
  const { payload, status } = await postJson(`${BASE_PATH}/reassign-owner`, body, signal);
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), access, ...decodeBulkOutcome(payload, ids) };
}

/** Moves up to one page of vulnerabilities to open or in progress in one transaction; closed ones and ones already there are skipped. */
export async function changeVulnerabilityStatuses(
  access: WorkspaceAccess,
  ids: readonly string[],
  status: VulnerabilityEditableStatus,
  requestId: string,
  signal?: AbortSignal,
): Promise<BulkVulnerabilityResult> {
  const body: components["schemas"]["BulkChangeVulnerabilityStatus"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    vulnerabilityIds: [...ids],
    status,
  };
  const { payload, status: httpStatus } = await postJson(`${BASE_PATH}/change-status`, body, signal);
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(httpStatus), access, ...decodeBulkOutcome(payload, ids) };
}

/** 5. Mark vulnerability fixed with closure evidence. */
export async function fixVulnerability(
  access: WorkspaceAccess,
  id: string,
  input: FixVulnerabilityInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityWriteResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/fix`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), access, vulnerability: decodeVulnerability(payload.vulnerability) };
}

/** 6. Reopen a closed vulnerability with a recorded reason (keeps dueDate and permanent everClosedLate). */
export async function reopenVulnerability(
  access: WorkspaceAccess,
  id: string,
  input: ReopenVulnerabilityInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityWriteResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/reopen`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), access, vulnerability: decodeVulnerability(payload.vulnerability) };
}

/** 7. Propose vulnerability acceptance with reason and future expiry date. */
export async function proposeVulnerabilityAcceptance(
  access: WorkspaceAccess,
  id: string,
  input: ProposeAcceptanceInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityDetailWriteResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/acceptances`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), detail: decodeDetail(payload, access) };
}

/** 8. Approve or reject an acceptance proposal (dual control: decider != proposer). */
export async function decideVulnerabilityAcceptance(
  access: WorkspaceAccess,
  id: string,
  acceptanceId: string,
  input: DecideAcceptanceInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityDetailWriteResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/acceptances/${encodeURIComponent(acceptanceId)}/decision`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), detail: decodeDetail(payload, access) };
}

/** 9. Propose false positive with reason. */
export async function proposeVulnerabilityFalsePositive(
  access: WorkspaceAccess,
  id: string,
  input: ProposeFalsePositiveInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityDetailWriteResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/false-positive`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), detail: decodeDetail(payload, access) };
}

/** 10. Confirm or reject a false positive proposal (dual control: second person required). */
export async function decideVulnerabilityFalsePositive(
  access: WorkspaceAccess,
  id: string,
  proposalId: string,
  input: DecideFalsePositiveInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityDetailWriteResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/false-positive/${encodeURIComponent(proposalId)}/decision`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), detail: decodeDetail(payload, access) };
}

/** 11. Select a vulnerability for reviewer visibility within an audit engagement. */
export async function selectVulnerabilityForReviewer(
  access: WorkspaceAccess,
  id: string,
  engagementId: string,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityDetailWriteResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/reviewer-selections`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, engagementId },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  return { status: assertWriteStatus(status), detail: decodeDetail(payload, access) };
}

/** 12. Remove a vulnerability from reviewer visibility for an audit engagement (no request body). */
export async function unselectVulnerabilityForReviewer(
  access: WorkspaceAccess,
  id: string,
  engagementId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityDetail> {
  const { payload, status } = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(id)}/reviewer-selections/${encodeURIComponent(engagementId)}`,
    { method: "DELETE", signal },
  );
  if (status !== 200) failDecode("unselect reviewer status");
  requireMatchingScope(payload, access, ["operator"]);
  return decodeDetail(payload, access);
}

/** 13a. Read workspace vulnerability deadline policy (operator). */
export async function getVulnerabilityPolicy(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<VulnerabilityPolicyResponse> {
  const { payload, status } = await requestJson(`${BASE_PATH}/policy`, { signal });
  if (status !== 200) failDecode("policy status");
  requireMatchingScope(payload, access, ["operator"]);
  return { access, policy: decodePolicy(payload.policy) };
}

/** 13b. Update workspace vulnerability deadline policy (does not move existing due dates). */
export async function updateVulnerabilityPolicy(
  access: WorkspaceAccess,
  input: UpdateVulnerabilityPolicyInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityPolicyResponse> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/policy`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  if (status !== 200) failDecode("update policy status");
  requireMatchingScope(payload, access, ["operator"]);
  return { access, policy: decodePolicy(payload.policy) };
}

/** 14. Dry-run preview of a scanner or penetration-test CSV import. */
export async function previewVulnerabilityImport(
  access: WorkspaceAccess,
  input: VulnerabilityImportPreviewInput,
  signal?: AbortSignal,
): Promise<VulnerabilityImportPreview> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/import/preview`,
    { workspaceId: access.workspaceId, memberId: access.memberId, ...input },
    signal,
  );
  if (status !== 200) failDecode("import preview status");
  requireMatchingScope(payload, access, ["operator"]);
  const summaryRec = asRecord(payload.summary, "importPreview.summary");
  if (!Array.isArray(payload.rows) || !Array.isArray(payload.missingFromScan)) {
    failDecode("importPreview collections");
  }
  return {
    access,
    source: asEnum(payload.source, IMPORT_SOURCES, "importPreview.source"),
    scannerName: asString(payload.scannerName, "importPreview.scannerName"),
    scanComplete: asBoolean(payload.scanComplete, "importPreview.scanComplete"),
    closeMissingPolicyEnabled: asBoolean(payload.closeMissingPolicyEnabled, "importPreview.closeMissingPolicyEnabled"),
    canApply: asBoolean(payload.canApply, "importPreview.canApply"),
    summary: {
      totalRows: asCount(summaryRec.totalRows, "importPreview.summary.totalRows"),
      validRows: asCount(summaryRec.validRows, "importPreview.summary.validRows"),
      newCount: asCount(summaryRec.newCount, "importPreview.summary.newCount"),
      updatedCount: asCount(summaryRec.updatedCount, "importPreview.summary.updatedCount"),
      unchangedCount: asCount(summaryRec.unchangedCount, "importPreview.summary.unchangedCount"),
      errorCount: asCount(summaryRec.errorCount, "importPreview.summary.errorCount"),
      missingFromScanCount: asCount(summaryRec.missingFromScanCount, "importPreview.summary.missingFromScanCount"),
      willCloseCount: asCount(summaryRec.willCloseCount, "importPreview.summary.willCloseCount"),
    },
    rows: payload.rows.map(decodePreviewRow),
    missingFromScan: payload.missingFromScan.map(decodeMissingItem),
  };
}

/** 15. Apply a scanner or penetration-test CSV import idempotently. */
export async function applyVulnerabilityImport(
  access: WorkspaceAccess,
  input: VulnerabilityImportPreviewInput,
  requestId: string,
  signal?: AbortSignal,
): Promise<VulnerabilityImportApplyResult> {
  const { payload, status } = await postJson(
    `${BASE_PATH}/import/apply`,
    { workspaceId: access.workspaceId, memberId: access.memberId, requestId, ...input },
    signal,
  );
  requireMatchingScope(payload, access, ["operator"]);
  const summaryRec = asRecord(payload.summary, "importApply.summary");
  return {
    status: assertWriteStatus(status),
    access,
    batchId: asString(payload.batchId, "importApply.batchId"),
    source: asEnum(payload.source, IMPORT_SOURCES, "importApply.source"),
    scannerName: asString(payload.scannerName, "importApply.scannerName"),
    scanComplete: asBoolean(payload.scanComplete, "importApply.scanComplete"),
    closeMissingApplied: asBoolean(payload.closeMissingApplied, "importApply.closeMissingApplied"),
    summary: {
      createdCount: asCount(summaryRec.createdCount, "importApply.summary.createdCount"),
      updatedCount: asCount(summaryRec.updatedCount, "importApply.summary.updatedCount"),
      unchangedCount: asCount(summaryRec.unchangedCount, "importApply.summary.unchangedCount"),
      closedAsFixedCount: asCount(summaryRec.closedAsFixedCount, "importApply.summary.closedAsFixedCount"),
    },
    importedAt: asTimestamp(payload.importedAt, "importApply.importedAt"),
  };
}
