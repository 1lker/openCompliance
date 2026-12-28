import {
  decodeWorkspaceAccess,
  isCheckStatus,
  type WorkspaceAccess,
} from "../api";
import { isControlDate } from "../controls/transport";
import type { components } from "../generated/schema";
import { optionalPersonOf, personOf } from "../people/personRecord";
import { isProgramRecordId } from "../program-scope/transport";
import { sameAccess } from "../shared/access";
import { ApiError, errorCodeFromPayload, readErrorPayload } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isOneOf,
  isOptionalString,
  isPositiveSafeInteger,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";

export type Iso27001IsmsReadinessResponse = components["schemas"]["Iso27001IsmsReadinessResponse"];
export type Iso27001ReadinessMetrics = components["schemas"]["Iso27001ReadinessMetrics"];
export type ReadinessFigure = components["schemas"]["ReadinessFigure"];
export type RequirementSubsetSummary = components["schemas"]["RequirementSubsetSummary"];
export type RequirementReadiness = components["schemas"]["RequirementReadiness"];
export type Iso27001SoaSummary = components["schemas"]["Iso27001SoaSummary"];
export type Iso27001SoaHeader = components["schemas"]["Iso27001SoaHeader"];
export type Iso27001SoaPage = components["schemas"]["Iso27001SoaPage"];
export type Iso27001SoaDetail = components["schemas"]["Iso27001SoaDetail"];
export type Iso27001SoaEntry = components["schemas"]["Iso27001SoaEntry"];
export type Iso27001SoaEntryPatch = components["schemas"]["Iso27001SoaEntryPatch"];
export type Iso27001SoaStatus = components["schemas"]["Iso27001SoaStatus"];
export type ImplementationStatus = components["schemas"]["ImplementationStatus"];
export type SoaLinkedControl = components["schemas"]["SoaLinkedControl"];
export type SuggestedExclusion = components["schemas"]["SuggestedExclusion"];
export type Iso27001RiskSummary = components["schemas"]["Iso27001RiskSummary"];
export type RiskAssessmentMethod = components["schemas"]["RiskAssessmentMethod"];
export type RiskAssessmentMethodResponse = components["schemas"]["RiskAssessmentMethodResponse"];
export type RiskScaleCriteria = components["schemas"]["RiskScaleCriteria"];
export type RiskAssessmentSnapshotHeader = components["schemas"]["RiskAssessmentSnapshotHeader"];
export type RiskAssessmentSnapshot = components["schemas"]["RiskAssessmentSnapshot"];
export type RiskAssessmentSnapshotPage = components["schemas"]["RiskAssessmentSnapshotPage"];
export type RiskAssessmentSnapshotResponse = components["schemas"]["RiskAssessmentSnapshotResponse"];
export type FrozenRiskEntry = components["schemas"]["FrozenRiskEntry"];
export type FrozenTreatmentItem = components["schemas"]["FrozenTreatmentItem"];
export type FrozenLinkedControl = components["schemas"]["FrozenLinkedControl"];
export type FrozenScopeEntry = components["schemas"]["FrozenScopeEntry"];
export type FrozenRiskOwnerAcceptance = components["schemas"]["FrozenRiskOwnerAcceptance"];
export type RiskLevel = components["schemas"]["RiskLevel"];
export type RiskTreatment = components["schemas"]["RiskTreatment"];
export type RiskTreatmentStrategy = components["schemas"]["RiskTreatmentStrategy"];
export type RiskTreatmentItemStatus = components["schemas"]["RiskTreatmentItemStatus"];
export type RiskAcceptance = components["schemas"]["RiskAcceptance"];
export type RiskAcceptanceDecision = components["schemas"]["RiskAcceptanceDecision"];
export type RiskAcceptanceWithdrawal = components["schemas"]["RiskAcceptanceWithdrawal"];
export type RiskAcceptanceReason = components["schemas"]["RiskAcceptanceReason"];
export type RiskAcceptanceState = components["schemas"]["RiskAcceptanceState"];
export type IsmsClauseStatus = components["schemas"]["IsmsClauseStatus"];
export type ClauseMetric = components["schemas"]["ClauseMetric"];
export type ClauseRegisterLink = components["schemas"]["ClauseRegisterLink"];
export type TraceabilityRow = components["schemas"]["TraceabilityRow"];
export type TraceControlNode = components["schemas"]["TraceControlNode"];
export type TraceAnnexACode = components["schemas"]["TraceAnnexACode"];
export type TracePolicyVersion = components["schemas"]["TracePolicyVersion"];
export type TraceEvidenceItem = components["schemas"]["TraceEvidenceItem"];
export type TraceCheckEvidence = components["schemas"]["TraceCheckEvidence"];
export type TraceDocumentEvidence = components["schemas"]["TraceDocumentEvidence"];
export type TraceManualEvidence = components["schemas"]["TraceManualEvidence"];
export type TraceTreatmentItem = components["schemas"]["TraceTreatmentItem"];
export type EvidenceItemState = components["schemas"]["EvidenceItemState"];
export type IsmsGap = components["schemas"]["IsmsGap"];
export type IsmsGapKind = components["schemas"]["IsmsGapKind"];
export type IsmsGapReason = components["schemas"]["IsmsGapReason"];
export type IsmsGapSeverity = components["schemas"]["IsmsGapSeverity"];
export type IsmsReviewerDisposition = components["schemas"]["IsmsReviewerDisposition"];
export type IsmsReviewerTargetKind = components["schemas"]["IsmsReviewerTargetKind"];
export type RecordedDisposition = components["schemas"]["RecordedDisposition"];
export type IsmsObjective = components["schemas"]["IsmsObjective"];
export type IsmsObjectiveStatus = components["schemas"]["IsmsObjectiveStatus"];
export type IsmsObjectivePage = components["schemas"]["IsmsObjectivePage"];
export type IsmsObjectiveResponse = components["schemas"]["IsmsObjectiveResponse"];
export type PersonRef = components["schemas"]["PersonRef"];

type CreateIso27001SoaDraftBody = components["schemas"]["CreateIso27001SoaDraft"];
type SeedIso27001SoaFromAdoptedBody = components["schemas"]["SeedIso27001SoaFromAdopted"];
type UpdateIso27001SoaDraftBody = components["schemas"]["UpdateIso27001SoaDraft"];
type ApproveIso27001SoaBody = components["schemas"]["ApproveIso27001Soa"];
type ExportIso27001SoaRequestBody = components["schemas"]["ExportIso27001SoaRequest"];
type UpsertRiskAssessmentMethodBody = components["schemas"]["UpsertRiskAssessmentMethod"];
type CreateRiskAssessmentSnapshotBody = components["schemas"]["CreateRiskAssessmentSnapshot"];
export type Iso27001SoaFormat = components["schemas"]["Iso27001SoaExportFormat"];
export type RiskSnapshotFormat = components["schemas"]["RiskSnapshotExportFormat"];
type ExportRiskSnapshotRequestBody = components["schemas"]["ExportRiskSnapshotRequest"];
type CreateIsmsObjectiveBody = components["schemas"]["CreateIsmsObjective"];
type UpdateIsmsObjectiveBody = components["schemas"]["UpdateIsmsObjective"];

export class Iso27001ScopeError extends Error {
  constructor(message = "Invalid ISO 27001 ISMS response") {
    super(message);
    this.name = "Iso27001ScopeError";
  }
}

/** Extracts offending Annex A codes returned by `400 iso27001_soa_justification_required`. */
export function annexACodesFromError(error: unknown): string[] {
  if (!(error instanceof ApiError) || !isRecord(error.payload) || !Array.isArray(error.payload.annexACodes)) {
    return [];
  }
  return error.payload.annexACodes.filter((entry): entry is string => typeof entry === "string");
}

/**
 * Thrown on HTTP 403 `independent_approver_required` during SoA approval.
 * Intentionally does NOT extend `ApiError` so `useQuerySessionScope` does not interpret a
 * self-approval guardrail as a workspace/role refusal.
 */
export class IndependentApproverRequiredError extends Error {
  readonly code = "independent_approver_required" as const;

  constructor() {
    super("independent_approver_required");
    this.name = "IndependentApproverRequiredError";
  }
}

export type DownloadedExport = {
  blob: Blob;
  filename: string;
  digest: string | null;
};

const READINESS_PATH = "/api/iso-27001/readiness";
const SOA_PATH = "/api/iso-27001/soa-versions";
const OBJECTIVES_PATH = "/api/iso-27001/objectives";
const RISK_METHOD_PATH = "/api/program/risks/method";
const RISK_SNAPSHOTS_PATH = "/api/program/risks/snapshots";

const REQUIREMENT_READINESS: ReadonlySet<RequirementReadiness> = new Set([
  "met", "due_soon", "not_met", "not_applicable",
]);
const SOA_STATUSES: ReadonlySet<Iso27001SoaStatus> = new Set(["draft", "approved"]);
const IMPLEMENTATION_STATUSES: ReadonlySet<ImplementationStatus> = new Set([
  "not_implemented", "in_progress", "implemented",
]);
const RISK_LEVELS: ReadonlySet<RiskLevel> = new Set(["low", "medium", "high"]);
const RISK_STRATEGIES: ReadonlySet<RiskTreatmentStrategy> = new Set([
  "mitigate", "accept", "avoid", "transfer",
]);
const TREATMENT_ITEM_STATUSES: ReadonlySet<RiskTreatmentItemStatus> = new Set([
  "open", "in_progress", "completed",
]);
const EVIDENCE_ITEM_STATES: ReadonlySet<EvidenceItemState> = new Set([
  "missing", "current", "due_soon", "stale", "not_applicable",
]);
const GAP_KINDS: ReadonlySet<IsmsGapKind> = new Set([
  "annex_a_unlinked",
  "annex_a_evidence_not_defined",
  "annex_a_evidence_missing_or_stale",
  "annex_a_check_failed",
  "required_policy_not_in_force",
  "risk_no_treatment",
  "risk_accepted_unapproved",
  "treatment_item_overdue",
]);
const GAP_REASONS: ReadonlySet<IsmsGapReason> = new Set([
  "no_control_mapped",
  "evidence_item_missing",
  "evidence_item_stale",
  "evidence_not_defined",
  "evidence_never_provided",
  "evidence_stale",
  "evidence_not_collected",
  "check_failed",
  "check_insufficient_evidence",
  "check_not_reported",
  "control_not_adopted",
  "no_policy_linked",
  "policy_not_in_force",
  "no_treatment",
  "acceptance_not_proposed",
  "acceptance_pending",
  "acceptance_rejected",
  "acceptance_withdrawn",
  "acceptance_lapsed",
  "acceptance_superseded",
  "acceptance_review_due",
  "treatment_item_overdue",
] as const);

const GAP_SEVERITIES: ReadonlySet<IsmsGapSeverity> = new Set(["high", "medium"]);
const RECORDED_DISPOSITIONS: ReadonlySet<RecordedDisposition> = new Set([
  "accepted", "follow_up_requested", "exception_noted",
]);
const REVIEWER_TARGET_KINDS: ReadonlySet<IsmsReviewerTargetKind> = new Set([
  "iso27001_soa", "risk_snapshot",
]);
const OBJECTIVE_STATUSES: ReadonlySet<IsmsObjectiveStatus> = new Set([
  "active", "met", "retired",
]);
const SCOPE_KINDS: ReadonlySet<FrozenScopeEntry["kind"]> = new Set([
  "system", "entity", "environment",
]);
const ACCEPTANCE_STATES: ReadonlySet<RiskAcceptanceState> = new Set([
  "pending", "approved", "review_due", "rejected", "withdrawn", "lapsed", "superseded",
]);
const ACCEPTANCE_REASONS: ReadonlySet<RiskAcceptanceReason> = new Set([
  "RESIDUAL_RISK_WITHIN_APPETITE",
  "PROPORTIONALITY_COST_VS_IMPACT",
  "SHARED_CLOUD_PLATFORM_LIMITATION",
  "INSURED_OR_CONTRACTUALLY_CAPPED",
]);
const ACCEPTANCE_DECISIONS: ReadonlySet<RiskAcceptanceDecision["decision"]> = new Set([
  "approved", "rejected",
]);

function asString(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Iso27001ScopeError(`Invalid ${field}`);
  return value;
}

function asNonEmptyString(value: unknown, field: string): string {
  if (!isNonEmptyString(value)) throw new Iso27001ScopeError(`Invalid ${field}`);
  return value;
}

function decodeNullableString(value: unknown, field: string): string | null {
  if (!isNullableString(value)) throw new Iso27001ScopeError(`Invalid ${field}`);
  return value;
}

function decodeOptionalString(value: unknown, field: string): string | null {
  if (!isOptionalString(value)) throw new Iso27001ScopeError(`Invalid ${field}`);
  return value ?? null;
}

function asBool(value: unknown, field: string): boolean {
  if (typeof value !== "boolean") throw new Iso27001ScopeError(`Invalid ${field}`);
  return value;
}

function asCount(value: unknown, field: string): number {
  if (!isNonNegativeSafeInteger(value)) throw new Iso27001ScopeError(`Invalid ${field}`);
  return value;
}

function decodePersonRequired(value: unknown, memberId?: string): PersonRef {
  if (!isRecord(value) || !isNonEmptyString(value.id) || typeof value.displayName !== "string") {
    throw new Iso27001ScopeError("Invalid person record");
  }
  const checked = personOf(value, memberId ?? value.id);
  if (!checked) throw new Iso27001ScopeError("Person record mismatch");
  return checked;
}

function decodePersonNullable(value: unknown, memberId?: string | null): PersonRef | null {
  if (memberId !== undefined) {
    const checked = optionalPersonOf(value, memberId);
    if (checked === undefined) throw new Iso27001ScopeError("Person record mismatch");
    return checked;
  }
  if (value === null || value === undefined) return null;
  return decodePersonRequired(value);
}

function verifyScope(body: unknown, access: WorkspaceAccess): { record: Record<string, unknown>; access: WorkspaceAccess } {
  if (!isRecord(body)) throw new Iso27001ScopeError();
  let responseAccess: WorkspaceAccess;
  try {
    responseAccess = decodeWorkspaceAccess(body.access);
  } catch {
    throw new Iso27001ScopeError("Invalid response access");
  }
  if (!sameAccess(access, responseAccess)) {
    throw new Iso27001ScopeError("Response workspace scope mismatch");
  }
  return { record: body, access: responseAccess };
}

async function parseErrorResponse(response: Response): Promise<ApiError | IndependentApproverRequiredError> {
  const payload = await readErrorPayload(response);
  const code = errorCodeFromPayload(payload);
  if (response.status === 403 && code === "independent_approver_required") {
    return new IndependentApproverRequiredError();
  }
  return new ApiError(response.status, code, payload);
}

export async function requestScopedJson(
  path: string,
  access: WorkspaceAccess,
  init: RequestInit,
  signal: AbortSignal,
): Promise<{ record: Record<string, unknown>; access: WorkspaceAccess }> {
  const response = await fetch(path, {
    ...init,
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  signal.throwIfAborted();
  if (!response.ok) throw await parseErrorResponse(response);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new Iso27001ScopeError("Unparseable JSON response");
  }
  signal.throwIfAborted();
  return verifyScope(body, access);
}

function decodeReadinessFigure(value: unknown): ReadinessFigure {
  if (!isRecord(value)) throw new Iso27001ScopeError("Invalid readiness figure");
  const percent = value.percent === null
    ? null
    : isNonNegativeSafeInteger(value.percent)
      ? value.percent
      : null;
  if (value.percent !== null && percent === null) throw new Iso27001ScopeError("Invalid readiness percent");
  return {
    met: asCount(value.met, "figure.met"),
    applicable: asCount(value.applicable, "figure.applicable"),
    percent,
    dueSoon: asCount(value.dueSoon, "figure.dueSoon"),
    notMet: asCount(value.notMet, "figure.notMet"),
    notApplicable: asCount(value.notApplicable, "figure.notApplicable"),
  };
}

function decodeSubsetSummary(value: unknown): RequirementSubsetSummary {
  if (!isRecord(value)) throw new Iso27001ScopeError("Invalid subset summary");
  return {
    total: asCount(value.total, "subset.total"),
    met: asCount(value.met, "subset.met"),
    dueSoon: asCount(value.dueSoon, "subset.dueSoon"),
    notMet: asCount(value.notMet, "subset.notMet"),
    notApplicable: asCount(value.notApplicable, "subset.notApplicable"),
  };
}

function decodeReadinessMetrics(value: unknown): Iso27001ReadinessMetrics | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || !isTimestamp(value.asOf) || !isControlDate(value.judgedOn)) {
    throw new Iso27001ScopeError("Invalid readiness metrics");
  }
  return {
    asOf: value.asOf,
    judgedOn: value.judgedOn,
    figure: decodeReadinessFigure(value.figure),
    evidenceNotDefinedCount: asCount(value.evidenceNotDefinedCount, "evidenceNotDefinedCount"),
    clausesSummary: decodeSubsetSummary(value.clausesSummary),
    annexASummary: decodeSubsetSummary(value.annexASummary),
  };
}

export function decodeSoaHeader(value: unknown): Iso27001SoaHeader {
  if (
    !isRecord(value)
    || !isProgramRecordId(value.id)
    || !isPositiveSafeInteger(value.versionNumber)
    || !isOneOf(SOA_STATUSES, value.status)
    || !isPositiveSafeInteger(value.revision)
    || !isTimestamp(value.createdAt)
    || !isTimestamp(value.updatedAt)
  ) {
    throw new Iso27001ScopeError("Invalid SoA version header");
  }
  const createdByMemberId = asNonEmptyString(value.createdByMemberId, "createdByMemberId");
  const updatedByMemberId = asNonEmptyString(value.updatedByMemberId, "updatedByMemberId");
  const approvedByMemberId = decodeNullableString(value.approvedByMemberId, "approvedByMemberId");
  if (approvedByMemberId !== null && !isNonEmptyString(approvedByMemberId)) {
    throw new Iso27001ScopeError("Invalid approvedByMemberId");
  }
  const approvedAt = decodeNullableString(value.approvedAt, "approvedAt");
  if (approvedAt !== null && !isTimestamp(approvedAt)) {
    throw new Iso27001ScopeError("Invalid approvedAt");
  }
  return {
    id: value.id,
    versionNumber: value.versionNumber,
    status: value.status,
    title: asNonEmptyString(value.title, "title"),
    edition: asNonEmptyString(value.edition, "edition"),
    revision: value.revision,
    applicableCount: asCount(value.applicableCount, "applicableCount"),
    excludedCount: asCount(value.excludedCount, "excludedCount"),
    missingJustificationCount: asCount(value.missingJustificationCount, "missingJustificationCount"),
    implementedCount: asCount(value.implementedCount, "implementedCount"),
    inProgressCount: asCount(value.inProgressCount, "inProgressCount"),
    notImplementedCount: asCount(value.notImplementedCount, "notImplementedCount"),
    unlinkedApplicableCount: asCount(value.unlinkedApplicableCount, "unlinkedApplicableCount"),
    createdAt: value.createdAt,
    createdByMemberId,
    createdBy: decodePersonRequired(value.createdBy, createdByMemberId),
    updatedAt: value.updatedAt,
    updatedByMemberId,
    updatedBy: decodePersonRequired(value.updatedBy, updatedByMemberId),
    approvedAt,
    approvedByMemberId,
    approvedBy: decodePersonNullable(value.approvedBy, approvedByMemberId),
    singleOperator: asBool(value.singleOperator, "singleOperator"),
    approvalNote: decodeNullableString(value.approvalNote, "approvalNote"),
    contentDigest: decodeNullableString(value.contentDigest, "contentDigest"),
    seededFromAdopted: asBool(value.seededFromAdopted, "seededFromAdopted"),
  };
}

function decodeSoaLinkedControl(value: unknown): SoaLinkedControl {
  if (!isRecord(value) || !isProgramRecordId(value.controlId) || !isPositiveSafeInteger(value.controlRevision)) {
    throw new Iso27001ScopeError("Invalid SoA linked control");
  }
  const evidenceDefined = value.evidenceDefined;
  if (evidenceDefined !== undefined && evidenceDefined !== null && typeof evidenceDefined !== "boolean") {
    throw new Iso27001ScopeError("Invalid SoA linked control evidenceDefined");
  }
  const readinessState = value.readinessState;
  if (!isOptionalString(readinessState)) {
    throw new Iso27001ScopeError("Invalid SoA linked control readinessState");
  }
  return {
    controlId: value.controlId,
    controlRevision: value.controlRevision,
    controlTitle: asNonEmptyString(value.controlTitle, "controlTitle"),
    ...(evidenceDefined !== undefined ? { evidenceDefined } : {}),
    ...(readinessState !== undefined ? { readinessState } : {}),
  };
}

function decodeSuggestedExclusion(value: unknown): SuggestedExclusion | null {
  if (value === null || value === undefined) return null;
  if (
    !isRecord(value)
    || !isNonEmptyString(value.starterControlId)
    || !isNonEmptyString(value.starterControlTitle)
  ) {
    throw new Iso27001ScopeError("Invalid suggestedExclusion");
  }
  return {
    starterControlId: value.starterControlId,
    starterControlTitle: value.starterControlTitle,
  };
}

export function decodeSoaEntry(value: unknown): Iso27001SoaEntry {
  if (!isRecord(value) || !isPositiveSafeInteger(value.position) || !Array.isArray(value.linkedControls)) {
    throw new Iso27001ScopeError("Invalid SoA entry");
  }
  const rawImpl = value.implementationStatus;
  let implementationStatus: ImplementationStatus | null = null;
  if (rawImpl !== null && rawImpl !== undefined) {
    if (!isOneOf(IMPLEMENTATION_STATUSES, rawImpl)) {
      throw new Iso27001ScopeError("Invalid implementationStatus");
    }
    implementationStatus = rawImpl;
  }
  return {
    annexACode: asNonEmptyString(value.annexACode, "annexACode"),
    annexATitle: asNonEmptyString(value.annexATitle, "annexATitle"),
    domain: asNonEmptyString(value.domain, "domain"),
    position: value.position,
    applicable: asBool(value.applicable, "applicable"),
    justification: decodeNullableString(value.justification, "justification"),
    implementationStatus,
    linkedControls: value.linkedControls.map(decodeSoaLinkedControl),
    suggestedExclusion: decodeSuggestedExclusion(value.suggestedExclusion),
  };
}

export function decodeSoaDetail(value: unknown, access: WorkspaceAccess): Iso27001SoaDetail {
  if (!isRecord(value) || !Array.isArray(value.entries)) {
    throw new Iso27001ScopeError("Invalid SoA detail");
  }
  return {
    access,
    version: decodeSoaHeader(value.version),
    entries: value.entries.map(decodeSoaEntry),
  };
}

function decodeSoaSummary(value: unknown): Iso27001SoaSummary {
  if (!isRecord(value)) throw new Iso27001ScopeError("Invalid SoA summary");
  return {
    latestApproved: value.latestApproved == null ? null : decodeSoaHeader(value.latestApproved),
    activeDraft: value.activeDraft == null ? null : decodeSoaHeader(value.activeDraft),
    approvedCount: asCount(value.approvedCount, "approvedCount"),
    canSeedFromAdopted: asBool(value.canSeedFromAdopted, "canSeedFromAdopted"),
    adoptedIsoControlCount: asCount(value.adoptedIsoControlCount, "adoptedIsoControlCount"),
  };
}

function decodeRiskLevelNullable(value: unknown): RiskLevel | null {
  if (value === null || value === undefined) return null;
  if (!isOneOf(RISK_LEVELS, value)) {
    throw new Iso27001ScopeError("Invalid risk level");
  }
  return value;
}

function decodeRiskScaleCriteria(value: unknown): RiskScaleCriteria {
  if (!isRecord(value)) throw new Iso27001ScopeError("Invalid risk scale criteria");
  return {
    low: asString(value.low, "scale.low"),
    medium: asString(value.medium, "scale.medium"),
    high: asString(value.high, "scale.high"),
  };
}

export function decodeRiskAssessmentMethod(value: unknown): RiskAssessmentMethod | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || !isPositiveSafeInteger(value.revision) || !isTimestamp(value.updatedAt)) {
    throw new Iso27001ScopeError("Invalid risk assessment method");
  }
  const updatedByMemberId = asNonEmptyString(value.updatedByMemberId, "updatedByMemberId");
  return {
    revision: value.revision,
    title: asNonEmptyString(value.title, "title"),
    likelihoodCriteria: decodeRiskScaleCriteria(value.likelihoodCriteria),
    impactCriteria: decodeRiskScaleCriteria(value.impactCriteria),
    ratingMatrixNote: asString(value.ratingMatrixNote, "ratingMatrixNote"),
    acceptanceCriteria: asString(value.acceptanceCriteria, "acceptanceCriteria"),
    reviewCadenceNote: asString(value.reviewCadenceNote, "reviewCadenceNote"),
    updatedAt: value.updatedAt,
    updatedByMemberId,
    updatedBy: decodePersonRequired(value.updatedBy, updatedByMemberId),
  };
}

export function decodeRiskSnapshotHeader(value: unknown): RiskAssessmentSnapshotHeader {
  if (
    !isRecord(value)
    || !isProgramRecordId(value.id)
    || !isTimestamp(value.capturedAt)
    || !isControlDate(value.capturedOn)
  ) {
    throw new Iso27001ScopeError("Invalid risk assessment snapshot header");
  }
  const capturedByMemberId = asNonEmptyString(value.capturedByMemberId, "capturedByMemberId");
  return {
    id: value.id,
    title: asNonEmptyString(value.title, "title"),
    notes: decodeNullableString(value.notes, "notes"),
    capturedAt: value.capturedAt,
    capturedOn: value.capturedOn,
    capturedByMemberId,
    capturedBy: decodePersonRequired(value.capturedBy, capturedByMemberId),
    riskCount: asCount(value.riskCount, "riskCount"),
    hasMethod: asBool(value.hasMethod, "hasMethod"),
    contentDigest: asNonEmptyString(value.contentDigest, "contentDigest"),
  };
}

function decodeRiskTreatment(value: unknown): RiskTreatment | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || !isOneOf(RISK_STRATEGIES, value.strategy)) {
    throw new Iso27001ScopeError("Invalid risk treatment");
  }
  return {
    strategy: value.strategy,
    rationale: asString(value.rationale, "treatment.rationale"),
  };
}

function decodeRiskAcceptanceDecision(value: unknown): RiskAcceptanceDecision | null {
  if (value === null || value === undefined) return null;
  if (
    !isRecord(value)
    || !isOneOf(ACCEPTANCE_DECISIONS, value.decision)
    || !isTimestamp(value.decidedAt)
  ) {
    throw new Iso27001ScopeError("Invalid risk acceptance decision");
  }
  const singleOperator = asBool(value.singleOperator, "singleOperator");
  if (singleOperator && value.decision !== "approved") {
    throw new Iso27001ScopeError("Invalid risk acceptance decision");
  }
  const decidedByMemberId = asNonEmptyString(value.decidedByMemberId, "decidedByMemberId");
  return {
    decision: value.decision,
    reason: asString(value.reason, "decision.reason"),
    decidedAt: value.decidedAt,
    decidedByMemberId,
    decidedBy: decodePersonRequired(value.decidedBy, decidedByMemberId),
    singleOperator,
  };
}

function decodeRiskAcceptanceWithdrawal(value: unknown): RiskAcceptanceWithdrawal | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || !isTimestamp(value.withdrawnAt)) {
    throw new Iso27001ScopeError("Invalid risk acceptance withdrawal");
  }
  const withdrawnByMemberId = asNonEmptyString(value.withdrawnByMemberId, "withdrawnByMemberId");
  return {
    withdrawnAt: value.withdrawnAt,
    withdrawnByMemberId,
    withdrawnBy: decodePersonRequired(value.withdrawnBy, withdrawnByMemberId),
  };
}

function decodeRiskAcceptance(value: unknown, currentRevision: number): RiskAcceptance | null {
  if (value === null || value === undefined) return null;
  if (
    !isRecord(value)
    || !isProgramRecordId(value.id)
    || !isPositiveSafeInteger(value.riskRevision)
    || value.riskRevision > currentRevision
    || !isOneOf(ACCEPTANCE_REASONS, value.reasonCode)
    || !isControlDate(value.reviewOn)
    || !isTimestamp(value.proposedAt)
    || !isOneOf(ACCEPTANCE_STATES, value.state)
  ) {
    throw new Iso27001ScopeError("Invalid risk acceptance");
  }
  const proposedByMemberId = asNonEmptyString(value.proposedByMemberId, "proposedByMemberId");
  const decision = decodeRiskAcceptanceDecision(value.decision);
  const withdrawal = decodeRiskAcceptanceWithdrawal(value.withdrawal);
  if (withdrawal !== null && (decision !== null || withdrawal.withdrawnByMemberId !== proposedByMemberId)) {
    throw new Iso27001ScopeError("Invalid risk acceptance");
  }
  const consistent = value.state === "superseded"
    ? value.riskRevision < currentRevision
    : value.riskRevision === currentRevision && (
      value.state === "withdrawn"
        ? decision === null && withdrawal !== null
        : withdrawal === null && (
          value.state === "pending" || value.state === "lapsed"
            ? decision === null
            : value.state === "rejected"
              ? decision?.decision === "rejected"
              : decision?.decision === "approved"
        )
    );
  if (!consistent) {
    throw new Iso27001ScopeError("Invalid risk acceptance");
  }
  return {
    id: value.id,
    riskRevision: value.riskRevision,
    reasonCode: value.reasonCode,
    reason: asString(value.reason, "acceptance.reason"),
    reviewOn: value.reviewOn,
    proposedAt: value.proposedAt,
    proposedByMemberId,
    proposedBy: decodePersonRequired(value.proposedBy, proposedByMemberId),
    state: value.state,
    decision,
    ...(withdrawal ? { withdrawal } : {}),
  };
}

function decodeFrozenOwnerAcceptance(value: unknown): FrozenRiskOwnerAcceptance | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || !isPositiveSafeInteger(value.riskRevision) || !isTimestamp(value.acceptedAt)) {
    throw new Iso27001ScopeError("Invalid owner acceptance");
  }
  const acceptedByMemberId = asNonEmptyString(value.acceptedByMemberId, "acceptedByMemberId");
  return {
    riskRevision: value.riskRevision,
    acceptedAt: value.acceptedAt,
    acceptedByMemberId,
    acceptedBy: decodePersonRequired(value.acceptedBy, acceptedByMemberId),
  };
}

function decodeFrozenScopeEntry(value: unknown): FrozenScopeEntry {
  if (!isRecord(value) || !isOneOf(SCOPE_KINDS, value.kind)) {
    throw new Iso27001ScopeError("Invalid frozen scope entry");
  }
  return {
    id: asNonEmptyString(value.id, "scopeEntry.id"),
    kind: value.kind,
    name: asNonEmptyString(value.name, "scopeEntry.name"),
  };
}

function decodeFrozenTreatmentItem(value: unknown): FrozenTreatmentItem {
  if (
    !isRecord(value)
    || !isProgramRecordId(value.id)
    || !isControlDate(value.dueOn)
    || !isOneOf(TREATMENT_ITEM_STATUSES, value.status)
  ) {
    throw new Iso27001ScopeError("Invalid frozen treatment item");
  }
  const ownerMemberId = asNonEmptyString(value.ownerMemberId, "ownerMemberId");
  const completedAt = decodeNullableString(value.completedAt, "completedAt");
  if (completedAt !== null && !isTimestamp(completedAt)) {
    throw new Iso27001ScopeError("Invalid completedAt");
  }
  const controlId = decodeNullableString(value.controlId, "controlId");
  if (controlId !== null && !isProgramRecordId(controlId)) {
    throw new Iso27001ScopeError("Invalid controlId");
  }
  return {
    id: value.id,
    title: asNonEmptyString(value.title, "treatmentItem.title"),
    description: decodeNullableString(value.description, "treatmentItem.description"),
    ownerMemberId,
    owner: decodePersonRequired(value.owner, ownerMemberId),
    dueOn: value.dueOn,
    status: value.status,
    overdueAsOfCapture: asBool(value.overdueAsOfCapture, "overdueAsOfCapture"),
    controlId,
    controlTitle: decodeNullableString(value.controlTitle, "controlTitle"),
    completedAt,
  };
}

function decodeFrozenLinkedControl(value: unknown): FrozenLinkedControl {
  if (
    !isRecord(value)
    || !isProgramRecordId(value.controlId)
    || !isPositiveSafeInteger(value.controlRevision)
    || !Array.isArray(value.annexACitations)
  ) {
    throw new Iso27001ScopeError("Invalid frozen linked control");
  }
  return {
    controlId: value.controlId,
    controlRevision: value.controlRevision,
    controlTitle: asNonEmptyString(value.controlTitle, "controlTitle"),
    annexACitations: value.annexACitations.map((code) => asNonEmptyString(code, "annexACitation")),
  };
}

function decodeFrozenReviewDate(value: unknown): string {
  if (!isControlDate(value)) throw new Iso27001ScopeError("Invalid next review date");
  return value;
}

export function decodeFrozenRiskEntry(value: unknown): FrozenRiskEntry {
  if (
    !isRecord(value)
    || !isProgramRecordId(value.riskId)
    || !isPositiveSafeInteger(value.riskRevision)
    || !Array.isArray(value.scopeEntries)
    || !Array.isArray(value.annexACodes)
    || !Array.isArray(value.treatmentItems)
    || !Array.isArray(value.linkedControls)
  ) {
    throw new Iso27001ScopeError("Invalid frozen risk entry");
  }
  const ownerMemberId = asNonEmptyString(value.ownerMemberId, "ownerMemberId");
  return {
    riskId: value.riskId,
    riskRevision: value.riskRevision,
    title: asNonEmptyString(value.title, "risk.title"),
    riskStatement: asString(value.riskStatement, "riskStatement"),
    ownerMemberId,
    owner: decodePersonRequired(value.owner, ownerMemberId),
    scopeEntries: value.scopeEntries.map(decodeFrozenScopeEntry),
    likelihood: decodeRiskLevelNullable(value.likelihood),
    impact: decodeRiskLevelNullable(value.impact),
    residualLikelihood: decodeRiskLevelNullable(value.residualLikelihood),
    residualImpact: decodeRiskLevelNullable(value.residualImpact),
    treatment: decodeRiskTreatment(value.treatment),
    annexACodes: value.annexACodes.map((code) => asNonEmptyString(code, "annexACode")),
    treatmentItems: value.treatmentItems.map(decodeFrozenTreatmentItem),
    linkedControls: value.linkedControls.map(decodeFrozenLinkedControl),
    ...(value.nextReviewOn == null ? {} : { nextReviewOn: decodeFrozenReviewDate(value.nextReviewOn) }),
    acceptance: decodeRiskAcceptance(value.acceptance, value.riskRevision),
    ownerAcceptance: decodeFrozenOwnerAcceptance(value.ownerAcceptance),
  };
}

export function decodeRiskSnapshot(value: unknown): RiskAssessmentSnapshot {
  const header = decodeRiskSnapshotHeader(value);
  if (!isRecord(value) || !Array.isArray(value.risks)) {
    throw new Iso27001ScopeError("Invalid risk snapshot detail");
  }
  return {
    ...header,
    method: decodeRiskAssessmentMethod(value.method),
    risks: value.risks.map(decodeFrozenRiskEntry),
  };
}

function decodeRiskSummary(value: unknown): Iso27001RiskSummary {
  if (!isRecord(value)) throw new Iso27001ScopeError("Invalid risk summary");
  const methodUpdatedAt = decodeOptionalString(value.methodUpdatedAt, "methodUpdatedAt");
  if (methodUpdatedAt !== null && !isTimestamp(methodUpdatedAt)) {
    throw new Iso27001ScopeError("Invalid methodUpdatedAt");
  }
  return {
    methodDocumented: asBool(value.methodDocumented, "methodDocumented"),
    methodUpdatedAt,
    totalRisks: asCount(value.totalRisks, "totalRisks"),
    untreatedCount: asCount(value.untreatedCount, "untreatedCount"),
    acceptedWithoutApprovalCount: asCount(value.acceptedWithoutApprovalCount, "acceptedWithoutApprovalCount"),
    overdueTreatmentItemCount: asCount(value.overdueTreatmentItemCount, "overdueTreatmentItemCount"),
    latestSnapshot: value.latestSnapshot == null ? null : decodeRiskSnapshotHeader(value.latestSnapshot),
    snapshotCount: asCount(value.snapshotCount, "snapshotCount"),
  };
}

function decodeClauseStatus(value: unknown): IsmsClauseStatus {
  if (!isRecord(value) || !Array.isArray(value.metrics) || !Array.isArray(value.links)) {
    throw new Iso27001ScopeError("Invalid clause status");
  }
  let readinessState: RequirementReadiness | null = null;
  if (value.readinessState !== null && value.readinessState !== undefined) {
    if (!isOneOf(REQUIREMENT_READINESS, value.readinessState)) {
      throw new Iso27001ScopeError("Invalid clause readinessState");
    }
    readinessState = value.readinessState;
  }
  return {
    clause: asString(value.clause, "clause"),
    title: asString(value.title, "clause.title"),
    readinessState,
    metrics: value.metrics.map((metric): ClauseMetric => {
      if (!isRecord(metric)) throw new Iso27001ScopeError("Invalid clause metric");
      return {
        key: asString(metric.key, "metric.key"),
        label: asString(metric.label, "metric.label"),
        count: asCount(metric.count, "metric.count"),
      };
    }),
    links: value.links.map((link): ClauseRegisterLink => {
      if (!isRecord(link)) throw new Iso27001ScopeError("Invalid clause link");
      return {
        label: asString(link.label, "link.label"),
        view: asString(link.view, "link.view"),
        section: decodeOptionalString(link.section, "link.section"),
        count: asCount(link.count, "link.count"),
      };
    }),
  };
}

function decodeTraceabilityRow(value: unknown): TraceabilityRow {
  if (
    !isRecord(value)
    || !isProgramRecordId(value.riskId)
    || !isPositiveSafeInteger(value.riskRevision)
    || !Array.isArray(value.treatmentItems)
    || !Array.isArray(value.controls)
    || !Array.isArray(value.traceGaps)
  ) {
    throw new Iso27001ScopeError("Invalid traceability row");
  }
  return {
    riskId: value.riskId,
    riskTitle: asString(value.riskTitle, "riskTitle"),
    riskRevision: value.riskRevision,
    inherentLikelihood: decodeRiskLevelNullable(value.inherentLikelihood),
    inherentImpact: decodeRiskLevelNullable(value.inherentImpact),
    residualLikelihood: decodeRiskLevelNullable(value.residualLikelihood),
    residualImpact: decodeRiskLevelNullable(value.residualImpact),
    treatmentRationale: decodeOptionalString(value.treatmentRationale, "treatmentRationale"),
    treatmentItems: value.treatmentItems.map((item): TraceTreatmentItem => {
      if (
        !isRecord(item)
        || !isProgramRecordId(item.id)
        || !isControlDate(item.dueOn)
        || !isOneOf(TREATMENT_ITEM_STATUSES, item.status)
      ) {
        throw new Iso27001ScopeError("Invalid trace treatment item");
      }
      return {
        id: item.id,
        title: asString(item.title, "traceItem.title"),
        owner: decodePersonRequired(item.owner),
        dueOn: item.dueOn,
        status: item.status,
        overdue: asBool(item.overdue, "traceItem.overdue"),
      };
    }),
    controls: value.controls.map((node): TraceControlNode => {
      if (
        !isRecord(node)
        || !isProgramRecordId(node.controlId)
        || !isPositiveSafeInteger(node.controlRevision)
        || !Array.isArray(node.annexACodes)
        || !Array.isArray(node.inForcePolicies)
        || !isRecord(node.evidence)
        || !Array.isArray(node.evidence.requiredItems)
        || !Array.isArray(node.evidence.checks)
        || !Array.isArray(node.evidence.documents)
        || !Array.isArray(node.evidence.manualEvidence)
      ) {
        throw new Iso27001ScopeError("Invalid trace control node");
      }
      return {
        controlId: node.controlId,
        controlRevision: node.controlRevision,
        controlTitle: asString(node.controlTitle, "controlTitle"),
        owner: decodePersonNullable(node.owner),
        evidenceDefined: asBool(node.evidenceDefined, "evidenceDefined"),
        annexACodes: node.annexACodes.map((entry): TraceAnnexACode => {
          if (!isRecord(entry) || (entry.source !== "pack" && entry.source !== "citation")) {
            throw new Iso27001ScopeError("Invalid trace Annex A code");
          }
          return {
            edition: asString(entry.edition, "edition"),
            code: asString(entry.code, "code"),
            source: entry.source,
          };
        }),
        inForcePolicies: node.inForcePolicies.map((policy): TracePolicyVersion => {
          if (!isRecord(policy) || !isProgramRecordId(policy.policyId) || !isPositiveSafeInteger(policy.revision) || !isControlDate(policy.effectiveFrom)) {
            throw new Iso27001ScopeError("Invalid trace policy version");
          }
          return {
            policyId: policy.policyId,
            title: asString(policy.title, "policy.title"),
            revision: policy.revision,
            effectiveFrom: policy.effectiveFrom,
          };
        }),
        evidence: {
          requiredItems: node.evidence.requiredItems.map((item): TraceEvidenceItem => {
            if (
              !isRecord(item)
              || !isProgramRecordId(item.id)
              || !isOneOf(EVIDENCE_ITEM_STATES, item.state)
            ) {
              throw new Iso27001ScopeError("Invalid trace evidence item");
            }
            return {
              id: item.id,
              name: asString(item.name, "evidenceItem.name"),
              state: item.state,
            };
          }),
          checks: node.evidence.checks.map((check): TraceCheckEvidence => {
            if (!isRecord(check) || !isCheckStatus(check.result) || !isTimestamp(check.checkedAt)) {
              throw new Iso27001ScopeError("Invalid trace check");
            }
            return {
              checkId: asString(check.checkId, "checkId"),
              title: asString(check.title, "check.title"),
              result: check.result,
              checkedAt: check.checkedAt,
            };
          }),
          documents: node.evidence.documents.map((doc): TraceDocumentEvidence => {
            if (!isRecord(doc) || !isProgramRecordId(doc.documentId) || !isPositiveSafeInteger(doc.version) || !isControlDate(doc.evidenceOn)) {
              throw new Iso27001ScopeError("Invalid trace document");
            }
            return {
              documentId: doc.documentId,
              version: doc.version,
              title: doc.title === undefined ? undefined : asString(doc.title, "document.title"),
              evidenceOn: doc.evidenceOn,
            };
          }),
          manualEvidence: node.evidence.manualEvidence.map((item): TraceManualEvidence => {
            if (!isRecord(item) || !isProgramRecordId(item.id) || !isProgramRecordId(item.controlId) || !isControlDate(item.evidenceOn)) {
              throw new Iso27001ScopeError("Invalid trace manual evidence");
            }
            return {
              id: item.id,
              controlId: item.controlId,
              title: asString(item.title, "manual.title"),
              evidenceOn: item.evidenceOn,
            };
          }),
        },
      };
    }),
    traceGaps: value.traceGaps.map((gap) => asString(gap, "traceGap")),
  };
}

function decodeGap(value: unknown): IsmsGap {
  if (
    !isRecord(value)
    || !isOneOf(GAP_KINDS, value.kind)
    || !isOneOf(GAP_SEVERITIES, value.severity)
    || !isOneOf(GAP_REASONS, value.reason)
    || !Array.isArray(value.requirements)
  ) {
    throw new Iso27001ScopeError("Invalid ISMS gap");
  }
  return {
    id: asString(value.id, "gap.id"),
    kind: value.kind,
    severity: value.severity,
    referenceCode: decodeOptionalString(value.referenceCode, "gap.referenceCode"),
    title: asString(value.title, "gap.title"),
    parentTitle: decodeOptionalString(value.parentTitle, "gap.parentTitle"),
    reason: value.reason,
    requirements: value.requirements.map((code) => asString(code, "gap.requirements")),
    dueOn: decodeOptionalString(value.dueOn, "gap.dueOn"),
    targetKind: asString(value.targetKind, "gap.targetKind"),
    targetId: asString(value.targetId, "gap.targetId"),
    secondaryId: decodeOptionalString(value.secondaryId, "gap.secondaryId"),
  };
}

function decodeReviewerDisposition(value: unknown): IsmsReviewerDisposition {
  if (
    !isRecord(value)
    || !isOneOf(REVIEWER_TARGET_KINDS, value.targetKind)
    || !isOneOf(RECORDED_DISPOSITIONS, value.disposition)
    || !isTimestamp(value.recordedAt)
  ) {
    throw new Iso27001ScopeError("Invalid reviewer disposition");
  }
  return {
    engagementId: asString(value.engagementId, "engagementId"),
    engagementTitle: asString(value.engagementTitle, "engagementTitle"),
    assuranceType: asString(value.assuranceType, "assuranceType"),
    targetKind: value.targetKind,
    targetId: asString(value.targetId, "targetId"),
    targetTitle: asString(value.targetTitle, "targetTitle"),
    disposition: value.disposition,
    rationale: decodeOptionalString(value.rationale, "rationale"),
    recordedAt: value.recordedAt,
    reviewer: decodePersonRequired(value.reviewer),
  };
}

export function decodeIsmsObjective(value: unknown): IsmsObjective {
  if (
    !isRecord(value)
    || !isProgramRecordId(value.id)
    || !isControlDate(value.targetOn)
    || !isOneOf(OBJECTIVE_STATUSES, value.status)
    || !Array.isArray(value.linkedControlIds)
    || !isPositiveSafeInteger(value.revision)
    || !isTimestamp(value.createdAt)
    || !isTimestamp(value.updatedAt)
  ) {
    throw new Iso27001ScopeError("Invalid ISMS objective");
  }
  const ownerMemberId = asNonEmptyString(value.ownerMemberId, "ownerMemberId");
  const createdByMemberId = asNonEmptyString(value.createdByMemberId, "createdByMemberId");
  const updatedByMemberId = asNonEmptyString(value.updatedByMemberId, "updatedByMemberId");
  return {
    id: value.id,
    title: asString(value.title, "objective.title"),
    description: asString(value.description, "objective.description"),
    measurementMethod: asString(value.measurementMethod, "objective.measurementMethod"),
    targetOn: value.targetOn,
    overdue: asBool(value.overdue, "overdue"),
    ownerMemberId,
    owner: decodePersonRequired(value.owner, ownerMemberId),
    ownerActive: asBool(value.ownerActive, "ownerActive"),
    status: value.status,
    linkedControlIds: value.linkedControlIds.map((cid) => asString(cid, "linkedControlId")),
    revision: value.revision,
    createdAt: value.createdAt,
    createdByMemberId,
    createdBy: decodePersonRequired(value.createdBy, createdByMemberId),
    updatedAt: value.updatedAt,
    updatedByMemberId,
    updatedBy: decodePersonRequired(value.updatedBy, updatedByMemberId),
  };
}

function parseAttachmentFilename(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const match = /filename="?([A-Za-z0-9._-]+)"?/i.exec(header);
  return match?.[1] || fallback;
}

export async function readIso27001Readiness(
  access: WorkspaceAccess,
  engagementId: string | null,
  signal: AbortSignal,
): Promise<Iso27001IsmsReadinessResponse> {
  const path = engagementId
    ? `${READINESS_PATH}?${new URLSearchParams({ engagementId })}`
    : READINESS_PATH;
  const { record, access: verifiedAccess } = await requestScopedJson(path, access, {}, signal);
  if (
    !Array.isArray(record.clauses)
    || !Array.isArray(record.traceability)
    || !Array.isArray(record.gaps)
    || !Array.isArray(record.reviewerDispositions)
  ) {
    throw new Iso27001ScopeError("Invalid ISMS readiness payload");
  }
  return {
    access: verifiedAccess,
    packActivated: asBool(record.packActivated, "packActivated"),
    readiness: decodeReadinessMetrics(record.readiness),
    soaSummary: decodeSoaSummary(record.soaSummary),
    riskSummary: decodeRiskSummary(record.riskSummary),
    clauses: record.clauses.map(decodeClauseStatus),
    traceability: record.traceability.map(decodeTraceabilityRow),
    gaps: record.gaps.map(decodeGap),
    reviewerDispositions: record.reviewerDispositions.map(decodeReviewerDisposition),
  };
}

export async function listIso27001SoaVersions(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<Iso27001SoaPage> {
  const path = before ? `${SOA_PATH}?${new URLSearchParams({ before })}` : SOA_PATH;
  const { record, access: verifiedAccess } = await requestScopedJson(path, access, {}, signal);
  if (!Array.isArray(record.versions)) throw new Iso27001ScopeError("Invalid SoA versions page");
  const nextBefore = decodeOptionalString(record.nextBefore, "nextBefore");
  if (nextBefore !== null && !isProgramRecordId(nextBefore)) throw new Iso27001ScopeError("Invalid nextBefore");
  return {
    access: verifiedAccess,
    versions: record.versions.map(decodeSoaHeader),
    nextBefore,
  };
}

export async function readIso27001SoaVersion(
  access: WorkspaceAccess,
  id: string,
  signal: AbortSignal,
): Promise<Iso27001SoaDetail> {
  const path = `${SOA_PATH}/${encodeURIComponent(id)}`;
  const { record, access: verifiedAccess } = await requestScopedJson(path, access, {}, signal);
  return decodeSoaDetail(record, verifiedAccess);
}

export async function createIso27001SoaDraft(
  access: WorkspaceAccess,
  input: { title?: string | null; copyFromVersionId?: string | null },
  requestId: string,
  signal: AbortSignal,
): Promise<Iso27001SoaDetail> {
  const body: CreateIso27001SoaDraftBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...(input.title ? { title: input.title } : {}),
    ...(input.copyFromVersionId ? { copyFromVersionId: input.copyFromVersionId } : {}),
  };
  const { record, access: verifiedAccess } = await requestScopedJson(
    SOA_PATH,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
  return decodeSoaDetail(record, verifiedAccess);
}

export async function seedIso27001SoaFromAdopted(
  access: WorkspaceAccess,
  title: string | null,
  requestId: string,
  signal: AbortSignal,
): Promise<Iso27001SoaDetail> {
  const body: SeedIso27001SoaFromAdoptedBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    ...(title ? { title } : {}),
  };
  const { record, access: verifiedAccess } = await requestScopedJson(
    `${SOA_PATH}/seed-from-adopted`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
  return decodeSoaDetail(record, verifiedAccess);
}

export async function updateIso27001SoaDraft(
  access: WorkspaceAccess,
  id: string,
  expectedRevision: number,
  input: { title?: string | null; entries?: Iso27001SoaEntryPatch[] },
  signal: AbortSignal,
): Promise<Iso27001SoaDetail> {
  const body: UpdateIso27001SoaDraftBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedRevision,
    ...(input.title !== undefined ? { title: input.title } : {}),
    ...(input.entries ? { entries: input.entries } : {}),
  };
  const { record, access: verifiedAccess } = await requestScopedJson(
    `${SOA_PATH}/${encodeURIComponent(id)}`,
    access,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
  return decodeSoaDetail(record, verifiedAccess);
}

export async function approveIso27001SoaVersion(
  access: WorkspaceAccess,
  id: string,
  input: {
    expectedRevision: number;
    approvalNote?: string | null;
    singleOperator?: boolean;
  },
  requestId: string,
  signal: AbortSignal,
): Promise<Iso27001SoaDetail> {
  const body: ApproveIso27001SoaBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    expectedRevision: input.expectedRevision,
    ...(input.approvalNote ? { approvalNote: input.approvalNote } : {}),
    ...(input.singleOperator ? { singleOperator: true } : {}),
  };
  const { record, access: verifiedAccess } = await requestScopedJson(
    `${SOA_PATH}/${encodeURIComponent(id)}/approve`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
  return decodeSoaDetail(record, verifiedAccess);
}

export async function exportIso27001SoaVersion(
  access: WorkspaceAccess,
  id: string,
  versionNumber: number,
  format: Iso27001SoaFormat,
  /** The language of the document's own words. */
  language: string,
  signal: AbortSignal,
  allowMissingCharacters = false,
): Promise<DownloadedExport> {
  const body: ExportIso27001SoaRequestBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    format,
    language,
    allowMissingCharacters,
  };
  const response = await fetch(`${SOA_PATH}/${encodeURIComponent(id)}/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
    signal: withRequestTimeout(signal, LARGE_DOWNLOAD_TIMEOUT_MS),
  });
  signal.throwIfAborted();
  if (!response.ok) throw await parseErrorResponse(response);
  const blob = await response.blob();
  signal.throwIfAborted();
  const filename = parseAttachmentFilename(
    response.headers.get("content-disposition"),
    `iso-27001-soa-v${versionNumber}.${format}`,
  );
  const digest = response.headers.get("x-content-digest");
  return { blob, filename, digest };
}

export async function readRiskAssessmentMethod(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<RiskAssessmentMethodResponse> {
  const { record, access: verifiedAccess } = await requestScopedJson(RISK_METHOD_PATH, access, {}, signal);
  return {
    access: verifiedAccess,
    method: decodeRiskAssessmentMethod(record.method),
  };
}

export async function upsertRiskAssessmentMethod(
  access: WorkspaceAccess,
  input: {
    expectedRevision?: number | null;
    title: string;
    likelihoodCriteria: RiskScaleCriteria;
    impactCriteria: RiskScaleCriteria;
    ratingMatrixNote: string;
    acceptanceCriteria: string;
    reviewCadenceNote: string;
  },
  signal: AbortSignal,
): Promise<RiskAssessmentMethodResponse> {
  const body: UpsertRiskAssessmentMethodBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedRevision: input.expectedRevision ?? 0,
    title: input.title,
    likelihoodCriteria: input.likelihoodCriteria,
    impactCriteria: input.impactCriteria,
    ratingMatrixNote: input.ratingMatrixNote,
    acceptanceCriteria: input.acceptanceCriteria,
    reviewCadenceNote: input.reviewCadenceNote,
  };
  const { record, access: verifiedAccess } = await requestScopedJson(
    RISK_METHOD_PATH,
    access,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
  const method = decodeRiskAssessmentMethod(record.method);
  if (!method) throw new Iso27001ScopeError("Saved risk method missing");
  return { access: verifiedAccess, method };
}

export async function listRiskAssessmentSnapshots(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<RiskAssessmentSnapshotPage> {
  const path = before ? `${RISK_SNAPSHOTS_PATH}?${new URLSearchParams({ before })}` : RISK_SNAPSHOTS_PATH;
  const { record, access: verifiedAccess } = await requestScopedJson(path, access, {}, signal);
  if (!Array.isArray(record.snapshots)) throw new Iso27001ScopeError("Invalid risk snapshots page");
  const nextBefore = decodeOptionalString(record.nextBefore, "nextBefore");
  if (nextBefore !== null && !isProgramRecordId(nextBefore)) throw new Iso27001ScopeError("Invalid nextBefore");
  return {
    access: verifiedAccess,
    snapshots: record.snapshots.map(decodeRiskSnapshotHeader),
    nextBefore,
  };
}

export async function readRiskAssessmentSnapshot(
  access: WorkspaceAccess,
  id: string,
  signal: AbortSignal,
): Promise<RiskAssessmentSnapshotResponse> {
  const path = `${RISK_SNAPSHOTS_PATH}/${encodeURIComponent(id)}`;
  const { record, access: verifiedAccess } = await requestScopedJson(path, access, {}, signal);
  return {
    access: verifiedAccess,
    snapshot: decodeRiskSnapshot(record.snapshot),
  };
}

export async function createRiskAssessmentSnapshot(
  access: WorkspaceAccess,
  input: { title: string; notes?: string | null },
  requestId: string,
  signal: AbortSignal,
): Promise<RiskAssessmentSnapshotResponse> {
  const body: CreateRiskAssessmentSnapshotBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    title: input.title,
    ...(input.notes ? { notes: input.notes } : {}),
  };
  const { record, access: verifiedAccess } = await requestScopedJson(
    RISK_SNAPSHOTS_PATH,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
  return {
    access: verifiedAccess,
    snapshot: decodeRiskSnapshot(record.snapshot),
  };
}

export async function exportRiskAssessmentSnapshot(
  access: WorkspaceAccess,
  id: string,
  format: RiskSnapshotFormat,
  signal: AbortSignal,
  allowMissingCharacters = false,
): Promise<DownloadedExport> {
  const body: ExportRiskSnapshotRequestBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    format,
    allowMissingCharacters,
  };
  const response = await fetch(`${RISK_SNAPSHOTS_PATH}/${encodeURIComponent(id)}/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
    signal: withRequestTimeout(signal, LARGE_DOWNLOAD_TIMEOUT_MS),
  });
  signal.throwIfAborted();
  if (!response.ok) throw await parseErrorResponse(response);
  const blob = await response.blob();
  signal.throwIfAborted();
  const filename = parseAttachmentFilename(
    response.headers.get("content-disposition"),
    `risk-assessment-snapshot-${id}.${format}`,
  );
  const digest = response.headers.get("x-content-digest");
  return { blob, filename, digest };
}

export async function listIsmsObjectives(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<IsmsObjectivePage> {
  const path = before ? `${OBJECTIVES_PATH}?${new URLSearchParams({ before })}` : OBJECTIVES_PATH;
  const { record, access: verifiedAccess } = await requestScopedJson(path, access, {}, signal);
  if (!Array.isArray(record.objectives)) throw new Iso27001ScopeError("Invalid ISMS objectives page");
  const nextBefore = decodeOptionalString(record.nextBefore, "nextBefore");
  if (nextBefore !== null && !isProgramRecordId(nextBefore)) throw new Iso27001ScopeError("Invalid nextBefore");
  return {
    access: verifiedAccess,
    objectives: record.objectives.map(decodeIsmsObjective),
    nextBefore,
  };
}

export async function createIsmsObjective(
  access: WorkspaceAccess,
  input: {
    title: string;
    description: string;
    measurementMethod: string;
    targetOn: string;
    ownerMemberId: string;
    status?: IsmsObjectiveStatus;
    linkedControlIds?: string[];
  },
  requestId: string,
  signal: AbortSignal,
): Promise<IsmsObjectiveResponse> {
  const body: CreateIsmsObjectiveBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    title: input.title,
    description: input.description,
    measurementMethod: input.measurementMethod,
    targetOn: input.targetOn,
    ownerMemberId: input.ownerMemberId,
    ...(input.status ? { status: input.status } : {}),
    ...(input.linkedControlIds && input.linkedControlIds.length > 0
      ? { linkedControlIds: input.linkedControlIds }
      : {}),
  };
  const { record, access: verifiedAccess } = await requestScopedJson(
    OBJECTIVES_PATH,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
  return {
    access: verifiedAccess,
    objective: decodeIsmsObjective(record.objective),
  };
}

export async function updateIsmsObjective(
  access: WorkspaceAccess,
  id: string,
  input: {
    expectedRevision: number;
    title: string;
    description: string;
    measurementMethod: string;
    targetOn: string;
    ownerMemberId: string;
    status: IsmsObjectiveStatus;
    linkedControlIds?: string[] | null;
  },
  signal: AbortSignal,
): Promise<IsmsObjectiveResponse> {
  const body: UpdateIsmsObjectiveBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    expectedRevision: input.expectedRevision,
    title: input.title,
    description: input.description,
    measurementMethod: input.measurementMethod,
    targetOn: input.targetOn,
    ownerMemberId: input.ownerMemberId,
    status: input.status,
    ...(input.linkedControlIds !== undefined ? { linkedControlIds: input.linkedControlIds } : {}),
  };
  const { record, access: verifiedAccess } = await requestScopedJson(
    `${OBJECTIVES_PATH}/${encodeURIComponent(id)}`,
    access,
    {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
    signal,
  );
  return {
    access: verifiedAccess,
    objective: decodeIsmsObjective(record.objective),
  };
}
