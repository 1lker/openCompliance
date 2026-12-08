import {
  ApiError,
  decodeWorkspaceAccess,
  isCheckStatus,
  isNonNegativeSafeInteger,
  isRecord,
  type WorkspaceAccess,
} from "../api";
import type { components } from "../generated/schema";
import { personOf } from "../people/personRecord";
import { withRequestTimeout } from "../requestTimeout";
import { sameAccess } from "../workspace-session/selectors";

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
type ExportRiskSnapshotRequestBody = components["schemas"]["ExportRiskSnapshotRequest"];
type CreateIsmsObjectiveBody = components["schemas"]["CreateIsmsObjective"];
type UpdateIsmsObjectiveBody = components["schemas"]["UpdateIsmsObjective"];

export class Iso27001ScopeError extends Error {
  constructor(message = "Invalid ISO 27001 ISMS response") {
    super(message);
    this.name = "Iso27001ScopeError";
  }
}

export class Iso27001ApiError extends ApiError {
  constructor(
    status: number,
    readonly code?: string,
    readonly annexACodes: readonly string[] = [],
  ) {
    super(status);
    this.name = "Iso27001ApiError";
  }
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

const POSITIVE_ID = /^[1-9][0-9]*$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

const REQUIREMENT_READINESS: ReadonlySet<string> = new Set<RequirementReadiness>([
  "met", "due_soon", "not_met", "not_applicable",
]);
const SOA_STATUSES: ReadonlySet<string> = new Set<Iso27001SoaStatus>(["draft", "approved"]);
const IMPLEMENTATION_STATUSES: ReadonlySet<string> = new Set<ImplementationStatus>([
  "not_implemented", "in_progress", "implemented",
]);
const RISK_LEVELS: ReadonlySet<string> = new Set<RiskLevel>(["low", "medium", "high"]);
const RISK_STRATEGIES: ReadonlySet<string> = new Set<RiskTreatmentStrategy>([
  "mitigate", "accept", "avoid", "transfer",
]);
const TREATMENT_ITEM_STATUSES: ReadonlySet<string> = new Set<RiskTreatmentItemStatus>([
  "open", "in_progress", "completed",
]);
const EVIDENCE_ITEM_STATES: ReadonlySet<string> = new Set<EvidenceItemState>([
  "missing", "current", "due_soon", "stale", "not_applicable",
]);
const GAP_KINDS: ReadonlySet<string> = new Set<IsmsGapKind>([
  "annex_a_unlinked",
  "annex_a_evidence_not_defined",
  "annex_a_evidence_missing_or_stale",
  "annex_a_check_failed",
  "required_policy_not_in_force",
  "risk_no_treatment",
  "risk_accepted_unapproved",
  "treatment_item_overdue",
]);
const GAP_SEVERITIES: ReadonlySet<string> = new Set<IsmsGapSeverity>(["high", "medium"]);
const RECORDED_DISPOSITIONS: ReadonlySet<string> = new Set<RecordedDisposition>([
  "accepted", "follow_up_requested", "exception_noted",
]);
const REVIEWER_TARGET_KINDS: ReadonlySet<string> = new Set<IsmsReviewerTargetKind>([
  "iso27001_soa", "risk_snapshot",
]);
const OBJECTIVE_STATUSES: ReadonlySet<string> = new Set<IsmsObjectiveStatus>([
  "active", "met", "retired",
]);
const SCOPE_KINDS: ReadonlySet<string> = new Set<FrozenScopeEntry["kind"]>([
  "system", "entity", "environment",
]);
const ACCEPTANCE_STATES: ReadonlySet<string> = new Set<RiskAcceptanceState>([
  "pending", "approved", "review_due", "rejected", "lapsed", "superseded",
]);
const ACCEPTANCE_REASONS: ReadonlySet<string> = new Set<RiskAcceptanceReason>([
  "RESIDUAL_RISK_WITHIN_APPETITE",
  "PROPORTIONALITY_COST_VS_IMPACT",
  "SHARED_CLOUD_PLATFORM_LIMITATION",
  "INSURED_OR_CONTRACTUALLY_CAPPED",
]);
const ACCEPTANCE_DECISIONS: ReadonlySet<string> = new Set<RiskAcceptanceDecision["decision"]>([
  "approved", "rejected",
]);

function isPositiveId(value: unknown): value is string {
  return typeof value === "string" && POSITIVE_ID.test(value);
}

function isPositiveInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isIsoDate(value: unknown): value is string {
  return typeof value === "string" && ISO_DATE.test(value);
}

function asString(value: unknown, field: string): string {
  if (typeof value !== "string") throw new Iso27001ScopeError(`Invalid ${field}`);
  return value;
}

function asNullableString(value: unknown, field: string): string | null {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") throw new Iso27001ScopeError(`Invalid ${field}`);
  return value;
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
  if (!isRecord(value) || typeof value.id !== "string" || typeof value.displayName !== "string") {
    throw new Iso27001ScopeError("Invalid person record");
  }
  const checked = personOf(value, memberId ?? value.id);
  if (!checked) throw new Iso27001ScopeError("Person record mismatch");
  return checked;
}

function decodePersonNullable(value: unknown, memberId?: string | null): PersonRef | null {
  if (value === null || value === undefined) return null;
  return decodePersonRequired(value, memberId ?? undefined);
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

async function parseErrorResponse(response: Response): Promise<Iso27001ApiError | IndependentApproverRequiredError> {
  const payload: unknown = await response.json().catch(() => undefined);
  const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined;
  const annexACodes = isRecord(payload) && Array.isArray(payload.annexACodes)
    ? payload.annexACodes.filter((entry): entry is string => typeof entry === "string")
    : [];
  if (response.status === 403 && code === "independent_approver_required") {
    return new IndependentApproverRequiredError();
  }
  return new Iso27001ApiError(response.status, code, annexACodes);
}

async function requestScopedJson(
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
  if (!isRecord(value) || !isTimestamp(value.asOf) || !isIsoDate(value.judgedOn)) {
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
    || !isPositiveId(value.id)
    || !isPositiveInt(value.versionNumber)
    || typeof value.status !== "string"
    || !SOA_STATUSES.has(value.status)
    || !isPositiveInt(value.revision)
    || !isTimestamp(value.createdAt)
    || !isTimestamp(value.updatedAt)
  ) {
    throw new Iso27001ScopeError("Invalid SoA version header");
  }
  const createdByMemberId = asString(value.createdByMemberId, "createdByMemberId");
  const updatedByMemberId = asString(value.updatedByMemberId, "updatedByMemberId");
  const approvedByMemberId = asNullableString(value.approvedByMemberId, "approvedByMemberId");
  const approvedAt = asNullableString(value.approvedAt, "approvedAt");
  if (approvedAt !== null && !isTimestamp(approvedAt)) {
    throw new Iso27001ScopeError("Invalid approvedAt");
  }
  return {
    id: value.id,
    versionNumber: value.versionNumber,
    status: value.status as Iso27001SoaStatus,
    title: asString(value.title, "title"),
    edition: asString(value.edition, "edition"),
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
    approvalNote: asNullableString(value.approvalNote, "approvalNote"),
    contentDigest: asNullableString(value.contentDigest, "contentDigest"),
    seededFromAdopted: asBool(value.seededFromAdopted, "seededFromAdopted"),
  };
}

function decodeSoaLinkedControl(value: unknown): SoaLinkedControl {
  if (!isRecord(value) || !isPositiveId(value.controlId) || !isPositiveInt(value.controlRevision)) {
    throw new Iso27001ScopeError("Invalid SoA linked control");
  }
  return {
    controlId: value.controlId,
    controlRevision: value.controlRevision,
    controlTitle: asString(value.controlTitle, "controlTitle"),
    ...(typeof value.evidenceDefined === "boolean" || value.evidenceDefined === null
      ? { evidenceDefined: value.evidenceDefined }
      : {}),
    ...(typeof value.readinessState === "string" || value.readinessState === null
      ? { readinessState: value.readinessState }
      : {}),
  };
}

function decodeSuggestedExclusion(value: unknown): SuggestedExclusion | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value)) throw new Iso27001ScopeError("Invalid suggestedExclusion");
  return {
    starterControlId: asString(value.starterControlId, "starterControlId"),
    rationale: asString(value.rationale, "rationale"),
    flipTrigger: asString(value.flipTrigger, "flipTrigger"),
  };
}

export function decodeSoaEntry(value: unknown): Iso27001SoaEntry {
  if (!isRecord(value) || !isPositiveInt(value.position) || !Array.isArray(value.linkedControls)) {
    throw new Iso27001ScopeError("Invalid SoA entry");
  }
  const rawImpl = value.implementationStatus;
  let implementationStatus: ImplementationStatus | null = null;
  if (rawImpl !== null && rawImpl !== undefined) {
    if (typeof rawImpl !== "string" || !IMPLEMENTATION_STATUSES.has(rawImpl)) {
      throw new Iso27001ScopeError("Invalid implementationStatus");
    }
    implementationStatus = rawImpl as ImplementationStatus;
  }
  return {
    annexACode: asString(value.annexACode, "annexACode"),
    annexATitle: asString(value.annexATitle, "annexATitle"),
    domain: asString(value.domain, "domain"),
    position: value.position,
    applicable: asBool(value.applicable, "applicable"),
    justification: asNullableString(value.justification, "justification"),
    implementationStatus,
    linkedControls: value.linkedControls.map(decodeSoaLinkedControl),
    suggestedExclusion: decodeSuggestedExclusion(value.suggestedExclusion),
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
  if (typeof value !== "string" || !RISK_LEVELS.has(value)) {
    throw new Iso27001ScopeError("Invalid risk level");
  }
  return value as RiskLevel;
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
  if (!isRecord(value) || !isPositiveInt(value.revision) || !isTimestamp(value.updatedAt)) {
    throw new Iso27001ScopeError("Invalid risk assessment method");
  }
  const updatedByMemberId = asString(value.updatedByMemberId, "updatedByMemberId");
  return {
    revision: value.revision,
    title: asString(value.title, "title"),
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
    || !isPositiveId(value.id)
    || !isTimestamp(value.capturedAt)
    || !isIsoDate(value.capturedOn)
  ) {
    throw new Iso27001ScopeError("Invalid risk assessment snapshot header");
  }
  const capturedByMemberId = asString(value.capturedByMemberId, "capturedByMemberId");
  return {
    id: value.id,
    title: asString(value.title, "title"),
    notes: asNullableString(value.notes, "notes"),
    capturedAt: value.capturedAt,
    capturedOn: value.capturedOn,
    capturedByMemberId,
    capturedBy: decodePersonRequired(value.capturedBy, capturedByMemberId),
    riskCount: asCount(value.riskCount, "riskCount"),
    hasMethod: asBool(value.hasMethod, "hasMethod"),
    contentDigest: asString(value.contentDigest, "contentDigest"),
  };
}

function decodeRiskTreatment(value: unknown): RiskTreatment | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || typeof value.strategy !== "string" || !RISK_STRATEGIES.has(value.strategy)) {
    throw new Iso27001ScopeError("Invalid risk treatment");
  }
  return {
    strategy: value.strategy as RiskTreatmentStrategy,
    rationale: asString(value.rationale, "treatment.rationale"),
  };
}

function decodeRiskAcceptanceDecision(value: unknown): RiskAcceptanceDecision | null {
  if (value === null || value === undefined) return null;
  if (
    !isRecord(value)
    || typeof value.decision !== "string"
    || !ACCEPTANCE_DECISIONS.has(value.decision)
    || !isTimestamp(value.decidedAt)
  ) {
    throw new Iso27001ScopeError("Invalid risk acceptance decision");
  }
  const decidedByMemberId = asString(value.decidedByMemberId, "decidedByMemberId");
  return {
    decision: value.decision as RiskAcceptanceDecision["decision"],
    reason: asString(value.reason, "decision.reason"),
    decidedAt: value.decidedAt,
    decidedByMemberId,
    decidedBy: decodePersonRequired(value.decidedBy, decidedByMemberId),
    singleOperator: asBool(value.singleOperator, "singleOperator"),
  };
}

function decodeRiskAcceptance(value: unknown): RiskAcceptance | null {
  if (value === null || value === undefined) return null;
  if (
    !isRecord(value)
    || !isPositiveId(value.id)
    || !isPositiveInt(value.riskRevision)
    || typeof value.reasonCode !== "string"
    || !ACCEPTANCE_REASONS.has(value.reasonCode)
    || !isIsoDate(value.reviewOn)
    || !isTimestamp(value.proposedAt)
    || typeof value.state !== "string"
    || !ACCEPTANCE_STATES.has(value.state)
  ) {
    throw new Iso27001ScopeError("Invalid risk acceptance");
  }
  const proposedByMemberId = asString(value.proposedByMemberId, "proposedByMemberId");
  return {
    id: value.id,
    riskRevision: value.riskRevision,
    reasonCode: value.reasonCode as RiskAcceptanceReason,
    reason: asString(value.reason, "acceptance.reason"),
    reviewOn: value.reviewOn,
    proposedAt: value.proposedAt,
    proposedByMemberId,
    proposedBy: decodePersonRequired(value.proposedBy, proposedByMemberId),
    state: value.state as RiskAcceptanceState,
    decision: decodeRiskAcceptanceDecision(value.decision),
  };
}

function decodeFrozenOwnerAcceptance(value: unknown): FrozenRiskOwnerAcceptance | null {
  if (value === null || value === undefined) return null;
  if (!isRecord(value) || !isPositiveInt(value.riskRevision) || !isTimestamp(value.acceptedAt)) {
    throw new Iso27001ScopeError("Invalid owner acceptance");
  }
  const acceptedByMemberId = asString(value.acceptedByMemberId, "acceptedByMemberId");
  return {
    riskRevision: value.riskRevision,
    acceptedAt: value.acceptedAt,
    acceptedByMemberId,
    acceptedBy: decodePersonRequired(value.acceptedBy, acceptedByMemberId),
  };
}

function decodeFrozenScopeEntry(value: unknown): FrozenScopeEntry {
  if (!isRecord(value) || typeof value.kind !== "string" || !SCOPE_KINDS.has(value.kind)) {
    throw new Iso27001ScopeError("Invalid frozen scope entry");
  }
  return {
    id: asString(value.id, "scopeEntry.id"),
    kind: value.kind as FrozenScopeEntry["kind"],
    name: asString(value.name, "scopeEntry.name"),
  };
}

function decodeFrozenTreatmentItem(value: unknown): FrozenTreatmentItem {
  if (
    !isRecord(value)
    || !isPositiveId(value.id)
    || !isIsoDate(value.dueOn)
    || typeof value.status !== "string"
    || !TREATMENT_ITEM_STATUSES.has(value.status)
  ) {
    throw new Iso27001ScopeError("Invalid frozen treatment item");
  }
  const ownerMemberId = asString(value.ownerMemberId, "ownerMemberId");
  const completedAt = asNullableString(value.completedAt, "completedAt");
  if (completedAt !== null && !isTimestamp(completedAt)) {
    throw new Iso27001ScopeError("Invalid completedAt");
  }
  return {
    id: value.id,
    title: asString(value.title, "treatmentItem.title"),
    description: asNullableString(value.description, "treatmentItem.description"),
    ownerMemberId,
    owner: decodePersonRequired(value.owner, ownerMemberId),
    dueOn: value.dueOn,
    status: value.status as RiskTreatmentItemStatus,
    overdueAsOfCapture: asBool(value.overdueAsOfCapture, "overdueAsOfCapture"),
    controlId: asNullableString(value.controlId, "controlId"),
    controlTitle: asNullableString(value.controlTitle, "controlTitle"),
    completedAt,
  };
}

function decodeFrozenLinkedControl(value: unknown): FrozenLinkedControl {
  if (
    !isRecord(value)
    || !isPositiveId(value.controlId)
    || !isPositiveInt(value.controlRevision)
    || !Array.isArray(value.annexACitations)
  ) {
    throw new Iso27001ScopeError("Invalid frozen linked control");
  }
  return {
    controlId: value.controlId,
    controlRevision: value.controlRevision,
    controlTitle: asString(value.controlTitle, "controlTitle"),
    annexACitations: value.annexACitations.map((code) => asString(code, "annexACitation")),
  };
}

function decodeFrozenRiskEntry(value: unknown): FrozenRiskEntry {
  if (
    !isRecord(value)
    || !isPositiveId(value.riskId)
    || !isPositiveInt(value.riskRevision)
    || !Array.isArray(value.scopeEntries)
    || !Array.isArray(value.annexACodes)
    || !Array.isArray(value.treatmentItems)
    || !Array.isArray(value.linkedControls)
  ) {
    throw new Iso27001ScopeError("Invalid frozen risk entry");
  }
  const ownerMemberId = asString(value.ownerMemberId, "ownerMemberId");
  return {
    riskId: value.riskId,
    riskRevision: value.riskRevision,
    title: asString(value.title, "risk.title"),
    riskStatement: asString(value.riskStatement, "riskStatement"),
    ownerMemberId,
    owner: decodePersonRequired(value.owner, ownerMemberId),
    scopeEntries: value.scopeEntries.map(decodeFrozenScopeEntry),
    likelihood: decodeRiskLevelNullable(value.likelihood),
    impact: decodeRiskLevelNullable(value.impact),
    residualLikelihood: decodeRiskLevelNullable(value.residualLikelihood),
    residualImpact: decodeRiskLevelNullable(value.residualImpact),
    treatment: decodeRiskTreatment(value.treatment),
    annexACodes: value.annexACodes.map((code) => asString(code, "annexACode")),
    treatmentItems: value.treatmentItems.map(decodeFrozenTreatmentItem),
    linkedControls: value.linkedControls.map(decodeFrozenLinkedControl),
    acceptance: decodeRiskAcceptance(value.acceptance),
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
  const methodUpdatedAt = asNullableString(value.methodUpdatedAt, "methodUpdatedAt");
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
    if (typeof value.readinessState !== "string" || !REQUIREMENT_READINESS.has(value.readinessState)) {
      throw new Iso27001ScopeError("Invalid clause readinessState");
    }
    readinessState = value.readinessState as RequirementReadiness;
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
        section: asNullableString(link.section, "link.section"),
        count: asCount(link.count, "link.count"),
      };
    }),
  };
}

function decodeTraceabilityRow(value: unknown): TraceabilityRow {
  if (
    !isRecord(value)
    || !isPositiveId(value.riskId)
    || !isPositiveInt(value.riskRevision)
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
    treatmentRationale: asNullableString(value.treatmentRationale, "treatmentRationale"),
    treatmentItems: value.treatmentItems.map((item): TraceTreatmentItem => {
      if (
        !isRecord(item)
        || !isPositiveId(item.id)
        || !isIsoDate(item.dueOn)
        || typeof item.status !== "string"
        || !TREATMENT_ITEM_STATUSES.has(item.status)
      ) {
        throw new Iso27001ScopeError("Invalid trace treatment item");
      }
      return {
        id: item.id,
        title: asString(item.title, "traceItem.title"),
        owner: decodePersonRequired(item.owner),
        dueOn: item.dueOn,
        status: item.status as RiskTreatmentItemStatus,
        overdue: asBool(item.overdue, "traceItem.overdue"),
      };
    }),
    controls: value.controls.map((node): TraceControlNode => {
      if (
        !isRecord(node)
        || !isPositiveId(node.controlId)
        || !isPositiveInt(node.controlRevision)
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
          if (!isRecord(policy) || !isPositiveId(policy.policyId) || !isPositiveInt(policy.revision) || !isIsoDate(policy.effectiveFrom)) {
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
              || !isPositiveId(item.id)
              || typeof item.state !== "string"
              || !EVIDENCE_ITEM_STATES.has(item.state)
            ) {
              throw new Iso27001ScopeError("Invalid trace evidence item");
            }
            return {
              id: item.id,
              name: asString(item.name, "evidenceItem.name"),
              state: item.state as EvidenceItemState,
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
            if (!isRecord(doc) || !isPositiveId(doc.documentId) || !isPositiveInt(doc.version) || !isIsoDate(doc.evidenceOn)) {
              throw new Iso27001ScopeError("Invalid trace document");
            }
            return {
              documentId: doc.documentId,
              version: doc.version,
              title: asString(doc.title, "document.title"),
              evidenceOn: doc.evidenceOn,
            };
          }),
          manualEvidence: node.evidence.manualEvidence.map((item): TraceManualEvidence => {
            if (!isRecord(item) || !isPositiveId(item.id) || !isPositiveId(item.controlId) || !isIsoDate(item.evidenceOn)) {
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
    || typeof value.kind !== "string"
    || !GAP_KINDS.has(value.kind)
    || typeof value.severity !== "string"
    || !GAP_SEVERITIES.has(value.severity)
  ) {
    throw new Iso27001ScopeError("Invalid ISMS gap");
  }
  return {
    id: asString(value.id, "gap.id"),
    kind: value.kind as IsmsGapKind,
    severity: value.severity as IsmsGapSeverity,
    referenceCode: asNullableString(value.referenceCode, "gap.referenceCode"),
    title: asString(value.title, "gap.title"),
    detail: asString(value.detail, "gap.detail"),
    targetKind: asString(value.targetKind, "gap.targetKind"),
    targetId: asString(value.targetId, "gap.targetId"),
    secondaryId: asNullableString(value.secondaryId, "gap.secondaryId"),
  };
}

function decodeReviewerDisposition(value: unknown): IsmsReviewerDisposition {
  if (
    !isRecord(value)
    || typeof value.targetKind !== "string"
    || !REVIEWER_TARGET_KINDS.has(value.targetKind)
    || typeof value.disposition !== "string"
    || !RECORDED_DISPOSITIONS.has(value.disposition)
    || !isTimestamp(value.recordedAt)
  ) {
    throw new Iso27001ScopeError("Invalid reviewer disposition");
  }
  return {
    engagementId: asString(value.engagementId, "engagementId"),
    engagementTitle: asString(value.engagementTitle, "engagementTitle"),
    assuranceType: asString(value.assuranceType, "assuranceType"),
    targetKind: value.targetKind as IsmsReviewerTargetKind,
    targetId: asString(value.targetId, "targetId"),
    targetTitle: asString(value.targetTitle, "targetTitle"),
    disposition: value.disposition as RecordedDisposition,
    rationale: asNullableString(value.rationale, "rationale"),
    recordedAt: value.recordedAt,
    reviewer: decodePersonRequired(value.reviewer),
  };
}

export function decodeIsmsObjective(value: unknown): IsmsObjective {
  if (
    !isRecord(value)
    || !isPositiveId(value.id)
    || !isIsoDate(value.targetOn)
    || typeof value.status !== "string"
    || !OBJECTIVE_STATUSES.has(value.status)
    || !Array.isArray(value.linkedControlIds)
    || !isPositiveInt(value.revision)
    || !isTimestamp(value.createdAt)
    || !isTimestamp(value.updatedAt)
  ) {
    throw new Iso27001ScopeError("Invalid ISMS objective");
  }
  const ownerMemberId = asString(value.ownerMemberId, "ownerMemberId");
  const createdByMemberId = asString(value.createdByMemberId, "createdByMemberId");
  const updatedByMemberId = asString(value.updatedByMemberId, "updatedByMemberId");
  return {
    id: value.id,
    title: asString(value.title, "objective.title"),
    description: asString(value.description, "objective.description"),
    measurementMethod: asString(value.measurementMethod, "objective.measurementMethod"),
    targetOn: value.targetOn,
    ownerMemberId,
    owner: decodePersonRequired(value.owner, ownerMemberId),
    ownerActive: asBool(value.ownerActive, "ownerActive"),
    status: value.status as IsmsObjectiveStatus,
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

export function triggerFileDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1_000);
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
  const nextBefore = asNullableString(record.nextBefore, "nextBefore");
  if (nextBefore !== null && !isPositiveId(nextBefore)) throw new Iso27001ScopeError("Invalid nextBefore");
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
  if (!Array.isArray(record.entries)) throw new Iso27001ScopeError("Invalid SoA detail entries");
  return {
    access: verifiedAccess,
    version: decodeSoaHeader(record.version),
    entries: record.entries.map(decodeSoaEntry),
  };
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
  if (!Array.isArray(record.entries)) throw new Iso27001ScopeError("Invalid created SoA draft");
  return {
    access: verifiedAccess,
    version: decodeSoaHeader(record.version),
    entries: record.entries.map(decodeSoaEntry),
  };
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
  if (!Array.isArray(record.entries)) throw new Iso27001ScopeError("Invalid seeded SoA draft");
  return {
    access: verifiedAccess,
    version: decodeSoaHeader(record.version),
    entries: record.entries.map(decodeSoaEntry),
  };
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
  if (!Array.isArray(record.entries)) throw new Iso27001ScopeError("Invalid updated SoA draft");
  return {
    access: verifiedAccess,
    version: decodeSoaHeader(record.version),
    entries: record.entries.map(decodeSoaEntry),
  };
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
  if (!Array.isArray(record.entries)) throw new Iso27001ScopeError("Invalid approved SoA");
  return {
    access: verifiedAccess,
    version: decodeSoaHeader(record.version),
    entries: record.entries.map(decodeSoaEntry),
  };
}

export async function exportIso27001SoaVersion(
  access: WorkspaceAccess,
  id: string,
  versionNumber: number,
  signal: AbortSignal,
): Promise<DownloadedExport> {
  const body: ExportIso27001SoaRequestBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
  };
  const response = await fetch(`${SOA_PATH}/${encodeURIComponent(id)}/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  signal.throwIfAborted();
  if (!response.ok) throw await parseErrorResponse(response);
  const blob = await response.blob();
  signal.throwIfAborted();
  const filename = parseAttachmentFilename(
    response.headers.get("content-disposition"),
    `iso-27001-soa-v${versionNumber}.json`,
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
  const nextBefore = asNullableString(record.nextBefore, "nextBefore");
  if (nextBefore !== null && !isPositiveId(nextBefore)) throw new Iso27001ScopeError("Invalid nextBefore");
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
  signal: AbortSignal,
): Promise<DownloadedExport> {
  const body: ExportRiskSnapshotRequestBody = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
  };
  const response = await fetch(`${RISK_SNAPSHOTS_PATH}/${encodeURIComponent(id)}/export`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  signal.throwIfAborted();
  if (!response.ok) throw await parseErrorResponse(response);
  const blob = await response.blob();
  signal.throwIfAborted();
  const filename = parseAttachmentFilename(
    response.headers.get("content-disposition"),
    `risk-assessment-snapshot-${id}.json`,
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
  const nextBefore = asNullableString(record.nextBefore, "nextBefore");
  if (nextBefore !== null && !isPositiveId(nextBefore)) throw new Iso27001ScopeError("Invalid nextBefore");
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
