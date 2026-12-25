import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import type { PersonRecord } from "../ui/Person";

export type GovernanceSection = "audits" | "reviews" | "corrective-actions";

export type CadenceState = "not_set" | "overdue" | "due_soon" | "upcoming";

export type CadenceSchedule = {
  intervalMonths: number | null;
  nextDueOn: string | null;
  lastCompletedOn: string | null;
  state: CadenceState;
};

export type GovernanceCadence = {
  access: WorkspaceAccess;
  internalAudit: CadenceSchedule;
  managementReview: CadenceSchedule;
  effectivenessCheckDays: number | null;
  dueSoonDays: number | null;
  asOf: string;
  updatedAt: string | null;
  updatedBy: PersonRecord | null;
};

export type UpdateCadenceInput = {
  /** `updatedAt` as it was read, null when nobody had set a cadence; refused with `revision_changed` when it is not that now. */
  expectedUpdatedAt: string | null;
  internalAuditIntervalMonths: number | null;
  internalAuditNextDueOn: string | null;
  managementReviewIntervalMonths: number | null;
  managementReviewNextDueOn: string | null;
  effectivenessCheckDays: number | null;
};

export type InternalAuditStatus = "planned" | "in_progress" | "completed";
export type FindingGrade = "major_nonconformity" | "minor_nonconformity" | "observation" | "opportunity";

export type IndependenceConflictControl = {
  controlId: string;
  title: string;
  owner: PersonRecord | null;
};

export type AuditedControlRef = {
  id: string;
  title: string;
  ownerMemberId: string;
  owner: PersonRecord | null;
  independenceConflict: boolean;
};

export type AuditScopeEntryRef = {
  id: string;
  kind: string;
  name: string;
};

export type InternalAuditFinding = {
  id: string;
  auditId: string;
  auditRevision: number;
  grade: FindingGrade;
  title: string;
  description: string;
  controlId: string | null;
  controlTitle: string | null;
  clauseRef: string | null;
  nonconformityIds: string[];
  recordedByMemberId: string;
  recordedBy: PersonRecord | null;
  recordedAt: string;
};

export type InternalAudit = {
  id: string;
  revision: number;
  title: string;
  scope: string;
  criteria: string;
  frameworkCodes: string[];
  plannedDate: string;
  status: InternalAuditStatus;
  overdue: boolean;
  auditorMemberId: string | null;
  auditor: PersonRecord | null;
  auditorName: string;
  auditorAffiliation: string | null;
  independenceNote: string;
  independenceConflictControlIds: string[];
  independenceConflictReason: string | null;
  independenceAcknowledgedByMemberId: string | null;
  independenceAcknowledgedBy: PersonRecord | null;
  independenceAcknowledgedAt: string | null;
  testingGuardrails: string | null;
  auditDate: string | null;
  areasCovered: string | null;
  evidenceReviewed: string | null;
  summary: string | null;
  completedByMemberId: string | null;
  completedBy: PersonRecord | null;
  completedAt: string | null;
  createdByMemberId: string;
  createdBy: PersonRecord | null;
  createdAt: string;
  revisedByMemberId: string;
  revisedBy: PersonRecord | null;
  revisedAt: string;
  findingCount: number;
  auditedControlIds: string[] | null;
  scopeEntryIds: string[] | null;
};

export type InternalAuditPage = {
  access: WorkspaceAccess;
  audits: InternalAudit[];
  total: number;
  nextBefore: string | null;
};

export type SelectedInternalAudit = InternalAudit & {
  findings: InternalAuditFinding[];
};

export type InternalAuditDetail = {
  access: WorkspaceAccess;
  audit: InternalAudit;
  auditedControls: AuditedControlRef[];
  scopeEntries: AuditScopeEntryRef[];
  findings: InternalAuditFinding[];
  revisionCount: number;
};

export type InternalAuditRevisionsPage = {
  access: WorkspaceAccess;
  revisions: InternalAudit[];
  nextBefore: string | null;
};

export type SaveInternalAuditInput = {
  title: string;
  scope: string;
  criteria: string;
  frameworkCodes: string[];
  scopeEntryIds: string[];
  plannedDate: string;
  status: InternalAuditStatus;
  auditorMemberId: string | null;
  auditorName: string;
  auditorAffiliation: string | null;
  auditedControlIds: string[];
  independenceNote: string;
  independenceConflictReason: string | null;
  testingGuardrails: string | null;
  auditDate: string | null;
  areasCovered: string | null;
  evidenceReviewed: string | null;
  summary: string | null;
};

export type RecordFindingInput = {
  grade: FindingGrade;
  title: string;
  description: string;
  controlId: string | null;
  clauseRef: string | null;
};

export type ManagementReviewStatus = "draft" | "completed";
export type ManagementReviewInputStatus = "pending" | "addressed" | "not_applicable";
export type ManagementReviewInputKey =
  | "prior_actions"
  | "context_and_scope_changes"
  | "performance_and_control_health"
  | "incidents_and_exercises"
  | "audit_results_and_nonconformities"
  | "risk_assessment_and_exceptions"
  | "supplier_security"
  | "stakeholder_feedback_and_improvement";

export type ManagementReviewDecisionCategory =
  | "continual_improvement"
  | "isms_changes"
  | "resource_allocation"
  | "general";

export type ManagementReviewAttendee = {
  memberId?: string | null;
  name: string;
  roleTitle: string;
};

export type ManagementReviewInputItem = {
  key: ManagementReviewInputKey;
  status: ManagementReviewInputStatus;
  summary?: string | null;
  notApplicableReason?: string | null;
};

export type ManagementReviewDecision = {
  category: ManagementReviewDecisionCategory;
  summary: string;
};

export type ManagementReviewActionStatus = "open" | "completed";

export type ManagementReviewAction = {
  id: string;
  reviewId: string;
  title: string;
  description: string | null;
  ownerMemberId: string;
  owner: PersonRecord | null;
  dueOn: string;
  overdue: boolean;
  status: ManagementReviewActionStatus;
  completedByMemberId: string | null;
  completedBy: PersonRecord | null;
  completedAt: string | null;
  createdByMemberId: string;
  createdBy: PersonRecord | null;
  createdAt: string;
};

export type LinkedAuditSummary = {
  id: string;
  title: string;
  status: InternalAuditStatus;
  plannedDate: string;
  auditDate: string | null;
};

export type LinkedNonconformitySummary = {
  id: string;
  title: string;
  status: NonconformityStatus;
  severity: Severity;
  dueOn: string;
  overdue: boolean;
};

export type ManagementReview = {
  id: string;
  revision: number;
  title: string;
  reviewDate: string;
  status: ManagementReviewStatus;
  overdue: boolean;
  attendees: ManagementReviewAttendee[];
  inputs: ManagementReviewInputItem[];
  addressedCount: number;
  notApplicableCount: number;
  pendingCount: number;
  decisions: ManagementReviewDecision[];
  summary: string | null;
  completedByMemberId: string | null;
  completedBy: PersonRecord | null;
  completedAt: string | null;
  createdByMemberId: string;
  createdBy: PersonRecord | null;
  createdAt: string;
  revisedByMemberId: string;
  revisedBy: PersonRecord | null;
  revisedAt: string;
  actionsCount: number | null;
  openActionsCount: number | null;
  internalAuditIds: string[] | null;
  nonconformityIds: string[] | null;
};

export type ManagementReviewPage = {
  access: WorkspaceAccess;
  reviews: ManagementReview[];
  total: number;
  nextBefore: string | null;
};

export type SelectedManagementReview = ManagementReview & {
  actions: ManagementReviewAction[];
  linkedAudits: LinkedAuditSummary[];
  linkedNonconformities: LinkedNonconformitySummary[];
};

export type ManagementReviewDetail = {
  access: WorkspaceAccess;
  review: ManagementReview;
  actions: ManagementReviewAction[];
  linkedAudits: LinkedAuditSummary[];
  linkedNonconformities: LinkedNonconformitySummary[];
  revisionCount: number;
};

export type ManagementReviewRevisionsPage = {
  access: WorkspaceAccess;
  revisions: ManagementReview[];
  nextBefore: string | null;
};

export type SaveManagementReviewInput = {
  title: string;
  reviewDate: string;
  attendees: ManagementReviewAttendee[];
  inputs: ManagementReviewInputItem[];
  decisions: ManagementReviewDecision[];
  summary: string | null;
  internalAuditIds: string[];
  nonconformityIds: string[];
};

export type AddReviewActionInput = {
  title: string;
  description: string | null;
  ownerMemberId: string;
  dueOn: string;
};

export type NonconformitySourceKind =
  | "internal_audit"
  | "external_audit"
  | "incident"
  | "failed_check"
  | "review";

export type NonconformityStatus = "open" | "action_completed" | "closed";
export type Severity = "critical" | "high" | "medium" | "low";
export type EffectivenessOutcome = "effective" | "not_effective";

export type EffectivenessReview = {
  id: string;
  nonconformityId: string;
  nonconformityRevision: number;
  reviewedOwnerMemberId: string;
  reviewedOwner: PersonRecord | null;
  reviewerMemberId: string;
  reviewer: PersonRecord | null;
  reviewedOn: string;
  outcome: EffectivenessOutcome;
  notes: string;
  evidenceDocumentId: string | null;
  evidenceDocumentVersion: number | null;
  recordedAt: string;
};

export type NonconformityEngagementSource = {
  engagementId: string;
  engagementTitle: string;
  feedbackId: string;
  selectionKind: string;
  selectionLabel: string;
  auditor: PersonRecord | null;
  recordedAt: string;
};

export type Nonconformity = {
  id: string;
  revision: number;
  remediationTaskId: string | null;
  sourceKind: NonconformitySourceKind;
  title: string;
  description: string;
  correction: string | null;
  rootCause: string | null;
  correctiveAction: string | null;
  severity: Severity;
  ownerMemberId: string;
  owner: PersonRecord | null;
  discoveredOn: string;
  defaultDueOn: string;
  dueOn: string;
  dueReason: string | null;
  overdue: boolean;
  status: NonconformityStatus;
  controlId: string | null;
  controlTitle: string | null;
  internalAuditId: string | null;
  internalAuditFindingId: string | null;
  auditEngagementId: string | null;
  auditFeedbackId: string | null;
  checkId: string | null;
  managementReviewId: string | null;
  createdByMemberId: string;
  createdBy: PersonRecord | null;
  createdAt: string;
  revisedByMemberId: string;
  revisedBy: PersonRecord | null;
  revisedAt: string;
  effectivenessReviewsCount: number | null;
};

export type NonconformityPage = {
  access: WorkspaceAccess;
  nonconformities: Nonconformity[];
  total: number;
  nextBefore: string | null;
};

export type SelectedNonconformity = Nonconformity & {
  internalAuditSource: NonconformityDetail["internalAuditSource"];
  engagementSource: NonconformityEngagementSource | null;
  checkSource: NonconformityDetail["checkSource"];
  managementReviewSource: NonconformityDetail["managementReviewSource"];
  effectivenessReviews: EffectivenessReview[];
};

export type PinnedGovernanceRead = {
  revision?: number;
  engagementId?: string;
};

export type NonconformityDetail = {
  access: WorkspaceAccess;
  nonconformity: Nonconformity;
  internalAuditSource: {
    auditId: string;
    auditTitle: string;
    findingId: string | null;
    findingTitle: string | null;
  } | null;
  engagementSource: NonconformityEngagementSource | null;
  checkSource: {
    checkId: string;
    title: string | null;
  } | null;
  managementReviewSource: {
    reviewId: string;
    title: string;
  } | null;
  effectivenessReviews: EffectivenessReview[];
  /** Who last reported the action done, and its owner until then; neither can review it, also after a handover. */
  reportedDone: { by: PersonRecord; owner: PersonRecord } | null;
  revisionCount: number;
};

/** A nonconformity as one of its revisions recorded it. */
export type NonconformityRevision = Nonconformity & {
  /** Why the corrective action was handed to its new owner, on the revision a member handover wrote. */
  handover?: { reason: string };
};

export type NonconformityRevisionsPage = {
  access: WorkspaceAccess;
  revisions: NonconformityRevision[];
  nextBefore: string | null;
};

export type CreateNonconformityInput = {
  sourceKind: NonconformitySourceKind;
  title: string;
  description: string;
  correction: string | null;
  rootCause: string | null;
  correctiveAction: string | null;
  severity: Severity;
  ownerMemberId: string;
  discoveredOn: string;
  dueOn?: string | null;
  dueReason?: string | null;
  controlId?: string | null;
  internalAuditId?: string | null;
  internalAuditFindingId?: string | null;
  auditEngagementId?: string | null;
  auditFeedbackId?: string | null;
  checkId?: string | null;
  managementReviewId?: string | null;
};

export type ReviseNonconformityInput = {
  expectedRevision: number;
  title: string;
  description: string;
  correction: string | null;
  rootCause: string | null;
  correctiveAction: string | null;
  ownerMemberId: string;
  dueOn: string;
  dueReason: string | null;
  controlId: string | null;
  status: "open" | "action_completed";
};

export type RecordEffectivenessReviewInput = {
  /** The revision the reviewer read. */
  expectedRevision: number;
  reviewedOn: string;
  outcome: EffectivenessOutcome;
  notes: string;
  evidenceDocumentId?: string | null;
  evidenceDocumentVersion?: number | null;
};

export type EngagementNonconformityInput = {
  title?: string;
  description?: string;
  correction?: string | null;
  rootCause?: string | null;
  correctiveAction?: string | null;
  severity: Severity;
  ownerMemberId: string;
  dueOn?: string | null;
  dueReason?: string | null;
  controlId?: string | null;
};

export class GovernanceScopeError extends ControlScopeError {
  constructor(message = "Governance response did not match the signed-in workspace") {
    super(message);
    this.name = "GovernanceScopeError";
  }
}

export class GovernanceApiError extends ApiError {
  constructor(
    status: number,
    code?: string,
    readonly conflictedControls: readonly IndependenceConflictControl[] = [],
    readonly missingInputKeys: readonly ManagementReviewInputKey[] = [],
  ) {
    super(status, code);
    this.name = "GovernanceApiError";
  }
}
