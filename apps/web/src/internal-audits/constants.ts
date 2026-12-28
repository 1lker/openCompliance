import { severityDays, type WorkspacePeriods } from "../shared/workspacePeriods";
import { auditText } from "../i18n/audit-review";
import { translate } from "../i18n/incidents-actions-registers";
import type {
  FindingGrade,
  InternalAuditStatus,
  ManagementReviewDecisionCategory,
  ManagementReviewInputKey,
  ManagementReviewInputStatus,
  ManagementReviewStatus,
  NonconformitySourceKind,
  NonconformityStatus,
  Severity,
} from "./types";

/** Shared field length and selection caps matching backend governance & control_register limits. */
export {
  EXTERNAL_CODE_MAX as GOVERNANCE_CLAUSE_REF_MAX,
  SELECTION_LIST_MAX as GOVERNANCE_MAX_SELECTIONS,
  TEXT_MAX as GOVERNANCE_TEXT_MAX,
  TITLE_MAX as GOVERNANCE_TITLE_MAX,
} from "../shared/limits";

export const AUDIT_STATUS_LABELS: Record<InternalAuditStatus, string> = {
  get planned() { return auditText("planned"); },
  get in_progress() { return auditText("inProgress"); },
  get completed() { return auditText("completed"); },
};

export const FINDING_GRADE_LABELS: Record<FindingGrade, string> = {
  get major_nonconformity() { return auditText("majorNonconformity"); },
  get minor_nonconformity() { return auditText("minorNonconformity"); },
  get observation() { return auditText("observation"); },
  get opportunity() { return auditText("opportunityForImprovement"); },
};

export const REVIEW_STATUS_LABELS: Record<ManagementReviewStatus, string> = {
  get draft() { return auditText("draft"); },
  get completed() { return auditText("completed"); },
};

export const REVIEW_INPUT_STATUS_LABELS: Record<ManagementReviewInputStatus, string> = {
  get pending() { return auditText("pending"); },
  get addressed() { return auditText("addressed"); },
  get not_applicable() { return auditText("notApplicable"); },
};

export const NONCONFORMITY_STATUS_LABELS: Record<NonconformityStatus, string> = {
  get open() { return translate("open"); },
  get action_completed() { return translate("actionCompleted"); },
  get closed() { return translate("closed"); },
};

export const NONCONFORMITY_SOURCE_LABELS: Record<NonconformitySourceKind, string> = {
  get internal_audit() { return translate("internalAudit"); },
  get external_audit() { return translate("externalAudit"); },
  get incident() { return translate("incident"); },
  get failed_check() { return translate("failedCheck"); },
  get review() { return translate("managementReview"); },
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  get critical() { return translate("critical"); },
  get high() { return translate("high"); },
  get medium() { return translate("medium"); },
  get low() { return translate("low"); },
};

/** Canonical 8 ISO/IEC 27001:2022 clause 9.3.2 governance review inputs (written in Open Compliance's own words). */
export const MANAGEMENT_REVIEW_INPUTS: readonly {
  key: ManagementReviewInputKey;
  order: number;
  topic: string;
  guidance: string;
}[] = [
  {
    key: "prior_actions",
    order: 1,
    get topic() { return auditText("followUpOnActionsFromPriorManagementReviews"); },
    get guidance() { return auditText("openAndClosedDecisionsFromPreviousManagementReview"); },
  },
  {
    key: "context_and_scope_changes",
    order: 2,
    get topic() { return auditText("changesInBusinessContextScopeAndInterestedParty"); },
    get guidance() { return auditText("programScopeChangesNewProductsOrRegionsContract"); },
  },
  {
    key: "performance_and_control_health",
    order: 3,
    get topic() { return auditText("programPerformanceMetricsAndControlHealth"); },
    get guidance() { return auditText("checkPassAndFailTrendsOverdueEvidenceRequests"); },
  },
  {
    key: "incidents_and_exercises",
    order: 4,
    get topic() { return auditText("securityIncidentsDataBreachesRequestsAndExerciseOutcomes"); },
    get guidance() { return auditText("incidentSummariesBreachReviewsDataSubjectRequestDeadlines"); },
  },
  {
    key: "audit_results_and_nonconformities",
    order: 5,
    get topic() { return auditText("internalAndExternalAuditResultsNonconformitiesAndCorrective"); },
    get guidance() { return auditText("latestInternalAuditReportExternalAuditExceptionsAnd"); },
  },
  {
    key: "risk_assessment_and_exceptions",
    order: 6,
    get topic() { return auditText("riskAssessmentResultsRiskTreatmentPlanAndActive"); },
    get guidance() { return auditText("highRisksRiskAcceptancesStatementOfApplicabilityUpdates"); },
  },
  {
    key: "supplier_security",
    order: 7,
    get topic() { return auditText("thirdPartyAndSupplierSecurityStatus"); },
    get guidance() { return auditText("criticalVendorReviewsOverdueAssessmentsAndSubprocessorChanges"); },
  },
  {
    key: "stakeholder_feedback_and_improvement",
    order: 8,
    get topic() { return auditText("stakeholderFeedbackResourceNeedsAndContinualImprovementDecisions"); },
    get guidance() { return auditText("customerAuditFeedbackStaffingOrToolingBudgetRequests"); },
  },
];

export const MANAGEMENT_REVIEW_INPUT_BY_KEY = Object.fromEntries(
  MANAGEMENT_REVIEW_INPUTS.map((item) => [item.key, item]),
) as Record<ManagementReviewInputKey, (typeof MANAGEMENT_REVIEW_INPUTS)[number]>;

/** Clause 9.3.3 output categories recorded in management reviews. */
export const DECISION_CATEGORY_LABELS: Record<ManagementReviewDecisionCategory, string> = {
  get continual_improvement() { return auditText("continualImprovement"); },
  get isms_changes() { return auditText("ismsScopePolicyOrStatementOfApplicabilityChanges"); },
  get resource_allocation() { return auditText("resourceStaffingOrToolingAllocation"); },
  get general() { return auditText("generalLeadershipDecision"); },
};

export function isReadyForEffectivenessReview(
  memberId: string,
  nc: { status: NonconformityStatus; ownerMemberId: string; correctiveAction: string | null },
  reportedDone: { by: { id: string }; owner: { id: string } } | null,
): boolean {
  return nc.status === "action_completed"
    && nc.ownerMemberId !== memberId
    && reportedDone?.by.id !== memberId
    && reportedDone?.owner.id !== memberId
    && Boolean(nc.correctiveAction?.trim());
}

export function defaultDueDateForSeverity(discoveredOn: string, severity: Severity, periods: WorkspacePeriods): string {
  const days = severityDays(periods, severity);
  const parsed = new Date(`${discoveredOn}T00:00:00Z`);
  if (!Number.isFinite(parsed.getTime())) return discoveredOn;
  parsed.setUTCDate(parsed.getUTCDate() + days);
  return parsed.toISOString().slice(0, 10);
}

export function todayUtcDate(): string {
  return new Date().toISOString().slice(0, 10);
}
