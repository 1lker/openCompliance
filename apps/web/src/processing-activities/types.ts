import type { components } from "../generated/schema";
import { ApiError } from "../shared/apiError";

export {
  LONG_CONTENT_MAX as POLICY_CONTENT_MAX,
  SELECTION_LIST_MAX as MAX_ENGAGEMENT_SELECTIONS,
  TEXT_MAX,
  TITLE_MAX,
} from "../shared/limits";
export { MAX_WHOLE_NUMBER } from "../test-catalog/settings";
export { CATALOG_PAGE_SIZE } from "../test-catalog/route";

export const PROCESSING_ROLES = [
  "controller",
  "processor",
] as const satisfies readonly components["schemas"]["ProcessingActivityRole"][];
export type ProcessingRole = components["schemas"]["ProcessingActivityRole"];

export const PROCESSING_ACTIVITY_STATUSES = [
  "active",
  "retired",
] as const satisfies readonly components["schemas"]["ProcessingActivityStatus"][];
export type ProcessingActivityStatus = components["schemas"]["ProcessingActivityStatus"];

export const PROCESSING_ACTIVITY_CHANGES = [
  "created",
  "edited",
  "reviewed",
  "owner_changed",
  "review_interval_changed",
  "retired",
  "reactivated",
] as const satisfies readonly components["schemas"]["ProcessingActivityChange"][];
export type ProcessingActivityChange = components["schemas"]["ProcessingActivityChange"];

export const PROCESSING_ACTIVITY_STATUS_FILTERS = ["active", "retired", "all"] as const;
export type ProcessingActivityStatusFilter = (typeof PROCESSING_ACTIVITY_STATUS_FILTERS)[number];

export const LEGAL_BASES = [
  "consent",
  "contract",
  "legal_obligation",
  "vital_interests",
  "public_task",
  "legitimate_interests",
] as const satisfies readonly components["schemas"]["ProcessingLegalBasis"][];
export type LegalBasis = components["schemas"]["ProcessingLegalBasis"];

export const REVIEW_STATES = [
  "overdue",
  "due_soon",
  "upcoming",
  "not_scheduled",
] as const satisfies readonly components["schemas"]["ProcessingReviewState"][];
export type ReviewState = components["schemas"]["ProcessingReviewState"];

export const DPIA_STATUSES = [
  "unscreened",
  "not_required",
  "required",
  "completed",
] as const satisfies readonly components["schemas"]["DpiaStatus"][];
export type DpiaStatus = components["schemas"]["DpiaStatus"];

export const DPIA_SCREENING_OUTCOMES = [
  "not_required",
  "required",
] as const satisfies readonly components["schemas"]["DpiaScreeningOutcome"][];
export type DpiaScreeningOutcome = components["schemas"]["DpiaScreeningOutcome"];

export const DPIA_DECISIONS = [
  "approved",
  "approved_with_measures",
  "consult_authority",
  "rejected",
] as const satisfies readonly components["schemas"]["DpiaDecision"][];
export type DpiaDecision = components["schemas"]["DpiaDecision"];

export const EXPORT_FORMATS = [
  "csv",
  "json",
] as const satisfies readonly components["schemas"]["ProcessingExportFormat"][];
export type ExportFormat = components["schemas"]["ProcessingExportFormat"];

export type LinkedVendorRef = components["schemas"]["LinkedVendorRef"];
export type LinkedControlRef = components["schemas"]["LinkedControlRef"];
export type LinkedSystemRef = components["schemas"]["LinkedScopeRef"];
export type LinkedRiskRef = components["schemas"]["LinkedRiskRef"];
export type ProcessingActivitySummary = components["schemas"]["ProcessingRegisterSummary"];
export type ProcessingActivity = components["schemas"]["ProcessingActivity"];
export type DpiaScreeningAnswers = Required<components["schemas"]["DpiaScreeningAnswers"]>;

export const DPIA_SCREENING_QUESTION_KEYS = [
  "systematicEvaluationOrProfiling",
  "automatedDecisionMaking",
  "systematicMonitoring",
  "sensitiveOrSpecialCategoryData",
  "largeScaleProcessing",
  "matchingOrCombiningDatasets",
  "vulnerableDataSubjects",
  "innovativeTechnology",
  "preventsExercisingRightOrService",
] as const satisfies readonly (keyof DpiaScreeningAnswers)[];

export type DpiaScreening = Omit<components["schemas"]["DpiaScreening"], "answers"> & {
  answers: DpiaScreeningAnswers;
};
export type DpiaRecord = components["schemas"]["DpiaRecord"];
export type ProcessingActivityExportSummary = components["schemas"]["ProcessingActivityExportSummary"];
export type EngagementProcessingExport = components["schemas"]["EngagementProcessingExport"];

export interface ProcessingActivitiesListFilters {
  q?: string;
  role?: ProcessingRole;
  status?: ProcessingActivityStatusFilter;
  reviewState?: ReviewState;
  dpiaStatus?: DpiaStatus;
  missingLegalBasis?: boolean;
  missingRetention?: boolean;
}

export interface ProcessingActivitiesPage {
  summary: ProcessingActivitySummary;
  activities: ProcessingActivity[];
  nextBefore: string | null;
}

export interface ProcessingActivityDetail {
  activity: ProcessingActivity;
  latestScreening: DpiaScreening | null;
  latestDpia: DpiaRecord | null;
}

export interface ProcessingActivityRevisionsPage {
  revisions: ProcessingActivity[];
  nextBefore: string | null;
}

export interface DpiaScreeningsPage {
  screenings: DpiaScreening[];
  nextBefore: string | null;
}

export interface DpiaRecordsPage {
  records: DpiaRecord[];
  nextBefore: string | null;
}

export interface ProcessingActivityExportsPage {
  exports: ProcessingActivityExportSummary[];
  nextBefore: string | null;
}

export interface EngagementProcessingExportsPage {
  exports: EngagementProcessingExport[];
  nextBefore: string | null;
}

export type CreateProcessingActivityInput = Omit<
  components["schemas"]["CreateProcessingActivity"],
  "workspaceId" | "memberId" | "requestId"
>;

export type ProcessingActivityFieldsInput = Omit<CreateProcessingActivityInput, "lastReviewedOn">;

export type ReviseProcessingActivityInput = Omit<
  components["schemas"]["ReviseProcessingActivity"],
  "workspaceId" | "memberId" | "requestId"
>;

export type RecordActivityReviewInput = Omit<
  components["schemas"]["RecordActivityReview"],
  "workspaceId" | "memberId" | "requestId"
>;

export type ChangeActivityOwnerInput = Omit<
  components["schemas"]["ChangeActivityOwner"],
  "workspaceId" | "memberId" | "requestId"
>;

export type ChangeActivityReviewIntervalInput = Omit<
  components["schemas"]["ChangeActivityReviewInterval"],
  "workspaceId" | "memberId" | "requestId"
>;

export type ChangeActivityStatusInput = Omit<
  components["schemas"]["ChangeActivityStatus"],
  "workspaceId" | "memberId" | "requestId"
>;

export type CreateDpiaScreeningInput = Omit<
  components["schemas"]["RecordDpiaScreening"],
  "workspaceId" | "memberId" | "requestId" | "answers"
> & {
  answers: DpiaScreeningAnswers;
};

export type CreateDpiaRecordInput = Omit<
  components["schemas"]["RecordDpia"],
  "workspaceId" | "memberId" | "requestId"
>;

export type CreateProcessingExportInput = Omit<
  components["schemas"]["CreateProcessingActivityExport"],
  "workspaceId" | "memberId" | "requestId"
>;

/**
 * Domain 403 refusal when an operator attempts to approve their own DPIA screening override
 * or DPIA record. Extends `Error` (not `ApiError`) so `useQuerySessionScope` does not mistake
 * this domain refusal for a revoked session or workspace role.
 */
export class DpiaApproverRefusal extends Error {
  readonly status = 403;
  readonly code = "independent_approver_required" as const;

  constructor() {
    super("independent_approver_required");
    this.name = "DpiaApproverRefusal";
  }
}

export const processingRoleLabels: Record<ProcessingRole, string> = {
  controller: "Controller",
  processor: "Processor",
};

export const processingActivityStatusLabels: Record<ProcessingActivityStatus, string> = {
  active: "Active",
  retired: "Retired",
};

export const legalBasisLabels: Record<LegalBasis, string> = {
  consent: "Consent",
  contract: "Contract",
  legal_obligation: "Legal obligation",
  vital_interests: "Vital interests",
  public_task: "Public task",
  legitimate_interests: "Legitimate interests",
};

export const legalBasisArticles: Record<LegalBasis, string> = {
  consent: "GDPR Art. 6(1)(a)",
  contract: "GDPR Art. 6(1)(b)",
  legal_obligation: "GDPR Art. 6(1)(c)",
  vital_interests: "GDPR Art. 6(1)(d)",
  public_task: "GDPR Art. 6(1)(e)",
  legitimate_interests: "GDPR Art. 6(1)(f)",
};

export const reviewStateLabels: Record<ReviewState, string> = {
  overdue: "Overdue",
  due_soon: "Due soon",
  upcoming: "Upcoming",
  not_scheduled: "Not scheduled",
};

export const dpiaStatusLabels: Record<DpiaStatus, string> = {
  unscreened: "Not screened",
  not_required: "No DPIA needed",
  required: "DPIA required",
  completed: "DPIA completed",
};

export const dpiaScreeningOutcomeLabels: Record<DpiaScreeningOutcome, string> = {
  not_required: "No DPIA needed",
  required: "DPIA required",
};

export const dpiaDecisionLabels: Record<DpiaDecision, string> = {
  approved: "Approved",
  approved_with_measures: "Approved with measures",
  consult_authority: "Consult supervisory authority",
  rejected: "Rejected",
};

export const exportFormatLabels: Record<ExportFormat, string> = {
  csv: "CSV",
  json: "JSON",
};

export const dpiaScreeningQuestionLabels: Record<keyof DpiaScreeningAnswers, string> = {
  systematicEvaluationOrProfiling: "Evaluation, scoring or profiling",
  automatedDecisionMaking: "Automated decision-making with legal or similar effect",
  systematicMonitoring: "Systematic monitoring of a publicly accessible area or individuals",
  sensitiveOrSpecialCategoryData: "Sensitive or highly personal data",
  largeScaleProcessing: "Data processed on a large scale",
  matchingOrCombiningDatasets: "Matching or combining datasets",
  vulnerableDataSubjects: "Data about vulnerable people",
  innovativeTechnology: "Innovative use or new technological or organizational solutions",
  preventsExercisingRightOrService: "Prevents people from exercising a right or using a service",
};

const changeLabelsMap: Record<ProcessingActivityChange, string> = {
  created: "Created",
  edited: "Details updated",
  reviewed: "Marked reviewed",
  owner_changed: "Owner changed",
  review_interval_changed: "Review interval changed",
  retired: "Retired",
  reactivated: "Reactivated",
};

export function processingActivityChangeLabel(change: ProcessingActivityChange | string): string {
  return Object.hasOwn(changeLabelsMap, change)
    ? changeLabelsMap[change as ProcessingActivityChange]
    : "Updated";
}

export const processingActivityErrorMessages: Record<string, string> = {
  invalid_request: "Check the entered values and try again.",
  transfer_safeguard_requires_transfers: "Record transfers outside the EU/EEA before adding a transfer safeguard.",
  reviewed_on_in_future: "The review date cannot be after today (UTC).",
  revision_changed: "The record changed since you opened it. Reload it and try again.",
  request_id_reused: "This request was already submitted with different values. Try again.",
  dpia_not_required: "Complete DPIA screening with an outcome of DPIA required before recording a DPIA.",
  dpia_override_requires_reason_and_approver:
    "Activities flagged as sensitive and large-scale require both a recorded reason and an approver to mark no DPIA needed.",
  independent_approver_required: "Choose another active operator; you cannot approve your own submission.",
  engagement_closed: "This audit engagement is closed and can no longer be changed.",
  role_not_allowed: "Your role does not permit this action.",
  not_found: "The record or linked item could not be found in this workspace.",
};

export function processingActivityErrorMessage(failure: unknown, fallback: string): string {
  if (failure instanceof DpiaApproverRefusal) {
    return processingActivityErrorMessages.independent_approver_required!;
  }
  if (failure instanceof ApiError && failure.code && Object.hasOwn(processingActivityErrorMessages, failure.code)) {
    return processingActivityErrorMessages[failure.code]!;
  }
  return fallback;
}

export function formatReviewInterval(days: number): string {
  return days === 1 ? "Every day" : `Every ${days.toLocaleString("en")} days`;
}

export function isApprovedDpiaDecision(decision: DpiaDecision | null | undefined): boolean {
  return decision === "approved" || decision === "approved_with_measures";
}

/**
 * Ensures a DPIA decided `consult_authority` or `rejected` never renders as completed on detail
 * surfaces even if a stale activity snapshot reported `completed`.
 */
export function effectiveDpiaStatus(status: DpiaStatus, currentDpia: DpiaRecord | null): DpiaStatus {
  if (status === "completed" && currentDpia !== null && !isApprovedDpiaDecision(currentDpia.decision)) {
    return "required";
  }
  return status;
}

export function matchingCurrentDpia(
  screening: DpiaScreening | null,
  latestDpia: DpiaRecord | null,
  records: readonly DpiaRecord[] = [],
): DpiaRecord | null {
  if (!screening) return null;
  if (latestDpia && latestDpia.screeningId === screening.id) return latestDpia;
  return records.find((record) => record.screeningId === screening.id) ?? null;
}
