import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/privacy";
import { LONG_CONTENT_MAX, SELECTION_LIST_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type { components } from "../generated/schema";
import { ApiError } from "../shared/apiError";

export {
  LONG_CONTENT_MAX as POLICY_CONTENT_MAX,
  SELECTION_LIST_MAX as MAX_ENGAGEMENT_SELECTIONS,
  TEXT_MAX,
  TITLE_MAX,
};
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
  /** The newest screening while it waits for the approver it names. */
  waitingScreening: DpiaScreening | null;
  /** The newest DPIA version sent for approval that nobody decided, see `isDpiaOutdated`. */
  waitingDpia: DpiaRecord | null;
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
  "workspaceId" | "memberId" | "requestId" | "expectedVersion"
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

export const processingRoleKeys: Record<ProcessingRole, string> = {
  controller: "processing.roles.controller",
  processor: "processing.roles.processor",
};

export const processingActivityStatusKeys: Record<ProcessingActivityStatus, string> = {
  active: "processing.status.active",
  retired: "processing.status.retired",
};

export const legalBasisKeys: Record<LegalBasis, string> = {
  consent: "processing.basis.consent",
  contract: "processing.basis.contract",
  legal_obligation: "processing.basis.legal_obligation",
  vital_interests: "processing.basis.vital_interests",
  public_task: "processing.basis.public_task",
  legitimate_interests: "processing.basis.legitimate_interests",
};

export const legalBasisArticleKeys: Record<LegalBasis, string> = {
  consent: "processing.basisArticle.consent",
  contract: "processing.basisArticle.contract",
  legal_obligation: "processing.basisArticle.legal_obligation",
  vital_interests: "processing.basisArticle.vital_interests",
  public_task: "processing.basisArticle.public_task",
  legitimate_interests: "processing.basisArticle.legitimate_interests",
};

export const reviewStateKeys: Record<ReviewState, string> = {
  overdue: "processing.review.overdue",
  due_soon: "processing.review.due_soon",
  upcoming: "processing.review.upcoming",
  not_scheduled: "processing.review.not_scheduled",
};

export const dpiaStatusKeys: Record<DpiaStatus, string> = {
  unscreened: "processing.assessmentStatus.unscreened",
  not_required: "processing.assessmentStatus.not_required",
  required: "processing.assessmentStatus.required",
  completed: "processing.assessmentStatus.completed",
};

export const dpiaScreeningOutcomeKeys: Record<DpiaScreeningOutcome, string> = {
  not_required: "processing.assessmentStatus.not_required",
  required: "processing.assessmentStatus.required",
};

export const dpiaDecisionKeys: Record<DpiaDecision, string> = {
  approved: "processing.decisions.approved",
  approved_with_measures: "processing.decisions.approved_with_measures",
  consult_authority: "processing.decisions.consult_authority",
  rejected: "processing.decisions.rejected",
};

export const exportFormatKeys: Record<ExportFormat, string> = {
  csv: "processing.exportFormat.csv",
  json: "processing.exportFormat.json",
};

export const dpiaScreeningQuestionKeys: Record<keyof DpiaScreeningAnswers, string> = {
  systematicEvaluationOrProfiling: "processing.criteriaLabels.systematicEvaluationOrProfiling",
  automatedDecisionMaking: "processing.criteriaLabels.automatedDecisionMaking",
  systematicMonitoring: "processing.criteriaLabels.systematicMonitoring",
  sensitiveOrSpecialCategoryData: "processing.criteriaLabels.sensitiveOrSpecialCategoryData",
  largeScaleProcessing: "processing.criteriaLabels.largeScaleProcessing",
  matchingOrCombiningDatasets: "processing.criteriaLabels.matchingOrCombiningDatasets",
  vulnerableDataSubjects: "processing.criteriaLabels.vulnerableDataSubjects",
  innovativeTechnology: "processing.criteriaLabels.innovativeTechnology",
  preventsExercisingRightOrService: "processing.criteriaLabels.preventsExercisingRightOrService",
};

const changeKeys: Record<ProcessingActivityChange, string> = {
  created: "processing.change.created",
  edited: "processing.change.edited",
  reviewed: "processing.change.reviewed",
  owner_changed: "processing.change.owner_changed",
  review_interval_changed: "processing.change.review_interval_changed",
  retired: "processing.status.retired",
  reactivated: "processing.change.reactivated",
};

export function processingActivityChangeLabel(change: ProcessingActivityChange | string): string {
  return Object.hasOwn(changeKeys, change)
    ? translate(changeKeys[change as ProcessingActivityChange])
    : translate("processing.updated");
}

export const processingActivityErrorKeys: Record<string, string> = {
  invalid_request: "processing.errors.invalid_request",
  transfer_safeguard_requires_transfers: "processing.errors.transfer_safeguard_requires_transfers",
  reviewed_on_in_future: "processing.errors.reviewed_on_in_future",
  revision_changed: "processing.errors.revision_changed",
  request_id_reused: "processing.errors.request_id_reused",
  dpia_not_required: "processing.errors.dpia_not_required",
  dpia_already_exists: "processing.errors.dpia_already_exists",
  dpia_override_requires_reason_and_approver:
    "processing.errors.dpia_override_requires_reason_and_approver",
  independent_approver_required: "processing.errors.independent_approver_required",
  engagement_closed: "processing.errors.engagement_closed",
  role_not_allowed: "processing.errors.role_not_allowed",
  not_found: "processing.errors.not_found",
};

export function processingActivityErrorKey(failure: unknown, fallback: string): string {
  if (failure instanceof DpiaApproverRefusal) {
    return processingActivityErrorKeys.independent_approver_required!;
  }
  if (failure instanceof ApiError && failure.code && Object.hasOwn(processingActivityErrorKeys, failure.code)) {
    return processingActivityErrorKeys[failure.code]!;
  }
  return fallback;
}

/** The engagement view supplies its own fallback text. */
export function processingActivityErrorMessage(failure: unknown, fallback: string): string {
  const key = processingActivityErrorKey(failure, "");
  return key ? translate(key) : fallback;
}

/** Form errors stay as keys so switching language also updates an open form. */
export function errorStatus(key: string | undefined) {
  if (!key) return undefined;
  const message = translate(key, {
    textMax: formatNumber(TEXT_MAX),
    titleMax: formatInlineCount(TITLE_MAX),
    selectionMax: formatInlineCount(SELECTION_LIST_MAX),
    contentMax: formatNumber(LONG_CONTENT_MAX),
  });
  return { type: "error" as const, message };
}

export function formatReviewInterval(days: number): string {
  return translate("processing.reviewEvery", { count: days, number: formatNumber(days) });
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
  return records.find((record) => record.screeningId === screening.id && !record.awaitingApproval) ?? null;
}

/** The activity was screened again after this DPIA was sent, so its approver can no longer approve it. */
export const isDpiaOutdated = (waiting: DpiaRecord, latestScreening: DpiaScreening | null) =>
  latestScreening?.outcome !== "required" || waiting.screeningId !== latestScreening.id;

/** The DPIA version a new one is written on: the one that was sent for approval, or else the one in effect. */
export function editableDpia(
  { waitingDpia, latestScreening, latestDpia }: Pick<ProcessingActivityDetail, "waitingDpia" | "latestScreening" | "latestDpia">,
): DpiaRecord | null {
  return waitingDpia ?? matchingCurrentDpia(latestScreening, latestDpia);
}
