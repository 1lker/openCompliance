import { ApiError } from "../api";
import type { PersonRecord } from "../ui/Person";

export const PROCESSING_ROLES = ["controller", "processor"] as const;
export type ProcessingRole = (typeof PROCESSING_ROLES)[number];

export const PROCESSING_ACTIVITY_STATUSES = ["active", "retired"] as const;
export type ProcessingActivityStatus = (typeof PROCESSING_ACTIVITY_STATUSES)[number];

export const PROCESSING_ACTIVITY_STATUS_FILTERS = ["active", "retired", "all"] as const;
export type ProcessingActivityStatusFilter = (typeof PROCESSING_ACTIVITY_STATUS_FILTERS)[number];

export const LEGAL_BASES = [
  "consent",
  "contract",
  "legal_obligation",
  "vital_interests",
  "public_task",
  "legitimate_interests",
] as const;
export type LegalBasis = (typeof LEGAL_BASES)[number];

export const REVIEW_STATES = ["overdue", "due_soon", "upcoming", "not_scheduled"] as const;
export type ReviewState = (typeof REVIEW_STATES)[number];

export const DPIA_STATUSES = ["unscreened", "not_required", "required", "completed"] as const;
export type DpiaStatus = (typeof DPIA_STATUSES)[number];

export const DPIA_SCREENING_OUTCOMES = ["not_required", "required"] as const;
export type DpiaScreeningOutcome = (typeof DPIA_SCREENING_OUTCOMES)[number];

export const DPIA_DECISIONS = [
  "approved",
  "approved_with_measures",
  "consult_authority",
  "rejected",
] as const;
export type DpiaDecision = (typeof DPIA_DECISIONS)[number];

export const EXPORT_FORMATS = ["csv", "json"] as const;
export type ExportFormat = (typeof EXPORT_FORMATS)[number];

export interface LinkedVendorRef {
  id: string;
  name: string;
  country: string;
}

export interface LinkedControlRef {
  id: string;
  title: string;
}

export interface LinkedSystemRef {
  id: string;
  kind: string;
  name: string;
}

export interface LinkedRiskRef {
  id: string;
  title: string;
}

export interface ProcessingActivitySummary {
  totalActive: number;
  controllerCount: number;
  processorCount: number;
  withoutLegalBasis: number;
  withoutRetention: number;
  overdueReview: number;
  dueSoonReview: number;
  neverReviewed: number;
  dpiaRequiredPending: number;
  dpiaCompleted: number;
  allActiveReviewedWithinInterval: boolean;
}

export interface ProcessingActivity {
  id: string;
  revision: number;
  change: string;
  name: string;
  purpose: string;
  role: ProcessingRole;
  status: ProcessingActivityStatus;
  legalBasis: LegalBasis | null;
  legalBasisNotes: string | null;
  controllerDetails: string | null;
  categoriesOfDataSubjects: string[];
  categoriesOfPersonalData: string[];
  specialCategories: boolean;
  largeScale: boolean;
  recipients: string[];
  processors: LinkedVendorRef[];
  thirdCountryTransfers: string | null;
  transferSafeguard: string | null;
  retentionPeriod: string | null;
  securityMeasures: LinkedControlRef[];
  systems: LinkedSystemRef[];
  ownerMemberId: string;
  ownerActive: boolean;
  owner: PersonRecord;
  reviewIntervalDays: number;
  lastReviewedOn: string | null;
  lastReviewedAt: string | null;
  reviewNote: string | null;
  nextReviewDueOn: string | null;
  reviewState: ReviewState;
  overdue: boolean;
  dpiaStatus: DpiaStatus;
  dpiaScreeningStale: boolean;
  createdByMemberId: string;
  createdBy: PersonRecord;
  createdAt: string;
  revisedByMemberId: string;
  revisedBy: PersonRecord;
  revisedAt: string;
}

export interface DpiaScreeningAnswers {
  systematicEvaluationOrProfiling: boolean;
  automatedDecisionMaking: boolean;
  systematicMonitoring: boolean;
  sensitiveOrSpecialCategoryData: boolean;
  largeScaleProcessing: boolean;
  matchingOrCombiningDatasets: boolean;
  vulnerableDataSubjects: boolean;
  innovativeTechnology: boolean;
  preventsExercisingRightOrService: boolean;
}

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

export interface DpiaScreening {
  id: string;
  activityId: string;
  activityRevision: number;
  answers: DpiaScreeningAnswers;
  outcome: DpiaScreeningOutcome;
  reason: string | null;
  approverMemberId: string | null;
  approver: PersonRecord | null;
  screenedByMemberId: string;
  screenedBy: PersonRecord;
  screenedAt: string;
}

export interface DpiaRecord {
  id: string;
  activityId: string;
  version: number;
  screeningId: string;
  description: string;
  necessityAndProportionality: string;
  risks: LinkedRiskRef[];
  measures: string;
  dpoAdvice: string | null;
  decision: DpiaDecision;
  approverMemberId: string;
  approver: PersonRecord;
  decidedAt: string;
  recordedByMemberId: string;
  recordedBy: PersonRecord;
  recordedAt: string;
}

export interface ProcessingActivityExportSummary {
  id: string;
  role: ProcessingRole;
  article: string;
  format: ExportFormat;
  asOf: string | null;
  stateRevisedAt: string | null;
  activityCount: number;
  contentDigest: string;
  byteSize: number;
  createdByMemberId: string;
  createdBy: PersonRecord;
  createdAt: string;
}

export interface EngagementProcessingExport {
  engagementId: string;
  export: ProcessingActivityExportSummary;
  selectedByMemberId: string;
  selectedBy: PersonRecord;
  selectedAt: string;
}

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

export interface ProcessingActivityFieldsInput {
  name: string;
  purpose: string;
  role: ProcessingRole;
  legalBasis?: LegalBasis | null;
  legalBasisNotes?: string | null;
  controllerDetails?: string | null;
  categoriesOfDataSubjects?: string[];
  categoriesOfPersonalData?: string[];
  specialCategories?: boolean;
  largeScale?: boolean;
  recipients?: string[];
  processorVendorIds?: string[];
  thirdCountryTransfers?: string | null;
  transferSafeguard?: string | null;
  retentionPeriod?: string | null;
  securityControlIds?: string[];
  systemScopeEntryIds?: string[];
  ownerMemberId: string;
  reviewIntervalDays: number;
}

export interface CreateProcessingActivityInput extends ProcessingActivityFieldsInput {
  lastReviewedOn?: string | null;
}

export interface ReviseProcessingActivityInput extends ProcessingActivityFieldsInput {
  expectedRevision: number;
  status?: ProcessingActivityStatus;
}

export interface RecordActivityReviewInput {
  expectedRevision: number;
  reviewedOn?: string | null;
  note?: string | null;
}

export interface ChangeActivityOwnerInput {
  expectedRevision: number;
  ownerMemberId: string;
}

export interface ChangeActivityReviewIntervalInput {
  expectedRevision: number;
  reviewIntervalDays: number;
}

export interface ChangeActivityStatusInput {
  expectedRevision: number;
  status: ProcessingActivityStatus;
}

export interface CreateDpiaScreeningInput {
  answers: DpiaScreeningAnswers;
  outcome: DpiaScreeningOutcome;
  reason?: string | null;
  approverMemberId?: string | null;
}

export interface CreateDpiaRecordInput {
  description: string;
  necessityAndProportionality: string;
  riskIds?: string[];
  measures: string;
  dpoAdvice?: string | null;
  decision: DpiaDecision;
  approverMemberId: string;
}

export interface CreateProcessingExportInput {
  role: ProcessingRole;
  format: ExportFormat;
  asOf?: string | null;
}

export class ProcessingActivityApiError extends ApiError {
  constructor(status: number, readonly code?: string) {
    super(status);
    this.name = "ProcessingActivityApiError";
  }
}

export const processingRoleLabels: Record<ProcessingRole, string> = {
  controller: "Controller",
  processor: "Processor",
};

export const processingRoleArticleLabels: Record<ProcessingRole, string> = {
  controller: "Controller (Art. 30(1))",
  processor: "Processor (Art. 30(2))",
};

export const processingActivityStatusLabels: Record<ProcessingActivityStatus, string> = {
  active: "Active",
  retired: "Retired",
};

export const legalBasisLabels: Record<LegalBasis, string> = {
  consent: "Consent (Art. 6(1)(a))",
  contract: "Contract (Art. 6(1)(b))",
  legal_obligation: "Legal obligation (Art. 6(1)(c))",
  vital_interests: "Vital interests (Art. 6(1)(d))",
  public_task: "Public task (Art. 6(1)(e))",
  legitimate_interests: "Legitimate interests (Art. 6(1)(f))",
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
  sensitiveOrSpecialCategoryData: "Special categories or highly personal data",
  largeScaleProcessing: "Data processed on a large scale",
  matchingOrCombiningDatasets: "Matching or combining datasets",
  vulnerableDataSubjects: "Data concerning vulnerable data subjects",
  innovativeTechnology: "Innovative use or new technological or organisational solutions",
  preventsExercisingRightOrService: "Prevents data subjects from exercising a right or using a service",
};

const changeLabelsMap: Record<string, string> = {
  created: "Created",
  edited: "Details updated",
  updated: "Details updated",
  revised: "Details updated",
  reviewed: "Marked reviewed",
  review_recorded: "Marked reviewed",
  owner_changed: "Owner changed",
  review_interval_changed: "Review interval changed",
  interval_changed: "Review interval changed",
  status_changed: "Status changed",
  retired: "Retired",
  reactivated: "Reactivated",
};

export function processingActivityChangeLabel(change: string): string {
  return Object.hasOwn(changeLabelsMap, change) ? changeLabelsMap[change]! : "Updated";
}

export const processingActivityErrorMessages: Record<string, string> = {
  invalid_request: "Check the entered values and try again.",
  transfer_safeguard_requires_transfers: "Record third-country transfers before adding a transfer safeguard.",
  reviewed_on_in_future: "The review date cannot be after today (UTC).",
  revision_changed: "The record changed since you opened it. Reload it and try again.",
  request_id_reused: "This request was already submitted with different values. Try again.",
  dpia_not_required: "Complete DPIA screening with an outcome of DPIA required before recording a DPIA.",
  dpia_override_requires_reason_and_approver:
    "Activities flagged as special category and large scale require both a recorded reason and an approver to mark no DPIA needed.",
  engagement_closed: "This audit engagement is closed and can no longer be changed.",
  role_not_allowed: "Your role does not permit this action.",
  not_found: "The record or linked item could not be found in this workspace.",
};

export function processingActivityErrorMessage(failure: unknown, fallback: string): string {
  if (failure instanceof ProcessingActivityApiError && failure.code && Object.hasOwn(processingActivityErrorMessages, failure.code)) {
    return processingActivityErrorMessages[failure.code]!;
  }
  return fallback;
}

export function formatReviewInterval(days: number): string {
  if (days === 1) return "Every day";
  if (days === 30) return "Every 30 days";
  if (days === 90) return "Every 90 days";
  if (days === 180) return "Every 180 days";
  if (days === 365) return "Every 365 days";
  return `Every ${days} days`;
}
