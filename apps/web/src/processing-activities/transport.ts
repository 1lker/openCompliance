import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { sameMemberScope } from "../shared/access";
import { ApiError, readErrorCode } from "../shared/apiError";
import {
  isNonEmptyString,
  isNonNegativeSafeInteger,
  isNullableString,
  isOneOf,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";
import {
  DPIA_DECISIONS,
  DPIA_SCREENING_OUTCOMES,
  DPIA_SCREENING_QUESTION_KEYS,
  DPIA_STATUSES,
  DpiaApproverRefusal,
  EXPORT_FORMATS,
  LEGAL_BASES,
  MAX_WHOLE_NUMBER,
  PROCESSING_ACTIVITY_CHANGES,
  PROCESSING_ACTIVITY_STATUSES,
  PROCESSING_ROLES,
  REVIEW_STATES,
  type ProcessingActivityChange,
  type ChangeActivityOwnerInput,
  type ChangeActivityReviewIntervalInput,
  type ChangeActivityStatusInput,
  type CreateDpiaRecordInput,
  type CreateDpiaScreeningInput,
  type CreateProcessingActivityInput,
  type CreateProcessingExportInput,
  type DpiaDecision,
  type DpiaRecord,
  type DpiaRecordsPage,
  type DpiaScreening,
  type DpiaScreeningAnswers,
  type DpiaScreeningOutcome,
  type DpiaScreeningsPage,
  type DpiaStatus,
  type EngagementProcessingExport,
  type EngagementProcessingExportsPage,
  type ExportFormat,
  type LegalBasis,
  type LinkedControlRef,
  type LinkedRiskRef,
  type LinkedSystemRef,
  type LinkedVendorRef,
  type ProcessingActivitiesListFilters,
  type ProcessingActivitiesPage,
  type ProcessingActivity,
  type ProcessingActivityDetail,
  type ProcessingActivityExportSummary,
  type ProcessingActivityExportsPage,
  type ProcessingActivityRevisionsPage,
  type ProcessingActivityStatus,
  type ProcessingActivitySummary,
  type ProcessingRole,
  type RecordActivityReviewInput,
  type ReviewState,
  type ReviseProcessingActivityInput,
} from "./types";
import { csvSeparator, parseFilename } from "../shared/download";

const BASE_PATH = "/api/processing-activities";

function decodeStringArray(value: unknown): string[] {
  if (!isStringArray(value)) {
    throw new ControlScopeError();
  }
  return value;
}

function decodePerson(value: unknown): PersonRecord {
  if (!isRecord(value) || !isNonEmptyString(value.id) || typeof value.displayName !== "string") {
    throw new ControlScopeError();
  }
  if (value.active !== undefined && typeof value.active !== "boolean") {
    throw new ControlScopeError();
  }
  return {
    id: value.id,
    displayName: value.displayName,
    ...(value.active !== undefined ? { active: value.active } : {}),
  };
}

function decodeOptionalPerson(value: unknown): PersonRecord | null {
  if (value === null || value === undefined) return null;
  return decodePerson(value);
}

function decodeLinkedVendor(value: unknown): LinkedVendorRef {
  if (!isRecord(value) || !isNonEmptyString(value.id) || typeof value.name !== "string" || (value.country !== null && typeof value.country !== "string")) {
    throw new ControlScopeError();
  }
  return { id: value.id, name: value.name, country: value.country };
}

function decodeLinkedControl(value: unknown): LinkedControlRef {
  if (!isRecord(value) || !isNonEmptyString(value.id) || typeof value.title !== "string") {
    throw new ControlScopeError();
  }
  return { id: value.id, title: value.title };
}

function decodeLinkedSystem(value: unknown): LinkedSystemRef {
  if (!isRecord(value) || !isNonEmptyString(value.id) || typeof value.kind !== "string" || typeof value.name !== "string") {
    throw new ControlScopeError();
  }
  return { id: value.id, kind: value.kind, name: value.name };
}

function decodeLinkedRisk(value: unknown): LinkedRiskRef {
  if (!isRecord(value) || !isNonEmptyString(value.id) || typeof value.title !== "string") {
    throw new ControlScopeError();
  }
  return { id: value.id, title: value.title };
}

function verifyScopeAccess(payload: Record<string, unknown>, expected: WorkspaceAccess): void {
  if (payload.access === undefined) throw new ControlScopeError();
  const actual = decodeWorkspaceAccess(payload.access);
  if (!sameMemberScope(actual, expected)) {
    throw new ControlScopeError();
  }
}

function decodeSummary(value: unknown): ProcessingActivitySummary {
  if (
    !isRecord(value)
    || !isNonNegativeSafeInteger(value.totalActive)
    || !isNonNegativeSafeInteger(value.controllerCount)
    || !isNonNegativeSafeInteger(value.processorCount)
    || !isNonNegativeSafeInteger(value.withoutLegalBasis)
    || !isNonNegativeSafeInteger(value.withoutRetention)
    || !isNonNegativeSafeInteger(value.overdueReview)
    || !isNonNegativeSafeInteger(value.dueSoonReview)
    || !isNonNegativeSafeInteger(value.neverReviewed)
    || !isNonNegativeSafeInteger(value.dpiaRequiredPending)
    || !isNonNegativeSafeInteger(value.dpiaCompleted)
    || typeof value.allActiveReviewedWithinInterval !== "boolean"
  ) {
    throw new ControlScopeError();
  }
  return {
    totalActive: value.totalActive,
    controllerCount: value.controllerCount,
    processorCount: value.processorCount,
    withoutLegalBasis: value.withoutLegalBasis,
    withoutRetention: value.withoutRetention,
    overdueReview: value.overdueReview,
    dueSoonReview: value.dueSoonReview,
    neverReviewed: value.neverReviewed,
    dpiaRequiredPending: value.dpiaRequiredPending,
    dpiaCompleted: value.dpiaCompleted,
    allActiveReviewedWithinInterval: value.allActiveReviewedWithinInterval,
  };
}

export function decodeProcessingActivity(value: unknown): ProcessingActivity {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || typeof value.revision !== "number" || !Number.isInteger(value.revision) || value.revision < 1
    || !isOneOf<ProcessingActivityChange>(PROCESSING_ACTIVITY_CHANGES, value.change)
    || !isNonEmptyString(value.name)
    || !isNonEmptyString(value.purpose)
    || !isOneOf<ProcessingRole>(PROCESSING_ROLES, value.role)
    || !isOneOf<ProcessingActivityStatus>(PROCESSING_ACTIVITY_STATUSES, value.status)
    || (value.legalBasis !== null && !isOneOf<LegalBasis>(LEGAL_BASES, value.legalBasis))
    || !isNullableString(value.legalBasisNotes)
    || !isNullableString(value.controllerDetails)
    || typeof value.specialCategories !== "boolean"
    || typeof value.largeScale !== "boolean"
    || !isNullableString(value.thirdCountryTransfers)
    || !isNullableString(value.transferSafeguard)
    || !isNullableString(value.retentionPeriod)
    || !isNonEmptyString(value.ownerMemberId)
    || typeof value.ownerActive !== "boolean"
    || typeof value.reviewIntervalDays !== "number"
    || !Number.isInteger(value.reviewIntervalDays)
    || value.reviewIntervalDays < 1
    || value.reviewIntervalDays > MAX_WHOLE_NUMBER
    || !isNullableString(value.lastReviewedOn)
    || (value.lastReviewedAt !== null && !isTimestamp(value.lastReviewedAt))
    || !isNullableString(value.reviewNote)
    || !isNullableString(value.nextReviewDueOn)
    || !isOneOf<ReviewState>(REVIEW_STATES, value.reviewState)
    || typeof value.overdue !== "boolean"
    || !isOneOf<DpiaStatus>(DPIA_STATUSES, value.dpiaStatus)
    || typeof value.dpiaScreeningStale !== "boolean"
    || !isNonEmptyString(value.createdByMemberId)
    || !isTimestamp(value.createdAt)
    || !isNonEmptyString(value.revisedByMemberId)
    || !isTimestamp(value.revisedAt)
    || !Array.isArray(value.processors)
    || !Array.isArray(value.securityMeasures)
    || !Array.isArray(value.systems)
  ) {
    throw new ControlScopeError();
  }
  return {
    id: value.id,
    revision: value.revision,
    change: value.change,
    name: value.name,
    purpose: value.purpose,
    role: value.role,
    status: value.status,
    legalBasis: value.legalBasis,
    legalBasisNotes: value.legalBasisNotes,
    controllerDetails: value.controllerDetails,
    categoriesOfDataSubjects: decodeStringArray(value.categoriesOfDataSubjects),
    categoriesOfPersonalData: decodeStringArray(value.categoriesOfPersonalData),
    specialCategories: value.specialCategories,
    largeScale: value.largeScale,
    recipients: decodeStringArray(value.recipients),
    processors: value.processors.map(decodeLinkedVendor),
    thirdCountryTransfers: value.thirdCountryTransfers,
    transferSafeguard: value.transferSafeguard,
    retentionPeriod: value.retentionPeriod,
    securityMeasures: value.securityMeasures.map(decodeLinkedControl),
    systems: value.systems.map(decodeLinkedSystem),
    ownerMemberId: value.ownerMemberId,
    ownerActive: value.ownerActive,
    owner: decodePerson(value.owner),
    reviewIntervalDays: value.reviewIntervalDays,
    lastReviewedOn: value.lastReviewedOn,
    lastReviewedAt: value.lastReviewedAt,
    reviewNote: value.reviewNote,
    nextReviewDueOn: value.nextReviewDueOn,
    reviewState: value.reviewState,
    overdue: value.overdue,
    dpiaStatus: value.dpiaStatus,
    dpiaScreeningStale: value.dpiaScreeningStale,
    createdByMemberId: value.createdByMemberId,
    createdBy: decodePerson(value.createdBy),
    createdAt: value.createdAt,
    revisedByMemberId: value.revisedByMemberId,
    revisedBy: decodePerson(value.revisedBy),
    revisedAt: value.revisedAt,
  };
}

function decodeDpiaAnswers(value: unknown): DpiaScreeningAnswers {
  if (!isRecord(value)) throw new ControlScopeError();
  for (const key of DPIA_SCREENING_QUESTION_KEYS) {
    if (typeof value[key] !== "boolean") throw new ControlScopeError();
  }
  return {
    systematicEvaluationOrProfiling: value.systematicEvaluationOrProfiling as boolean,
    automatedDecisionMaking: value.automatedDecisionMaking as boolean,
    systematicMonitoring: value.systematicMonitoring as boolean,
    sensitiveOrSpecialCategoryData: value.sensitiveOrSpecialCategoryData as boolean,
    largeScaleProcessing: value.largeScaleProcessing as boolean,
    matchingOrCombiningDatasets: value.matchingOrCombiningDatasets as boolean,
    vulnerableDataSubjects: value.vulnerableDataSubjects as boolean,
    innovativeTechnology: value.innovativeTechnology as boolean,
    preventsExercisingRightOrService: value.preventsExercisingRightOrService as boolean,
  };
}

export function decodeDpiaScreening(value: unknown): DpiaScreening {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isNonEmptyString(value.activityId)
    || typeof value.activityRevision !== "number" || !Number.isInteger(value.activityRevision) || value.activityRevision < 1
    || !isOneOf<DpiaScreeningOutcome>(DPIA_SCREENING_OUTCOMES, value.outcome)
    || !isNullableString(value.reason)
    || !isNullableString(value.approverMemberId)
    || typeof value.singleOperator !== "boolean"
    || typeof value.awaitingApproval !== "boolean"
    || !(value.submittedAt === null || isTimestamp(value.submittedAt))
    || !isNonEmptyString(value.screenedByMemberId)
    || !isTimestamp(value.screenedAt)
  ) {
    throw new ControlScopeError();
  }
  return {
    id: value.id,
    activityId: value.activityId,
    activityRevision: value.activityRevision,
    answers: decodeDpiaAnswers(value.answers),
    outcome: value.outcome,
    reason: value.reason,
    approverMemberId: value.approverMemberId,
    approver: decodeOptionalPerson(value.approver),
    singleOperator: value.singleOperator,
    awaitingApproval: value.awaitingApproval,
    submittedBy: decodeOptionalPerson(value.submittedBy),
    submittedAt: value.submittedAt,
    screenedByMemberId: value.screenedByMemberId,
    screenedBy: decodePerson(value.screenedBy),
    screenedAt: value.screenedAt,
  };
}

export function decodeDpiaRecord(value: unknown): DpiaRecord {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isNonEmptyString(value.activityId)
    || typeof value.version !== "number" || !Number.isInteger(value.version) || value.version < 1
    || !isNonEmptyString(value.screeningId)
    || !isNonEmptyString(value.description)
    || !isNonEmptyString(value.necessityAndProportionality)
    || !Array.isArray(value.risks)
    || !isNonEmptyString(value.measures)
    || !isNullableString(value.residualRisk)
    || !isNullableString(value.dpoAdvice)
    || !isOneOf<DpiaDecision>(DPIA_DECISIONS, value.decision)
    || !isNonEmptyString(value.approverMemberId)
    || typeof value.singleOperator !== "boolean"
    || typeof value.awaitingApproval !== "boolean"
    || !(value.submittedAt === null || isTimestamp(value.submittedAt))
    || !(value.decidedAt === null || isTimestamp(value.decidedAt))
    || !isNonEmptyString(value.recordedByMemberId)
    || !isTimestamp(value.recordedAt)
  ) {
    throw new ControlScopeError();
  }
  return {
    id: value.id,
    activityId: value.activityId,
    version: value.version,
    screeningId: value.screeningId,
    description: value.description,
    necessityAndProportionality: value.necessityAndProportionality,
    risks: value.risks.map(decodeLinkedRisk),
    measures: value.measures,
    residualRisk: value.residualRisk,
    dpoAdvice: value.dpoAdvice,
    decision: value.decision,
    approverMemberId: value.approverMemberId,
    approver: decodePerson(value.approver),
    singleOperator: value.singleOperator,
    awaitingApproval: value.awaitingApproval,
    submittedBy: decodeOptionalPerson(value.submittedBy),
    submittedAt: value.submittedAt,
    decidedAt: value.decidedAt,
    recordedByMemberId: value.recordedByMemberId,
    recordedBy: decodePerson(value.recordedBy),
    recordedAt: value.recordedAt,
  };
}

export function decodeExportSummary(value: unknown): ProcessingActivityExportSummary {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.id)
    || !isOneOf<ProcessingRole>(PROCESSING_ROLES, value.role)
    || !isNonEmptyString(value.article)
    || !isOneOf<ExportFormat>(EXPORT_FORMATS, value.format)
    || !isNullableString(value.asOf)
    || (value.stateRevisedAt !== null && !isTimestamp(value.stateRevisedAt))
    || !isNonNegativeSafeInteger(value.activityCount)
    || !isNonEmptyString(value.contentDigest)
    || !isNonNegativeSafeInteger(value.byteSize)
    || !isNonEmptyString(value.createdByMemberId)
    || !isTimestamp(value.createdAt)
  ) {
    throw new ControlScopeError();
  }
  return {
    id: value.id,
    role: value.role,
    article: value.article,
    format: value.format,
    asOf: value.asOf,
    stateRevisedAt: value.stateRevisedAt,
    activityCount: value.activityCount,
    contentDigest: value.contentDigest,
    byteSize: value.byteSize,
    createdByMemberId: value.createdByMemberId,
    createdBy: decodePerson(value.createdBy),
    createdAt: value.createdAt,
  };
}

function decodeEngagementExport(value: unknown): EngagementProcessingExport {
  if (
    !isRecord(value)
    || !isNonEmptyString(value.engagementId)
    || !isNonEmptyString(value.selectedByMemberId)
    || !isTimestamp(value.selectedAt)
  ) {
    throw new ControlScopeError();
  }
  return {
    engagementId: value.engagementId,
    export: decodeExportSummary(value.export),
    selectedByMemberId: value.selectedByMemberId,
    selectedBy: decodePerson(value.selectedBy),
    selectedAt: value.selectedAt,
  };
}

function decodeNextBefore(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (!isNonEmptyString(value)) throw new ControlScopeError();
  return value;
}

async function parseError(response: Response): Promise<ApiError | DpiaApproverRefusal> {
  const code = await readErrorCode(response);
  if (response.status === 403 && code === "independent_approver_required") {
    return new DpiaApproverRefusal();
  }
  return new ApiError(response.status, code);
}

async function requestJson(
  path: string,
  access: WorkspaceAccess,
  init: RequestInit,
  signal: AbortSignal,
): Promise<Record<string, unknown>> {
  const response = await fetch(path, { ...init, cache: "no-store", signal: withRequestTimeout(signal) });
  if (!response.ok) throw await parseError(response);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw new ControlScopeError();
  }
  if (!isRecord(body)) throw new ControlScopeError();
  verifyScopeAccess(body, access);
  return body;
}

export async function listProcessingActivities(
  access: WorkspaceAccess,
  filters: ProcessingActivitiesListFilters,
  page: number,
  signal: AbortSignal,
): Promise<ProcessingActivitiesPage> {
  const params = new URLSearchParams();
  if (page > 1) params.set("page", String(page));
  if (filters.q?.trim()) params.set("q", filters.q.trim());
  if (filters.role) params.set("role", filters.role);
  if (filters.status) params.set("status", filters.status);
  if (filters.reviewState) params.set("reviewState", filters.reviewState);
  if (filters.dpiaStatus) params.set("dpiaStatus", filters.dpiaStatus);
  if (filters.missingLegalBasis) params.set("missingLegalBasis", "true");
  if (filters.missingRetention) params.set("missingRetention", "true");
  const query = params.size > 0 ? `?${params}` : "";
  const body = await requestJson(`${BASE_PATH}${query}`, access, { method: "GET" }, signal);
  if (!Array.isArray(body.activities)) throw new ControlScopeError();
  return {
    summary: decodeSummary(body.summary),
    activities: body.activities.map(decodeProcessingActivity),
    nextBefore: decodeNextBefore(body.nextBefore),
  };
}

export async function getProcessingActivity(
  access: WorkspaceAccess,
  activityId: string,
  signal: AbortSignal,
): Promise<ProcessingActivityDetail> {
  const body = await requestJson(`${BASE_PATH}/${encodeURIComponent(activityId)}`, access, { method: "GET" }, signal);
  const activity = decodeProcessingActivity(body.activity);
  if (activity.id !== activityId) throw new ControlScopeError();
  return {
    activity,
    latestScreening: body.latestScreening === null || body.latestScreening === undefined
      ? null
      : decodeDpiaScreening(body.latestScreening),
    latestDpia: body.latestDpia === null || body.latestDpia === undefined
      ? null
      : decodeDpiaRecord(body.latestDpia),
    waitingScreening: body.waitingScreening === null || body.waitingScreening === undefined
      ? null
      : decodeDpiaScreening(body.waitingScreening),
    waitingDpia: body.waitingDpia === null || body.waitingDpia === undefined
      ? null
      : decodeDpiaRecord(body.waitingDpia),
  };
}

export async function listProcessingActivityRevisions(
  access: WorkspaceAccess,
  activityId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<ProcessingActivityRevisionsPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/revisions${query}`,
    access,
    { method: "GET" },
    signal,
  );
  if (!Array.isArray(body.revisions)) throw new ControlScopeError();
  return {
    revisions: body.revisions.map(decodeProcessingActivity),
    nextBefore: decodeNextBefore(body.nextBefore),
  };
}

export async function createProcessingActivity(
  access: WorkspaceAccess,
  input: CreateProcessingActivityInput,
  requestId: string,
  signal: AbortSignal,
): Promise<ProcessingActivity> {
  const body = await requestJson(
    BASE_PATH,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        ...input,
      }),
    },
    signal,
  );
  return decodeProcessingActivity(body.activity);
}

export async function reviseProcessingActivity(
  access: WorkspaceAccess,
  activityId: string,
  input: ReviseProcessingActivityInput,
  requestId: string,
  signal: AbortSignal,
): Promise<ProcessingActivity> {
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/revisions`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        ...input,
      }),
    },
    signal,
  );
  return decodeProcessingActivity(body.activity);
}

export async function recordActivityReview(
  access: WorkspaceAccess,
  activityId: string,
  input: RecordActivityReviewInput,
  requestId: string,
  signal: AbortSignal,
): Promise<ProcessingActivity> {
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/reviews`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        ...input,
      }),
    },
    signal,
  );
  return decodeProcessingActivity(body.activity);
}

export async function changeActivityOwner(
  access: WorkspaceAccess,
  activityId: string,
  input: ChangeActivityOwnerInput,
  requestId: string,
  signal: AbortSignal,
): Promise<ProcessingActivity> {
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/owner`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        ...input,
      }),
    },
    signal,
  );
  return decodeProcessingActivity(body.activity);
}

export async function changeActivityReviewInterval(
  access: WorkspaceAccess,
  activityId: string,
  input: ChangeActivityReviewIntervalInput,
  requestId: string,
  signal: AbortSignal,
): Promise<ProcessingActivity> {
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/review-interval`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        ...input,
      }),
    },
    signal,
  );
  return decodeProcessingActivity(body.activity);
}

export async function changeActivityStatus(
  access: WorkspaceAccess,
  activityId: string,
  input: ChangeActivityStatusInput,
  requestId: string,
  signal: AbortSignal,
): Promise<ProcessingActivity> {
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/status`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        ...input,
      }),
    },
    signal,
  );
  return decodeProcessingActivity(body.activity);
}

export async function listDpiaScreenings(
  access: WorkspaceAccess,
  activityId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<DpiaScreeningsPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/dpia/screenings${query}`,
    access,
    { method: "GET" },
    signal,
  );
  if (!Array.isArray(body.screenings)) throw new ControlScopeError();
  return {
    screenings: body.screenings.map(decodeDpiaScreening),
    nextBefore: decodeNextBefore(body.nextBefore),
  };
}

export async function createDpiaScreening(
  access: WorkspaceAccess,
  activityId: string,
  input: CreateDpiaScreeningInput,
  requestId: string,
  signal: AbortSignal,
): Promise<{ activity: ProcessingActivity; screening: DpiaScreening }> {
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/dpia/screenings`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        ...input,
      }),
    },
    signal,
  );
  return {
    activity: decodeProcessingActivity(body.activity),
    screening: decodeDpiaScreening(body.screening),
  };
}

export async function listDpiaRecords(
  access: WorkspaceAccess,
  activityId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<DpiaRecordsPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/dpia/records${query}`,
    access,
    { method: "GET" },
    signal,
  );
  if (!Array.isArray(body.records)) throw new ControlScopeError();
  return {
    records: body.records.map(decodeDpiaRecord),
    nextBefore: decodeNextBefore(body.nextBefore),
  };
}

export async function createDpiaRecord(
  access: WorkspaceAccess,
  activityId: string,
  /** The latest version this one was written on, or 0 for the first. */
  expectedVersion: number,
  input: CreateDpiaRecordInput,
  requestId: string,
  signal: AbortSignal,
): Promise<{ activity: ProcessingActivity; record: DpiaRecord }> {
  const body = await requestJson(
    `${BASE_PATH}/${encodeURIComponent(activityId)}/dpia/records`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        expectedVersion,
        ...input,
      }),
    },
    signal,
  );
  return {
    activity: decodeProcessingActivity(body.activity),
    record: decodeDpiaRecord(body.record),
  };
}

export interface DownloadedExport {
  blob: Blob;
  filename: string;
  contentDigest: string | null;
}

export async function exportProcessingActivitiesRegister(
  options: { role: ProcessingRole; format: ExportFormat; asOf?: string | null },
  signal: AbortSignal,
): Promise<DownloadedExport> {
  const params = new URLSearchParams({ role: options.role, format: options.format });
  if (options.asOf?.trim()) params.set("asOf", options.asOf.trim());
  if (options.format === "csv") params.set("separator", csvSeparator());
  const response = await fetch(`${BASE_PATH}/export?${params}`, {
    method: "GET",
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await parseError(response);
  const blob = await response.blob();
  const articleTag = options.role === "controller" ? "art30-1-controller" : "art30-2-processor";
  const fallback = `processing-activities-${articleTag}.${options.format}`;
  return {
    blob,
    filename: parseFilename(response.headers.get("content-disposition"), fallback),
    contentDigest: response.headers.get("x-content-digest"),
  };
}

export async function listProcessingActivityExports(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
): Promise<ProcessingActivityExportsPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const body = await requestJson(`${BASE_PATH}/exports${query}`, access, { method: "GET" }, signal);
  if (!Array.isArray(body.exports)) throw new ControlScopeError();
  return {
    exports: body.exports.map(decodeExportSummary),
    nextBefore: decodeNextBefore(body.nextBefore),
  };
}

export async function createProcessingActivityExport(
  access: WorkspaceAccess,
  input: CreateProcessingExportInput,
  requestId: string,
  signal: AbortSignal,
): Promise<ProcessingActivityExportSummary> {
  const body = await requestJson(
    `${BASE_PATH}/exports`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        requestId,
        role: input.role,
        format: input.format,
        ...(input.asOf?.trim() ? { asOf: input.asOf.trim() } : {}),
      }),
    },
    signal,
  );
  return decodeExportSummary(body.export);
}

export async function downloadSavedProcessingExport(
  exportSummary: Pick<ProcessingActivityExportSummary, "id" | "role" | "format">,
  signal: AbortSignal,
): Promise<DownloadedExport> {
  const response = await fetch(`${BASE_PATH}/exports/${encodeURIComponent(exportSummary.id)}/download`, {
    method: "GET",
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await parseError(response);
  const blob = await response.blob();
  const articleTag = exportSummary.role === "controller" ? "art30-1-controller" : "art30-2-processor";
  const fallback = `processing-activities-${articleTag}-${exportSummary.id}.${exportSummary.format}`;
  return {
    blob,
    filename: parseFilename(response.headers.get("content-disposition"), fallback),
    contentDigest: response.headers.get("x-content-digest"),
  };
}

function engagementExportsPath(engagementId: string): string {
  return `/api/audit-engagements/${encodeURIComponent(engagementId)}/processing-activity-exports`;
}

/** Downloads a saved export through the engagement it is attached to, so the engagement's auditor can read it too. */
export async function downloadEngagementProcessingExport(
  engagementId: string,
  exportSummary: Pick<ProcessingActivityExportSummary, "id" | "role" | "format">,
  signal: AbortSignal,
): Promise<DownloadedExport> {
  const response = await fetch(
    `${engagementExportsPath(engagementId)}/${encodeURIComponent(exportSummary.id)}/download`,
    { method: "GET", cache: "no-store", signal: withRequestTimeout(signal) },
  );
  if (!response.ok) throw await parseError(response);
  const blob = await response.blob();
  const articleTag = exportSummary.role === "controller" ? "art30-1-controller" : "art30-2-processor";
  const fallback = `processing-activities-${articleTag}-${exportSummary.id}.${exportSummary.format}`;
  return {
    blob,
    filename: parseFilename(response.headers.get("content-disposition"), fallback),
    contentDigest: response.headers.get("x-content-digest"),
  };
}

/** Takes a saved export out of the engagement; the saved export itself stays in Records of processing. */
export async function removeProcessingExportFromEngagement(
  engagementId: string,
  exportId: string,
  signal: AbortSignal,
): Promise<void> {
  const response = await fetch(`${engagementExportsPath(engagementId)}/${encodeURIComponent(exportId)}`, {
    method: "DELETE",
    cache: "no-store",
    signal: withRequestTimeout(signal),
  });
  if (!response.ok) throw await parseError(response);
}

export async function listEngagementProcessingExports(
  access: WorkspaceAccess,
  engagementId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<EngagementProcessingExportsPage> {
  const query = before ? `?${new URLSearchParams({ before })}` : "";
  const body = await requestJson(
    `/api/audit-engagements/${encodeURIComponent(engagementId)}/processing-activity-exports${query}`,
    access,
    { method: "GET" },
    signal,
  );
  if (!Array.isArray(body.exports)) throw new ControlScopeError();
  return {
    exports: body.exports.map(decodeEngagementExport),
    nextBefore: decodeNextBefore(body.nextBefore),
  };
}

export async function selectProcessingExportForEngagement(
  access: WorkspaceAccess,
  engagementId: string,
  exportId: string,
  signal: AbortSignal,
): Promise<EngagementProcessingExport> {
  const body = await requestJson(
    `/api/audit-engagements/${encodeURIComponent(engagementId)}/processing-activity-exports`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        exportId,
      }),
    },
    signal,
  );
  return decodeEngagementExport(body.selection);
}
