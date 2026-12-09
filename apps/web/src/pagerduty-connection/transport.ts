import { isCoverageReasons, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";

export type PagerdutyIncidentTimingStatus = components["schemas"]["PagerdutyIncidentTimingStatus"];
export type PagerdutyIncidentOverviewRow = components["schemas"]["PagerdutyIncidentOverviewRow"];
export type PagerdutyRun = components["schemas"]["PagerdutyRun"];
export type PagerdutyConnection = components["schemas"]["PagerdutyConnection"];
export type PagerdutySchedule = components["schemas"]["PagerdutySchedule"];
export type PagerdutyScope = components["schemas"]["PagerdutyScope"];
export type PagerdutyScopeState = components["schemas"]["PagerdutyScopeState"];
export type PagerdutyParameters = components["schemas"]["PagerdutyParameters"];
export type PagerdutyAuthMode = components["schemas"]["PagerdutyAuthMode"];
export type PagerdutyRegion = components["schemas"]["PagerdutyRegion"];
export type PagerdutyOutcome = components["schemas"]["PagerdutyOutcome"];
export type PagerdutyRunFailure = components["schemas"]["PagerdutyRunFailure"];
export type PagerdutyTestSummary = components["schemas"]["PagerdutyTestSummary"];
export type PagerdutyServiceCoverageAssessment = components["schemas"]["PagerdutyServiceCoverageAssessment"];
export type PagerdutyServiceCoverageRow = components["schemas"]["PagerdutyServiceCoverageRow"];
export type PagerdutyServiceCoverageStatus = components["schemas"]["PagerdutyServiceCoverageStatus"];
export type PagerdutyIncidentTimingsAssessment = components["schemas"]["PagerdutyIncidentTimingsAssessment"];
export type PagerdutyIncidentTimingRow = components["schemas"]["PagerdutyIncidentTimingRow"];
export type PagerdutyPostIncidentReviewsAssessment = components["schemas"]["PagerdutyPostIncidentReviewsAssessment"];
export type PagerdutyPostIncidentReviewRow = components["schemas"]["PagerdutyPostIncidentReviewRow"];
export type PagerdutyReviewCheckStatus = components["schemas"]["PagerdutyReviewCheckStatus"];
export type PagerdutyAuditTrailAssessment = components["schemas"]["PagerdutyAuditTrailAssessment"];

export const PAGERDUTY_PATH = "/api/connectors/pagerduty";

export const SERVICE_ONCALL_COVERAGE_RULE_ID = "pagerduty-service-oncall-coverage";
export const INCIDENT_TIMINGS_RULE_ID = "pagerduty-incident-acknowledgement-and-resolution";
export const POST_INCIDENT_REVIEWS_RULE_ID = "pagerduty-post-incident-reviews-completed";
export const AUDIT_TRAIL_RULE_ID = "pagerduty-audit-trail-available";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const authModes = new Set(["api_key", "oauth_app"]);
const regions = new Set(["us", "eu"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["secret_unreadable", "token_refused", "rate_limited", "token_unavailable"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const scopeStates = new Set(["granted", "missing", "plan_gated", "unchecked"]);
const serviceStatuses = new Set(["covered", "missing_escalation_policy", "no_schedule", "no_active_oncall"]);
const timingStatuses = new Set(["recorded", "open_acknowledged", "open_unacknowledged", "missing_lifecycle_timestamps"]);
const reviewStatuses = new Set(["completed", "missing_review", "review_incomplete", "follow_ups_incomplete"]);

const MIN_SCHEDULE_INTERVAL_HOURS = 1;
const MAX_SCHEDULE_INTERVAL_HOURS = 168;
const MIN_LOOKBACK_DAYS = 1;
const MAX_LOOKBACK_DAYS = 180;

function isNullableCount(value: unknown): value is number | null {
  return value === null || isNonNegativeSafeInteger(value);
}

function isLookbackDays(value: unknown): value is number {
  return isNonNegativeSafeInteger(value) && value >= MIN_LOOKBACK_DAYS && value <= MAX_LOOKBACK_DAYS;
}

function isNullableLookbackDays(value: unknown): value is number | null {
  return value === null || isLookbackDays(value);
}

function isOutcome(value: unknown): value is PagerdutyOutcome {
  return typeof value === "string" && outcomes.has(value);
}

function isCoverage(value: unknown): value is PagerdutyTestSummary["coverage"] {
  return typeof value === "string" && coverages.has(value);
}

function isScope(value: unknown): value is PagerdutyScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted)
    && typeof value.planGated === "boolean"
    && typeof value.state === "string" && scopeStates.has(value.state);
}

function isSchedule(value: unknown): value is PagerdutySchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours >= MIN_SCHEDULE_INTERVAL_HOURS
    && value.intervalHours <= MAX_SCHEDULE_INTERVAL_HOURS
  );
}

function isParameters(value: unknown): value is PagerdutyParameters {
  return isRecord(value)
    && isNullableLookbackDays(value.incidentLookbackDays)
    && isNullableLookbackDays(value.reviewLookbackDays)
    && (value.majorIncidentPriorities === null || isStringArray(value.majorIncidentPriorities));
}

function isTestSummary(value: unknown): value is PagerdutyTestSummary {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.title === "string"
    && isOutcome(value.outcome)
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isNullableString(value.checkId);
}

function isServiceCoverageRow(value: unknown): value is PagerdutyServiceCoverageRow {
  return isRecord(value)
    && typeof value.serviceId === "string"
    && typeof value.serviceName === "string"
    && typeof value.serviceStatus === "string"
    && isNullableString(value.escalationPolicyId)
    && isNullableString(value.escalationPolicyName)
    && isNullableString(value.scheduleId)
    && isNullableString(value.scheduleName)
    && isNullableString(value.currentResponderId)
    && isNullableString(value.currentResponderName)
    && typeof value.status === "string" && serviceStatuses.has(value.status)
    && typeof value.reason === "string";
}

function isServiceCoverageAssessment(value: unknown): value is PagerdutyServiceCoverageAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isNonNegativeSafeInteger(value.totalServices)
    && isNonNegativeSafeInteger(value.enabledServices)
    && isNonNegativeSafeInteger(value.disabledServices)
    && isNonNegativeSafeInteger(value.coveredServices)
    && isNonNegativeSafeInteger(value.missingEscalationPolicyServices)
    && isNonNegativeSafeInteger(value.noScheduleServices)
    && isNonNegativeSafeInteger(value.noActiveOncallServices)
    && Array.isArray(value.services) && value.services.every(isServiceCoverageRow);
}

function isIncidentTimingRow(value: unknown): value is PagerdutyIncidentTimingRow {
  return isRecord(value)
    && typeof value.incidentId === "string"
    && isNullableCount(value.incidentNumber)
    && typeof value.title === "string"
    && isNullableString(value.serviceName)
    && typeof value.status === "string"
    && typeof value.urgency === "string"
    && isNullableString(value.priorityName)
    && isTimestamp(value.createdAt)
    && isNullableTimestamp(value.acknowledgedAt)
    && isNullableTimestamp(value.resolvedAt)
    && isNullableCount(value.timeToAcknowledgeSeconds)
    && isNullableCount(value.timeToResolveSeconds)
    && typeof value.timingStatus === "string" && timingStatuses.has(value.timingStatus)
    && typeof value.reason === "string";
}

function isIncidentTimingsAssessment(value: unknown): value is PagerdutyIncidentTimingsAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isNullableTimestamp(value.windowFrom)
    && isLookbackDays(value.lookbackDays)
    && isNonNegativeSafeInteger(value.totalIncidents)
    && isNonNegativeSafeInteger(value.recordedResolved)
    && isNonNegativeSafeInteger(value.openAcknowledged)
    && isNonNegativeSafeInteger(value.openUnacknowledged)
    && isNonNegativeSafeInteger(value.missingLifecycleTimestamps)
    && isNullableString(value.integrityError)
    && Array.isArray(value.incidents) && value.incidents.every(isIncidentTimingRow);
}

function isPostIncidentReviewRow(value: unknown): value is PagerdutyPostIncidentReviewRow {
  return isRecord(value)
    && typeof value.incidentId === "string"
    && isNullableCount(value.incidentNumber)
    && typeof value.title === "string"
    && typeof value.urgency === "string"
    && isNullableString(value.priorityName)
    && isTimestamp(value.createdAt)
    && isNullableTimestamp(value.resolvedAt)
    && isNullableString(value.reviewId)
    && isNullableString(value.reviewStatus)
    && isNullableTimestamp(value.reviewCompletedAt)
    && isNonNegativeSafeInteger(value.actionItemsTotal)
    && isNonNegativeSafeInteger(value.actionItemsCompleted)
    && typeof value.status === "string" && reviewStatuses.has(value.status)
    && typeof value.reason === "string";
}

function isPostIncidentReviewsAssessment(value: unknown): value is PagerdutyPostIncidentReviewsAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isNullableTimestamp(value.windowFrom)
    && isLookbackDays(value.lookbackDays)
    && isNonNegativeSafeInteger(value.majorIncidents)
    && isNonNegativeSafeInteger(value.completedReviews)
    && isNonNegativeSafeInteger(value.missingReviews)
    && isNonNegativeSafeInteger(value.incompleteReviews)
    && isNonNegativeSafeInteger(value.incompleteFollowUps)
    && typeof value.planGated === "boolean"
    && isNullableString(value.integrityError)
    && Array.isArray(value.incidents) && value.incidents.every(isPostIncidentReviewRow);
}

function isAuditTrailAssessment(value: unknown): value is PagerdutyAuditTrailAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isNonNegativeSafeInteger(value.recordCount)
    && isNullableTimestamp(value.latestExecutionTime)
    && typeof value.planGated === "boolean"
    && typeof value.summary === "string";
}

function isIncidentOverviewRow(value: unknown): value is PagerdutyIncidentOverviewRow {
  return isRecord(value)
    && typeof value.incidentId === "string"
    && isNullableCount(value.incidentNumber)
    && typeof value.title === "string"
    && isNullableString(value.serviceName)
    && typeof value.status === "string"
    && typeof value.urgency === "string"
    && isNullableString(value.priorityName)
    && typeof value.majorIncident === "boolean"
    && isTimestamp(value.createdAt)
    && isNullableTimestamp(value.acknowledgedAt)
    && isNullableTimestamp(value.resolvedAt)
    && isNullableCount(value.timeToAcknowledgeSeconds)
    && isNullableCount(value.timeToResolveSeconds)
    && (value.timingStatus === null || (typeof value.timingStatus === "string" && timingStatuses.has(value.timingStatus)))
    && (value.reviewStatus === null || (typeof value.reviewStatus === "string" && reviewStatuses.has(value.reviewStatus)))
    && isNullableTimestamp(value.reviewCompletedAt)
    && isNonNegativeSafeInteger(value.actionItemsTotal)
    && isNonNegativeSafeInteger(value.actionItemsCompleted)
    && typeof value.reason === "string";
}

function isRun(value: unknown): value is PagerdutyRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && typeof value.complete === "boolean"
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.serviceCoverageCheckId === "string"
    && isNullableString(value.incidentTimingsCheckId)
    && isNullableString(value.postIncidentReviewsCheckId)
    && isNullableString(value.auditTrailCheckId)
    && Array.isArray(value.tests) && value.tests.every(isTestSummary)
    && isServiceCoverageAssessment(value.serviceCoverage)
    && isIncidentTimingsAssessment(value.incidentTimings)
    && isPostIncidentReviewsAssessment(value.postIncidentReviews)
    && isAuditTrailAssessment(value.auditTrail)
    && Array.isArray(value.incidents) && value.incidents.every(isIncidentOverviewRow);
}

function decodeConnection(payload: unknown): PagerdutyConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || (payload.region !== null && (typeof payload.region !== "string" || !regions.has(payload.region)))
    || !isNullableString(payload.subdomain)
    || (payload.authMode !== null && (typeof payload.authMode !== "string" || !authModes.has(payload.authMode)))
    || !isNullableString(payload.targetId)
    || !isNullableString(payload.credentialSource)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || (payload.healthReason !== null && !isCoverageReasons([payload.healthReason]))
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !isParameters(payload.parameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid PagerDuty connection");
  }
  return payload as unknown as PagerdutyConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

/** Reads the workspace's PagerDuty connection, scopes, parameters, and latest run. */
export async function loadPagerDutyConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<PagerdutyConnection> {
  return decodeConnection(await requestControlPayload(PAGERDUTY_PATH, access, { signal }));
}

/** Starts a manual run; the connection it returns reflects the active run lease (`202 Accepted`). */
export async function runPagerDutyCheck(access: WorkspaceAccess): Promise<PagerdutyConnection> {
  return decodeConnection(await post(access, `${PAGERDUTY_PATH}/runs`, {}));
}

/** Saves the workspace's recurring PagerDuty schedule: on at 1 to 168 hours, or off. */
export async function schedulePagerDutyCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<PagerdutyConnection> {
  return decodeConnection(await post(access, `${PAGERDUTY_PATH}/schedule`, { intervalHours, enabled }));
}
