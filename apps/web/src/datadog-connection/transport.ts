import { isCoverageReasons, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import {
  isNonNegativeSafeInteger,
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isPositiveSafeInteger,
  isRecord,
  isStringArray,
  isTimestamp,
} from "../shared/decoders";

export type DatadogConnection = components["schemas"]["DatadogConnection"];
export type DatadogRun = components["schemas"]["DatadogRun"];
export type DatadogEndpointReadStatus = components["schemas"]["DatadogEndpointReadStatus"];
export type DatadogEndpointStatuses = components["schemas"]["DatadogEndpointStatuses"];
export type DatadogSchedule = components["schemas"]["DatadogSchedule"];
export type DatadogPermission = components["schemas"]["DatadogPermission"];
export type DatadogParameters = components["schemas"]["DatadogParameters"];
export type DatadogAssessment = components["schemas"]["DatadogAssessment"];
export type DatadogIndexFinding = components["schemas"]["DatadogIndexFinding"];
export type DatadogArchiveFinding = components["schemas"]["DatadogArchiveFinding"];
export type DatadogDetectionRuleSummary = components["schemas"]["DatadogDetectionRuleSummary"];
export type DatadogSeverityCounts = components["schemas"]["DatadogSeverityCounts"];
export type DatadogRunFailure = components["schemas"]["DatadogRunFailure"];
export type DatadogIndexStanding = components["schemas"]["DatadogIndexStanding"];
export type DatadogArchiveState = components["schemas"]["DatadogArchiveState"];
export type DatadogDetectionRuleSource = components["schemas"]["DatadogDetectionRuleSource"];

export const DATADOG_PATH = "/api/connectors/datadog";
export const DATADOG_RULE_ID = "datadog-log-retention-archives-and-detection-rules";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["secret_unreadable", "credentials_refused", "rate_limited", "source_unavailable"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const indexStandings = new Set(["meets_retention", "short_retention", "no_retention", "unset_threshold"]);
const archiveStates = new Set(["working", "working_auth_legacy", "failing", "unknown"]);
const detectionRuleSources = new Set(["security_monitoring", "monitor"]);
const endpointReadStatuses = new Set(["readable", "not_licensed", "truncated", "unreadable"]);

function isEndpointReadStatus(value: unknown): value is DatadogEndpointReadStatus {
  return typeof value === "string" && endpointReadStatuses.has(value);
}

function isEndpointStatuses(value: unknown): value is DatadogEndpointStatuses {
  return isRecord(value)
    && isEndpointReadStatus(value.indexes)
    && isEndpointReadStatus(value.archives)
    && isEndpointReadStatus(value.securityRules)
    && isEndpointReadStatus(value.monitors);
}

function isNullableCount(value: unknown): value is number | null {
  return value === null || isNonNegativeSafeInteger(value);
}

function isOutcome(value: unknown): value is DatadogRun["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isPermission(value: unknown): value is DatadogPermission {
  return isRecord(value)
    && typeof value.permission === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSchedule(value: unknown): value is DatadogSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && isPositiveSafeInteger(value.intervalHours)
  );
}

function isParameters(value: unknown): value is DatadogParameters {
  return isRecord(value) && isNullableCount(value.minLogRetentionDays);
}

function isSeverityCounts(value: unknown): value is DatadogSeverityCounts {
  return isRecord(value)
    && isNonNegativeSafeInteger(value.critical)
    && isNonNegativeSafeInteger(value.high)
    && isNonNegativeSafeInteger(value.medium)
    && isNonNegativeSafeInteger(value.low)
    && isNonNegativeSafeInteger(value.info)
    && isNonNegativeSafeInteger(value.other);
}

function isIndexFinding(value: unknown): value is DatadogIndexFinding {
  return isRecord(value)
    && typeof value.name === "string"
    && isNullableCount(value.standardRetentionDays)
    && isNullableCount(value.flexRetentionDays)
    && isNullableCount(value.effectiveRetentionDays)
    && isNullableString(value.filterQuery)
    && typeof value.isRateLimited === "boolean"
    && typeof value.standing === "string" && indexStandings.has(value.standing);
}

function isArchiveFinding(value: unknown): value is DatadogArchiveFinding {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.name === "string"
    && typeof value.destinationType === "string"
    && typeof value.destinationTarget === "string"
    && typeof value.query === "string"
    && typeof value.state === "string" && archiveStates.has(value.state);
}

function isDetectionRuleSummary(value: unknown): value is DatadogDetectionRuleSummary {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.name === "string"
    && typeof value.ruleType === "string"
    && typeof value.source === "string" && detectionRuleSources.has(value.source)
    && isNullableString(value.highestSeverity)
    && isStringArray(value.severities);
}

function isAssessment(value: unknown): value is DatadogAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && isNullableCount(value.requiredRetentionDays)
    && isNonNegativeSafeInteger(value.indexesTotal)
    && isNonNegativeSafeInteger(value.indexesMeetingRetention)
    && isNonNegativeSafeInteger(value.indexesShortRetention)
    && isNonNegativeSafeInteger(value.indexesWithoutRetention)
    && isNonNegativeSafeInteger(value.workingArchives)
    && isNonNegativeSafeInteger(value.failingArchives)
    && isNonNegativeSafeInteger(value.unknownArchives)
    && isNonNegativeSafeInteger(value.enabledSecurityRules)
    && isNonNegativeSafeInteger(value.activeLogMonitors)
    && isNonNegativeSafeInteger(value.activeMonitorsTotal)
    && isNonNegativeSafeInteger(value.enabledDetectionRulesTotal)
    && isSeverityCounts(value.severityCounts)
    && Array.isArray(value.indexes) && value.indexes.every(isIndexFinding)
    && Array.isArray(value.archives) && value.archives.every(isArchiveFinding)
    && Array.isArray(value.detectionRules) && value.detectionRules.every(isDetectionRuleSummary)
    && isStringArray(value.sourcesWithoutRetention)
    && isStringArray(value.sourcesWithoutArchive)
    && isStringArray(value.missingPermissions);
}

function isRun(value: unknown): value is DatadogRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isEndpointStatuses(value.endpointStatus)
    && isAssessment(value.assessment);
}

function decodeConnection(payload: unknown): DatadogConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.site)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermission)
    || !isParameters(payload.parameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Datadog connection");
  }
  return payload as unknown as DatadogConnection;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function readDatadogConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<DatadogConnection> {
  return decodeConnection(await requestControlPayload(DATADOG_PATH, access, { signal }));
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runDatadogNow(access: WorkspaceAccess): Promise<DatadogConnection> {
  return decodeConnection(await post(access, `${DATADOG_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function configureDatadogSchedule(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<DatadogConnection> {
  return decodeConnection(await post(access, `${DATADOG_PATH}/schedule`, { intervalHours, enabled }));
}
