import { isCoverageReasons, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isInterval } from "../github-schedule/ScheduleDrawer";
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

export type SnykConnection = components["schemas"]["SnykConnection"];
export type SnykRun = components["schemas"]["SnykRun"];
export type SnykSchedule = components["schemas"]["SnykSchedule"];
export type SnykPermission = components["schemas"]["SnykPermission"];
export type SnykParametersView = components["schemas"]["SnykParametersView"];
export type SnykMonitoredAssessment = components["schemas"]["SnykMonitoredAssessment"];
export type SnykSlaAssessment = components["schemas"]["SnykSlaAssessment"];
export type SnykRepositoryStatus = components["schemas"]["SnykRepositoryStatus"];
export type SnykFindingSummary = components["schemas"]["SnykFindingSummary"];
export type SnykIgnoredIssue = components["schemas"]["SnykIgnoredIssue"];
export type SnykOrgSummary = components["schemas"]["SnykOrgSummary"];
export type SnykTestSummary = components["schemas"]["SnykTestSummary"];
export type SnykRunFailure = components["schemas"]["SnykRunFailure"];
export type SnykScopeSource = components["schemas"]["SnykScopeSource"];
export type SnykOutcome = components["schemas"]["SnykOutcome"];
export type SnykOperatorRequest = components["schemas"]["SnykOperatorRequest"];
export type SnykScheduleRequest = components["schemas"]["SnykScheduleRequest"];
export type VulnerabilityFeedSyncSummary = components["schemas"]["VulnerabilityFeedSyncSummary"];
type SnykVulnerabilityDisposition = components["schemas"]["SnykVulnerabilityDisposition"];

export const SNYK_PATH = "/api/connectors/snyk";
export const MONITORED_RULE_ID = "snyk.repositories-monitored";
export const SLA_RULE_ID = "snyk.critical-high-within-sla";

const healthStates = new Set<string>(["not_configured", "configured", "verified", "degraded", "revoked"]);
const regions = new Set<string>(["SNYK-US-01", "SNYK-US-02", "SNYK-EU-01", "SNYK-AU-01"]);
const outcomes = new Set<string>(["passed", "failed", "insufficient_evidence"]);
const failures = new Set<string>(["secret_unreadable", "token_refused", "org_not_found", "unavailable"]);
const coverages = new Set<string>(["complete", "partial", "unknown"]);
const scopeSources = new Set<string>(["parameter", "scm_connectors", "snyk_targets"]);
const repositoryStandings = new Set<string>(["monitored_recent", "never_scanned", "stale_scan", "not_decided"]);
const dispositions = new Set<string>(["accepted", "false_positive"]);

function isNullableDisposition(value: unknown): value is SnykVulnerabilityDisposition | null {
  return value === null || (typeof value === "string" && dispositions.has(value));
}

function isOutcome(value: unknown): value is SnykOutcome {
  return typeof value === "string" && outcomes.has(value);
}

function isCoverage(value: unknown): value is SnykMonitoredAssessment["coverage"] {
  return typeof value === "string" && coverages.has(value);
}

function isScopeSource(value: unknown): value is SnykScopeSource {
  return typeof value === "string" && scopeSources.has(value);
}

function isNullableCoverageReason(value: unknown): value is SnykConnection["healthCoverageReason"] {
  return value === null || isCoverageReasons([value]);
}

function isNullablePositiveDays(value: unknown): value is number | null {
  return value === null || isPositiveSafeInteger(value);
}

function isPermission(value: unknown): value is SnykPermission {
  return isRecord(value)
    && typeof value.permission === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSchedule(value: unknown): value is SnykSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && isInterval(value.intervalHours)
  );
}

function isParameters(value: unknown): value is SnykParametersView {
  return isRecord(value)
    && isNullablePositiveDays(value.scanWindowDays)
    && isNullablePositiveDays(value.slaScanWindowDays)
    && isNullablePositiveDays(value.criticalDays)
    && isNullablePositiveDays(value.highDays)
    && isStringArray(value.inScopeRepositories)
    && isStringArray(value.slaInScopeRepositories);
}

function isOrgSummary(value: unknown): value is SnykOrgSummary {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.name === "string"
    && isNullableString(value.slug);
}

function isTestSummary(value: unknown): value is SnykTestSummary {
  return isRecord(value)
    && typeof value.ruleId === "string"
    && typeof value.title === "string"
    && isOutcome(value.outcome)
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && typeof value.checkId === "string";
}

function isRepositoryStatus(value: unknown): value is SnykRepositoryStatus {
  return isRecord(value)
    && typeof value.canonicalKey === "string"
    && typeof value.displayName === "string"
    && isNullableString(value.webUrl)
    && isNullableString(value.scmProvider)
    && isStringArray(value.orgIds)
    && isStringArray(value.targetIds)
    && isNonNegativeSafeInteger(value.activeProjects)
    && isNonNegativeSafeInteger(value.inactiveProjects)
    && isNullableTimestamp(value.lastScannedAt)
    && isStringArray(value.staleProjects)
    && isNonNegativeSafeInteger(value.openCritical)
    && isNonNegativeSafeInteger(value.openHigh)
    && isNonNegativeSafeInteger(value.openMedium)
    && isNonNegativeSafeInteger(value.openLow)
    && isNonNegativeSafeInteger(value.ignoredCount)
    && typeof value.standing === "string" && repositoryStandings.has(value.standing)
    && isOutcome(value.outcome)
    && typeof value.reason === "string";
}

function isMonitoredAssessment(value: unknown): value is SnykMonitoredAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.reason === "string"
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && isScopeSource(value.scopeSource)
    && isNonNegativeSafeInteger(value.inScopeRepositories)
    && isNonNegativeSafeInteger(value.monitoredRecent)
    && isNonNegativeSafeInteger(value.neverScanned)
    && isNonNegativeSafeInteger(value.staleScan)
    && isNonNegativeSafeInteger(value.notDecided)
    && Array.isArray(value.repositories) && value.repositories.every(isRepositoryStatus);
}

function isFindingSummary(value: unknown): value is SnykFindingSummary {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.key === "string"
    && typeof value.title === "string"
    && typeof value.severity === "string"
    && typeof value.orgId === "string"
    && typeof value.repository === "string"
    && typeof value.projectName === "string"
    && isTimestamp(value.createdAt)
    && isNonNegativeSafeInteger(value.ageDays)
    && isNullablePositiveDays(value.deadlineDays)
    && typeof value.overdue === "boolean"
    && typeof value.fixAvailable === "boolean"
    && typeof value.ignoredInSnyk === "boolean"
    && isNullableString(value.ignoreId)
    && isStringArray(value.problemIds);
}

function isIgnoredIssue(value: unknown): value is SnykIgnoredIssue {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.key === "string"
    && typeof value.title === "string"
    && typeof value.severity === "string"
    && typeof value.orgId === "string"
    && typeof value.repository === "string"
    && typeof value.projectName === "string"
    && isNullableString(value.ignoreId)
    && isNullableDisposition(value.disposition)
    && isTimestamp(value.createdAt)
    && isNullableTimestamp(value.updatedAt);
}

function isSlaAssessment(value: unknown): value is SnykSlaAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.reason === "string"
    && isCoverage(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && isScopeSource(value.scopeSource)
    && isNonNegativeSafeInteger(value.inScopeRepositories)
    && isNonNegativeSafeInteger(value.monitoredRecentRepositories)
    && isNonNegativeSafeInteger(value.openCritical)
    && isNonNegativeSafeInteger(value.openHigh)
    && isNonNegativeSafeInteger(value.openMedium)
    && isNonNegativeSafeInteger(value.openLow)
    && isNonNegativeSafeInteger(value.openInfo)
    && isNonNegativeSafeInteger(value.overdueCritical)
    && isNonNegativeSafeInteger(value.overdueHigh)
    && isNonNegativeSafeInteger(value.ignoredCount)
    && isNonNegativeSafeInteger(value.ignoredCritical)
    && isNonNegativeSafeInteger(value.ignoredHigh)
    && isNonNegativeSafeInteger(value.orphanIssueCount)
    && Array.isArray(value.openFindings) && value.openFindings.every(isFindingSummary)
    && Array.isArray(value.ignoredIssues) && value.ignoredIssues.every(isIgnoredIssue);
}

function isVulnerabilitySync(value: unknown): value is VulnerabilityFeedSyncSummary | null {
  return value === null || (
    isRecord(value)
    && isNullableString(value.batchId)
    && isNonNegativeSafeInteger(value.createdCount)
    && isNonNegativeSafeInteger(value.updatedCount)
    && isNonNegativeSafeInteger(value.unchangedCount)
    && isNonNegativeSafeInteger(value.closedAsFixedCount)
    && typeof value.closeMissingApplied === "boolean"
  );
}

function isRun(value: unknown): value is SnykRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isOutcome(value.outcome)
    && typeof value.complete === "boolean"
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.monitoredCheckId === "string"
    && typeof value.slaCheckId === "string"
    && Array.isArray(value.orgs) && value.orgs.every(isOrgSummary)
    && Array.isArray(value.tests) && value.tests.every(isTestSummary)
    && isMonitoredAssessment(value.monitored)
    && isSlaAssessment(value.sla)
    && isVulnerabilitySync(value.vulnerabilitySync);
}

export function decodeSnykConnection(payload: unknown): SnykConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !(payload.region === null || (typeof payload.region === "string" && regions.has(payload.region)))
    || !isNullableString(payload.orgId)
    || !isNullableString(payload.scopeId)
    || !isNullableString(payload.credentialSource)
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || !isNullableString(payload.healthReason)
    || !isNullableCoverageReason(payload.healthCoverageReason)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.permissions) || !payload.permissions.every(isPermission)
    || !isParameters(payload.parameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Snyk connection");
  }
  return payload as unknown as SnykConnection;
}

function post(access: WorkspaceAccess, path: string, body: SnykOperatorRequest | SnykScheduleRequest) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
}

export async function fetchSnykConnection(access: WorkspaceAccess, signal: AbortSignal): Promise<SnykConnection> {
  return decodeSnykConnection(await requestControlPayload(SNYK_PATH, access, { signal }));
}

/** Starts a Snyk collection run; the response shows the run in progress until polling observes completion. */
export async function triggerSnykRun(access: WorkspaceAccess): Promise<SnykConnection> {
  return decodeSnykConnection(
    await post(access, `${SNYK_PATH}/runs`, {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
    }),
  );
}

/** Saves the workspace's Snyk schedule: on at a whole-hour interval from 1 to 168, or off. */
export async function saveSnykSchedule(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<SnykConnection> {
  if (!isInterval(intervalHours)) {
    throw new Error("Schedule interval must be a whole number from 1 to 168 hours");
  }
  return decodeSnykConnection(
    await post(access, `${SNYK_PATH}/schedule`, {
      workspaceId: access.workspaceId,
      memberId: access.memberId,
      intervalHours,
      enabled,
    }),
  );
}
