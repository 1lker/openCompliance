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

export type JiraConnection = components["schemas"]["JiraConnection"];
export type JiraRun = NonNullable<JiraConnection["latestRun"]>;
export type JiraSchedule = NonNullable<JiraConnection["schedule"]>;
export type JiraScope = JiraConnection["scopes"][number];
export type JiraParameters = JiraConnection["parameters"];
export type JiraAccessParameters = JiraConnection["accessRequestParameters"];
export type JiraAccessRequestRun = NonNullable<JiraRun["accessRequests"]>;
export type JiraAssessment = JiraRun["assessment"];
export type JiraTicketResult = JiraAssessment["tickets"][number];
export type JiraActor = NonNullable<JiraTicketResult["requester"]>;
export type JiraStatusTransition = JiraTicketResult["transitions"][number];
export type JiraLinkedPullRequest = JiraTicketResult["linkedPullRequests"][number];
export type JiraRunFailure = NonNullable<JiraRun["failure"]>;
export type JiraTicketStanding = JiraTicketResult["standing"];
export type JiraApprovalRule = components["schemas"]["JiraApprovalRule"];
export type JiraAuthMode = NonNullable<JiraConnection["authMode"]>;

export const JIRA_PATH = "/api/connectors/jira";
export const JIRA_RULE_ID = "jira.change-and-access-approvals";
export const JIRA_ACCESS_RULE_ID = "jira.access-request-approvals";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const authModes = new Set(["scoped_api_token", "oauth_bearer"]);
const outcomes = new Set(["passed", "failed", "insufficient_evidence"]);
const failures = new Set(["token_unreadable", "token_refused", "rate_limited", "unavailable"]);
const coverages = new Set(["complete", "partial", "unknown"]);
const standings = new Set([
  "approved",
  "retrospectively_approved",
  "self_approved",
  "unapproved",
  "approved_after_implementation",
  "approved_after_grant",
  "emergency_approval_pending",
  "approval_record_unavailable",
  "unreadable_history",
  "unreadable_approval",
  "missing_requester",
  "approver_identity_missing",
  "setting_not_set",
]);
const approvalRules = new Set(["jsm_approval_record", "workflow_status_transition"]);

function isNullableCount(value: unknown): value is number | null {
  return value === null || isNonNegativeSafeInteger(value);
}

function isOutcome(value: unknown): value is JiraRun["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isScope(value: unknown): value is JiraScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSchedule(value: unknown): value is JiraSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isParameters(value: unknown): value is JiraParameters {
  return isRecord(value)
    && (value.projectKeys === null || isStringArray(value.projectKeys))
    && (value.issueTypes === null || isStringArray(value.issueTypes))
    && (value.approvedStatuses === null || isStringArray(value.approvedStatuses))
    && (value.implementedStatuses === null || isStringArray(value.implementedStatuses))
    && isNullableCount(value.lookbackDays)
    && isNullableString(value.emergencyLabel)
    && isNullableCount(value.retrospectiveApprovalDays);
}

function isAccessParameters(value: unknown): value is JiraAccessParameters {
  return isRecord(value)
    && (value.projectKeys === null || isStringArray(value.projectKeys))
    && (value.issueTypes === null || isStringArray(value.issueTypes))
    && (value.approvedStatuses === null || isStringArray(value.approvedStatuses))
    && (value.grantedStatuses === null || isStringArray(value.grantedStatuses))
    && isNullableCount(value.lookbackDays);
}

function isActor(value: unknown): value is JiraActor {
  return isRecord(value)
    && typeof value.accountId === "string"
    && isNullableString(value.displayName);
}

function isStatusTransition(value: unknown): value is JiraStatusTransition {
  return isRecord(value)
    && isTimestamp(value.createdAt)
    && isNullableString(value.fromStatus)
    && isNullableString(value.toStatus)
    && (value.author === null || isActor(value.author));
}

function isLinkedPullRequest(value: unknown): value is JiraLinkedPullRequest {
  return isRecord(value)
    && typeof value.url === "string"
    && isNullableString(value.title);
}

function isTicketResult(value: unknown): value is JiraTicketResult {
  return isRecord(value)
    && typeof value.key === "string"
    && typeof value.issueId === "string"
    && typeof value.projectKey === "string"
    && typeof value.issueType === "string"
    && (value.labels === undefined || isStringArray(value.labels))
    && typeof value.title === "string"
    && typeof value.currentStatus === "string"
    && (value.requester === null || isActor(value.requester))
    && (value.approver === null || isActor(value.approver))
    && isNullableTimestamp(value.approvalAt)
    && isNullableTimestamp(value.implementedAt)
    && Array.isArray(value.transitions) && value.transitions.every(isStatusTransition)
    && Array.isArray(value.linkedPullRequests) && value.linkedPullRequests.every(isLinkedPullRequest)
    && (value.approvalRule === null || (typeof value.approvalRule === "string" && approvalRules.has(value.approvalRule)))
    && isNullableString(value.emergencyLabelMatched)
    && isNullableTimestamp(value.retrospectiveDeadline)
    && typeof value.standing === "string" && standings.has(value.standing)
    && typeof value.reason === "string";
}

function isAssessment(value: unknown): value is JiraAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
    && (value.issueLinkingDisabled === undefined || typeof value.issueLinkingDisabled === "boolean")
    && isNonNegativeSafeInteger(value.sampledTickets)
    && isNonNegativeSafeInteger(value.approved)
    && (value.retrospectivelyApproved === undefined || isNonNegativeSafeInteger(value.retrospectivelyApproved))
    && isNonNegativeSafeInteger(value.selfApproved)
    && isNonNegativeSafeInteger(value.unapproved)
    && isNonNegativeSafeInteger(value.approvedAfterImplementation)
    && (value.approvedAfterGrant === undefined || isNonNegativeSafeInteger(value.approvedAfterGrant))
    && (value.emergencyPending === undefined || isNonNegativeSafeInteger(value.emergencyPending))
    && isNonNegativeSafeInteger(value.undecided)
    && Array.isArray(value.tickets) && value.tickets.every(isTicketResult)
    && isStringArray(value.ticketsWithoutApproval)
    && (value.ticketsRetrospectivelyApproved === undefined || isStringArray(value.ticketsRetrospectivelyApproved));
}

function isAccessRequestRun(value: unknown): value is JiraAccessRequestRun {
  return isRecord(value)
    && isOutcome(value.outcome)
    && isNullableString(value.checkId)
    && isAssessment(value.assessment);
}

function isRun(value: unknown): value is JiraRun {
  return isRecord(value)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && isOutcome(value.outcome)
    && (value.failure === null || (typeof value.failure === "string" && failures.has(value.failure)))
    && typeof value.checkId === "string"
    && isAssessment(value.assessment)
    && (value.accessRequests === null || isAccessRequestRun(value.accessRequests));
}

function normalizeAssessment(assessment: JiraAssessment): JiraAssessment {
  return {
    ...assessment,
    issueLinkingDisabled: assessment.issueLinkingDisabled ?? false,
    retrospectivelyApproved: assessment.retrospectivelyApproved ?? 0,
    approvedAfterGrant: assessment.approvedAfterGrant ?? 0,
    emergencyPending: assessment.emergencyPending ?? 0,
    ticketsRetrospectivelyApproved: assessment.ticketsRetrospectivelyApproved ?? [],
  };
}

function decodeConnection(payload: unknown): JiraConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.cloudId)
    || !isNullableString(payload.siteUrl)
    || !(payload.authMode === null || (typeof payload.authMode === "string" && authModes.has(payload.authMode)))
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !Array.isArray(payload.scopes) || !payload.scopes.every(isScope)
    || !isParameters(payload.parameters)
    || !isAccessParameters(payload.accessRequestParameters)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Jira Cloud connection");
  }
  const connection = payload as unknown as JiraConnection;
  if (!connection.latestRun) return connection;
  return {
    ...connection,
    latestRun: {
      ...connection.latestRun,
      assessment: normalizeAssessment(connection.latestRun.assessment),
      accessRequests: connection.latestRun.accessRequests
        ? {
          ...connection.latestRun.accessRequests,
          assessment: normalizeAssessment(connection.latestRun.accessRequests.assessment),
        }
        : null,
    },
  };
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

export async function loadJiraConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<JiraConnection> {
  return decodeConnection(await requestControlPayload(JIRA_PATH, access, { signal }));
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runJiraCheck(access: WorkspaceAccess): Promise<JiraConnection> {
  return decodeConnection(await post(access, `${JIRA_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function scheduleJiraCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<JiraConnection> {
  return decodeConnection(await post(access, `${JIRA_PATH}/schedule`, { intervalHours, enabled }));
}
