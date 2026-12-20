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

export type LinearAuthMode = components["schemas"]["LinearAuthMode"];
export type LinearConnection = components["schemas"]["LinearConnection"];
export type LinearRun = NonNullable<LinearConnection["latestRun"]>;
export type LinearSchedule = NonNullable<LinearConnection["schedule"]>;
export type LinearScope = LinearConnection["scopes"][number];
export type LinearParameters = LinearConnection["parameters"];
export type LinearAccessParameters = LinearConnection["accessRequestParameters"];
export type LinearAccessRequestRun = NonNullable<LinearRun["accessRequests"]>;
export type LinearAssessment = LinearRun["assessment"];
export type LinearTicketResult = LinearAssessment["tickets"][number];
export type LinearActor = NonNullable<LinearTicketResult["requester"]>;
export type LinearStateTransition = LinearTicketResult["transitions"][number];
export type LinearLinkedPullRequest = LinearTicketResult["linkedPullRequests"][number];
export type LinearRunFailure = NonNullable<LinearRun["failure"]>;
export type LinearTicketStanding = LinearTicketResult["standing"];

export const LINEAR_PATH = "/api/connectors/linear";
export const LINEAR_RULE_ID = "linear.change-and-access-approvals";
export const LINEAR_ACCESS_RULE_ID = "linear.access-request-approvals";

const healthStates = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);
const authModes = new Set(["token_file", "oauth_app"]);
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
  "unreadable_history",
  "missing_requester",
  "approver_identity_missing",
  "setting_not_set",
]);

function isNullableCount(value: unknown): value is number | null {
  return value === null || isNonNegativeSafeInteger(value);
}

function isOutcome(value: unknown): value is LinearRun["outcome"] {
  return typeof value === "string" && outcomes.has(value);
}

function isScope(value: unknown): value is LinearScope {
  return isRecord(value)
    && typeof value.scope === "string"
    && typeof value.purpose === "string"
    && isNullableBoolean(value.granted);
}

function isSchedule(value: unknown): value is LinearSchedule | null {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isParameters(value: unknown): value is LinearParameters {
  return isRecord(value)
    && (value.teamKeys === null || isStringArray(value.teamKeys))
    && (value.ticketLabels === null || isStringArray(value.ticketLabels))
    && (value.approvedStates === null || isStringArray(value.approvedStates))
    && (value.implementedStates === null || isStringArray(value.implementedStates))
    && isNullableCount(value.lookbackDays)
    && isNullableString(value.emergencyLabel)
    && isNullableCount(value.retrospectiveApprovalDays);
}

function isAccessParameters(value: unknown): value is LinearAccessParameters {
  return isRecord(value)
    && (value.teamKeys === null || isStringArray(value.teamKeys))
    && (value.ticketLabels === null || isStringArray(value.ticketLabels))
    && (value.approvedStates === null || isStringArray(value.approvedStates))
    && (value.grantedStates === null || isStringArray(value.grantedStates))
    && isNullableCount(value.lookbackDays);
}

function isActor(value: unknown): value is LinearActor {
  return isRecord(value)
    && typeof value.id === "string"
    && isNullableString(value.name);
}

function isStateTransition(value: unknown): value is LinearStateTransition {
  return isRecord(value)
    && isTimestamp(value.createdAt)
    && isNullableString(value.fromState)
    && isNullableString(value.toState)
    && (value.actor === null || isActor(value.actor));
}

function isLinkedPullRequest(value: unknown): value is LinearLinkedPullRequest {
  return isRecord(value)
    && typeof value.url === "string"
    && isNullableString(value.title);
}

function isAssignment(value: unknown): boolean {
  return value == null || (isRecord(value) && (value.assignee === null || isActor(value.assignee)));
}

function isTicketResult(value: unknown): value is LinearTicketResult {
  return isRecord(value)
    && typeof value.identifier === "string"
    && typeof value.issueId === "string"
    && typeof value.teamKey === "string"
    && isStringArray(value.labels)
    && typeof value.title === "string"
    && typeof value.currentState === "string"
    && (value.requester === null || isActor(value.requester))
    && (value.assignee == null || isActor(value.assignee))
    && isAssignment(value.approvalAssignment)
    && isAssignment(value.implementationAssignment)
    && (value.approver === null || isActor(value.approver))
    && isNullableTimestamp(value.approvalAt)
    && isNullableTimestamp(value.implementedAt)
    && Array.isArray(value.transitions) && value.transitions.every(isStateTransition)
    && Array.isArray(value.linkedPullRequests) && value.linkedPullRequests.every(isLinkedPullRequest)
    && isNullableString(value.emergencyLabelMatched)
    && isNullableTimestamp(value.retrospectiveDeadline)
    && typeof value.standing === "string" && standings.has(value.standing)
    && typeof value.reason === "string";
}

function isAssessment(value: unknown): value is LinearAssessment {
  return isRecord(value)
    && isOutcome(value.outcome)
    && typeof value.coverage === "string" && coverages.has(value.coverage)
    && isCoverageReasons(value.coverageReasons)
    && isStringArray(value.missingParameters)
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

function isAccessRequestRun(value: unknown): value is LinearAccessRequestRun {
  return isRecord(value)
    && isOutcome(value.outcome)
    && isNullableString(value.checkId)
    && isAssessment(value.assessment);
}

function isRun(value: unknown): value is LinearRun {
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

function normalizeAssessment(assessment: LinearAssessment): LinearAssessment {
  return {
    ...assessment,
    retrospectivelyApproved: assessment.retrospectivelyApproved ?? 0,
    approvedAfterGrant: assessment.approvedAfterGrant ?? 0,
    emergencyPending: assessment.emergencyPending ?? 0,
    ticketsRetrospectivelyApproved: assessment.ticketsRetrospectivelyApproved ?? [],
  };
}

function decodeConnection(payload: unknown): LinearConnection {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !isNullableString(payload.organization)
    || (payload.authMode !== null && (typeof payload.authMode !== "string" || !authModes.has(payload.authMode)))
    || !isNullableString(payload.credentialSource)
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
    throw new Error("Invalid Linear connection");
  }
  const connection: LinearConnection = {
    ...(payload as unknown as LinearConnection),
    healthReason: isCoverageReasons([payload.healthReason]) ? payload.healthReason as LinearConnection["healthReason"] : null,
  };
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

export async function loadLinearConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<LinearConnection> {
  return decodeConnection(await requestControlPayload(LINEAR_PATH, access, { signal }));
}

/** Starts a manual run; the connection it returns reflects the active run lease. */
export async function runLinearCheck(access: WorkspaceAccess): Promise<LinearConnection> {
  return decodeConnection(await post(access, `${LINEAR_PATH}/runs`, {}));
}

/** Saves the workspace's recurring schedule: on at 1 to 168 hours, or off. */
export async function scheduleLinearCheck(
  access: WorkspaceAccess,
  intervalHours: number,
  enabled: boolean,
): Promise<LinearConnection> {
  return decodeConnection(await post(access, `${LINEAR_PATH}/schedule`, { intervalHours, enabled }));
}
