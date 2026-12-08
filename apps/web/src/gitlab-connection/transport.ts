import {
  ApiError,
  decodeWorkspaceAccess,
  isCheckStatus,
  isConnectorHealth,
  isCoverageReasons,
  isRecord,
  type WorkspaceAccess,
} from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import type { components } from "../generated/schema";

const MAX_SCHEDULE_INTERVAL_HOURS = 168;

function isScheduleInterval(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= MAX_SCHEDULE_INTERVAL_HOURS;
}

type Schemas = components["schemas"];

export type GitlabConnectionStatus = Schemas["GitlabConnectionStatus"];
export type GitlabConnectionDetails = Schemas["GitlabConnectionDetails"];
export type GitlabProjectRecord = Schemas["GitlabProjectRecord"];
export type GitlabRunSummary = Schemas["GitlabRunSummary"];
export type GitlabRecordedCheck = Schemas["GitlabRecordedCheck"];
export type GitlabTokenExpiryWarning = Schemas["GitlabTokenExpiryWarning"];
export type GitlabConnectRequest = Schemas["GitlabConnectRequest"];
export type GitlabScheduleRequest = Schemas["GitlabScheduleRequest"];
export type GitlabDecideProjectRequest = Schemas["GitlabDecideProjectRequest"];
export type GitlabProjectDecisionResponse = Schemas["GitlabProjectDecisionResponse"];
export type GitlabRetrospectiveApprovalRequest = Schemas["GitlabRetrospectiveApprovalRequest"];
export type GitlabRetrospectiveApprovalReceipt = Schemas["GitlabRetrospectiveApprovalReceipt"];
export type GitlabRunRequest = Schemas["GitlabRunRequest"];
export type GitlabTargetConflictError = Schemas["GitlabTargetConflictError"];
export type GitlabRetrospectiveApproverError = Schemas["GitlabRetrospectiveApproverError"];
export type GitlabProjectDecisionState = "undecided" | "selected" | "out_of_scope";

export const GITLAB_PATH = "/api/connectors/gitlab";
export const DEFAULT_GITLAB_BASE_URL = "https://gitlab.com";
export const MAX_TOKEN_EXPIRY_WARNING_DAYS = 400;
export const GITLAB_REASON_LIMIT = 2000;

export const MERGED_MR_RULE_ID = "gitlab-merged-mr-approved";
export const APPROVAL_RULE_ID = "gitlab-approval-rule-on-production-branch";
export const AUTHOR_COMMITTER_RULE_ID = "gitlab-author-and-committers-cannot-approve";
export const RESET_ON_PUSH_RULE_ID = "gitlab-approvals-reset-on-push";

export const EMERGENCY_LABEL_KEY = "emergency_label";
export const RETROSPECTIVE_APPROVAL_DAYS_KEY = "retrospective_approval_days";
export const REQUIRED_APPROVALS_KEY = "required_approvals";

export const GITLAB_SHIPPED_RULES = [
  { ruleId: MERGED_MR_RULE_ID, title: "GitLab merged merge requests approved" },
  { ruleId: APPROVAL_RULE_ID, title: "GitLab approval rule on production branch" },
  { ruleId: AUTHOR_COMMITTER_RULE_ID, title: "GitLab authors and committers cannot approve" },
  { ruleId: RESET_ON_PUSH_RULE_ID, title: "GitLab approvals reset on new push" },
] as const;

const VALID_COVERAGE: ReadonlySet<string> = new Set(["complete", "partial", "unknown"]);
const VALID_PROJECT_DECISIONS: ReadonlySet<string> = new Set(["undecided", "selected", "out_of_scope"]);

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isNullableTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isSafeInt(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function isPersonRef(value: unknown): boolean {
  return isRecord(value)
    && typeof value.id === "string"
    && value.id.length > 0
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isWarningDays(value: unknown): value is number {
  return isSafeInt(value) && value >= 0 && value <= MAX_TOKEN_EXPIRY_WARNING_DAYS;
}

function isTokenExpiryWarning(value: unknown): value is GitlabTokenExpiryWarning {
  return isRecord(value)
    && isSafeInt(value.daysRemaining)
    && isTime(value.expiresAt)
    && typeof value.expiresBeforeNextRun === "boolean"
    && typeof value.message === "string"
    && (value.warningThresholdDays === null || isWarningDays(value.warningThresholdDays));
}

function isConnectionDetails(value: unknown): value is GitlabConnectionDetails {
  return isRecord(value)
    && typeof value.baseUrl === "string"
    && value.baseUrl.length > 0
    && typeof value.hasPrivateCa === "boolean"
    && isNullableString(value.tokenName)
    && isStrings(value.tokenScopes)
    && isNullableTime(value.tokenExpiresAt)
    && (value.tokenExpiryWarningDays === null || isWarningDays(value.tokenExpiryWarningDays))
    && (value.tokenExpiryWarning === null || isTokenExpiryWarning(value.tokenExpiryWarning))
    && (value.intervalHours === null || isScheduleInterval(value.intervalHours))
    && typeof value.scheduleEnabled === "boolean"
    && isNullableTime(value.nextRunAt)
    && isTime(value.connectedAt)
    && isNullableTime(value.disconnectedAt)
    && isPersonRef(value.connectedBy);
}

function isProjectRecord(value: unknown): value is GitlabProjectRecord {
  return isRecord(value)
    && isSafeInt(value.projectId)
    && value.projectId > 0
    && typeof value.pathWithNamespace === "string"
    && value.pathWithNamespace.length > 0
    && isNullableString(value.defaultBranch)
    && isNullableString(value.productionBranch)
    && typeof value.accessible === "boolean"
    && typeof value.decision === "string"
    && VALID_PROJECT_DECISIONS.has(value.decision)
    && isNullableString(value.outOfScopeReason)
    && isNullableString(value.decidedByMemberId)
    && isNullableTime(value.decidedAt)
    && isTime(value.lastSeenAt);
}

function isRecordedCheck(value: unknown): value is GitlabRecordedCheck {
  return isRecord(value)
    && typeof value.checkId === "string"
    && typeof value.ruleId === "string"
    && isSafeInt(value.projectId)
    && typeof value.projectPath === "string"
    && isCheckStatus(value.outcome)
    && typeof value.coverage === "string"
    && VALID_COVERAGE.has(value.coverage)
    && typeof value.reusedWindow === "boolean";
}

function isRunSummary(value: unknown): value is GitlabRunSummary {
  return isRecord(value)
    && isSafeInt(value.id)
    && typeof value.baseUrl === "string"
    && typeof value.trigger === "string"
    && isNullableString(value.requestedByMemberId)
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && typeof value.complete === "boolean"
    && isNullableString(value.failure)
    && Array.isArray(value.checks)
    && value.checks.every(isRecordedCheck)
    && (value.tokenExpiryWarning === null || isTokenExpiryWarning(value.tokenExpiryWarning));
}

function verifyStatusScope(payload: Record<string, unknown>, access: WorkspaceAccess): void {
  let returned: WorkspaceAccess;
  try {
    returned = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new ControlScopeError();
  }
  if (
    access.role !== "operator"
    || returned.role !== "operator"
    || returned.workspaceId !== access.workspaceId
    || returned.memberId !== access.memberId
  ) {
    throw new ControlScopeError();
  }
}

export function decodeGitlabStatus(payload: unknown, access: WorkspaceAccess): GitlabConnectionStatus {
  if (!isRecord(payload)) throw new Error("Invalid GitLab connection");
  verifyStatusScope(payload, access);
  if (
    typeof payload.configured !== "boolean"
    || typeof payload.connected !== "boolean"
    || !isStrings(payload.requiredScopes)
    || !(payload.connection === null || isConnectionDetails(payload.connection))
    || !Array.isArray(payload.projects)
    || !payload.projects.every(isProjectRecord)
    || !(payload.latestRun === null || isRunSummary(payload.latestRun))
    || !isConnectorHealth(payload.health)
    || !(payload.healthReason === null || isCoverageReasons([payload.healthReason]))
  ) {
    throw new Error("Invalid GitLab connection");
  }
  return payload as unknown as GitlabConnectionStatus;
}

export function decodeGitlabRunSummary(payload: unknown): GitlabRunSummary {
  if (!isRunSummary(payload)) throw new Error("Invalid GitLab run summary");
  return payload;
}

export function decodeProjectDecisionResponse(payload: unknown): GitlabProjectDecisionResponse {
  if (
    !isRecord(payload)
    || !isProjectRecord(payload.project)
    || typeof payload.reachable !== "boolean"
    || !isNullableString(payload.unreachableReason)
  ) {
    throw new Error("Invalid GitLab project decision");
  }
  return payload as unknown as GitlabProjectDecisionResponse;
}

export function decodeRetrospectiveApprovalReceipt(payload: unknown): GitlabRetrospectiveApprovalReceipt {
  if (
    !isRecord(payload)
    || !isTime(payload.approvedAt)
    || !isNullableString(payload.approverEmail)
    || !isNullableString(payload.approverGitlabUsername)
    || typeof payload.approverMemberId !== "string"
    || typeof payload.reason !== "string"
  ) {
    throw new Error("Invalid GitLab retrospective approval");
  }
  return payload as unknown as GitlabRetrospectiveApprovalReceipt;
}

/**
 * Validates a GitLab username using the same rules the API enforces:
 * 1..=255 ASCII chars from `[A-Za-z0-9_.-]`, starting and ending with an alphanumeric character,
 * with no consecutive dots (`..`) and no `.git` or `.atom` suffix.
 */
export function isValidGitlabUsername(raw: string): boolean {
  const value = raw.trim();
  if (value.length === 0 || value.length > 255) return false;
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9_.-]*[A-Za-z0-9])?$/.test(value)) return false;
  const lower = value.toLowerCase();
  return !lower.includes("..") && !lower.endsWith(".git") && !lower.endsWith(".atom");
}

/** Extracts the group / namespace prefix from a GitLab `pathWithNamespace` (e.g. `acme/payments/api` -> `acme/payments`). */
export function projectGroupPath(pathWithNamespace: string): string {
  const slash = pathWithNamespace.lastIndexOf("/");
  return slash > 0 ? pathWithNamespace.slice(0, slash) : pathWithNamespace;
}

export function normalizeProjectDecision(decision: string): GitlabProjectDecisionState {
  if (decision === "selected" || decision === "out_of_scope") return decision;
  return "undecided";
}

export function isAccessFailure(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

/** Extracts a typed `409 gitlab_target_conflict` payload when connecting a different GitLab base URL while connected. */
export function extractTargetConflict(error: unknown): GitlabTargetConflictError | null {
  if (!(error instanceof ControlApiError) || error.status !== 409) return null;
  const payload = error.payload;
  if (
    isRecord(payload)
    && payload.error === "gitlab_target_conflict"
    && typeof payload.currentBaseUrl === "string"
    && typeof payload.requestedBaseUrl === "string"
    && typeof payload.message === "string"
  ) {
    return payload as unknown as GitlabTargetConflictError;
  }
  return null;
}

/** Extracts a typed `400` retrospective approver refusal naming the rejected GitLab username. */
export function extractRetroApproverError(error: unknown): GitlabRetrospectiveApproverError | null {
  if (!(error instanceof ControlApiError) || error.status !== 400) return null;
  const payload = error.payload;
  if (
    isRecord(payload)
    && typeof payload.error === "string"
    && (payload.error === "invalid_retrospective_approver" || payload.error === "self_approval_not_allowed")
    && typeof payload.approverGitlabUsername === "string"
    && typeof payload.message === "string"
  ) {
    return payload as unknown as GitlabRetrospectiveApproverError;
  }
  return null;
}

export function describeConnectError(error: unknown): string {
  const conflict = extractTargetConflict(error);
  if (conflict) {
    return `Already connected to ${conflict.currentBaseUrl}. Disconnect before connecting to ${conflict.requestedBaseUrl}.`;
  }
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "gitlab_base_url_forbidden":
        return "That GitLab URL resolves to a forbidden local or link-local address.";
      case "gitlab_token_scope_must_be_read_api_only":
        return "The server token in OPEN_COMPLIANCE_GITLAB_TOKEN_FILE must have only the read_api scope.";
      case "gitlab_token_file_unreadable":
        return "The server could not read OPEN_COMPLIANCE_GITLAB_TOKEN_FILE. Check the file path, permissions, and token syntax.";
      case "gitlab_token_refused":
        return "GitLab refused the access token from OPEN_COMPLIANCE_GITLAB_TOKEN_FILE. Check that the token is active and not expired.";
      case "gitlab_scope_denied":
        return "GitLab denied access for the configured token. Ensure it grants read_api.";
      case "invalid_expiry_warning_days":
        return `Token expiry warning must be a whole number from 0 to ${MAX_TOKEN_EXPIRY_WARNING_DAYS} days.`;
      case "invalid_schedule_interval":
        return "Schedule interval must be a whole number from 1 to 168 hours.";
      case "collection_paused":
        return "Collection is paused until an administrator confirms this restored installation.";
      case "connector_disconnected":
        return "GitLab was disconnected while saving. Try connecting again.";
      case "gitlab_rate_limited":
        return "GitLab rate limited requests. Wait and try again.";
      case "gitlab_unavailable":
        return "GitLab could not be reached or TLS verification failed. Check the base URL and optional private CA bundle.";
      case "invalid_gitlab_connection":
        return "Check the GitLab base URL and optional private CA PEM certificate.";
      default:
        if (error.status === 404) return "GitLab is not set up on the server for this workspace.";
        if (error.status === 429) return "GitLab rate limited requests. Wait and try again.";
        if (error.status === 502) return "GitLab could not be reached. Check the instance URL and try again.";
    }
  }
  return "GitLab could not be connected. Try again.";
}

export function describeRunError(error: unknown): string {
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "gitlab_run_in_progress":
        return "A GitLab collection run is already in progress.";
      case "connector_disconnected":
        return "GitLab is disconnected. Reconnect before starting a run.";
      case "collection_paused":
        return "Collection is paused until an administrator confirms this restored installation.";
      case "invalid_window":
        return "The requested collection window is invalid.";
      default:
        if (error.status === 404) return "GitLab is not connected.";
    }
  }
  return "The GitLab collection run could not complete. Try again.";
}

export function describeScheduleError(error: unknown): string {
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "invalid_schedule_interval":
        return "Schedule interval must be a whole number from 1 to 168 hours.";
      case "invalid_expiry_warning_days":
        return `Token expiry warning must be a whole number from 0 to ${MAX_TOKEN_EXPIRY_WARNING_DAYS} days.`;
      case "connector_disconnected":
        return "GitLab is disconnected. Reconnect before changing the schedule.";
      default:
        if (error.status === 404) return "GitLab is not connected.";
    }
  }
  return "The GitLab schedule could not be saved. Try again.";
}

export function describeProjectDecisionError(error: unknown): string {
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "out_of_scope_reason_required":
        return "Enter a reason before marking a project out of scope.";
      case "invalid_gitlab_project_decision":
      case "invalid_gitlab_project":
        return "Check the project selection details and try again.";
      case "connector_disconnected":
        return "GitLab is disconnected. Reconnect before changing project scope.";
      case "gitlab_token_unreadable":
        return "The stored GitLab token could not be opened. Reconnect GitLab from this page.";
      case "collection_paused":
        return "Collection is paused until an administrator confirms this restored installation.";
      case "gitlab_unavailable":
        return "GitLab could not be reached to verify the project. Try again.";
      default:
        if (error.status === 404) return "GitLab is not connected.";
    }
  }
  return "The project decision could not be saved. Try again.";
}

export function describeRetroApprovalError(error: unknown): string {
  const approverError = extractRetroApproverError(error);
  if (approverError) return approverError.message;
  if (error instanceof ControlApiError) {
    switch (error.code) {
      case "invalid_retrospective_approval":
        return "Check the project, merge request IID, approver username, and reason.";
      case "connector_disconnected":
        return "GitLab is disconnected. Reconnect before recording retrospective approvals.";
      default:
        if (error.status === 404) return "GitLab is not connected.";
    }
  }
  return "The retrospective approval could not be recorded. Try again.";
}

async function requestGitlab(path: string, access: WorkspaceAccess, options: RequestInit): Promise<unknown> {
  if (access.role !== "operator") throw new ControlScopeError();
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    throw new ControlApiError(
      response.status,
      isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined,
      payload,
    );
  }
  return payload;
}

export async function loadGitlabConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<GitlabConnectionStatus> {
  const payload = await requestGitlab(GITLAB_PATH, access, { signal });
  return decodeGitlabStatus(payload, access);
}

export async function connectGitlab(
  access: WorkspaceAccess,
  request: GitlabConnectRequest,
): Promise<GitlabConnectionStatus> {
  // Strictly send only schema-defined GitlabConnectRequest fields (`deny_unknown_fields`, no token field).
  const body: GitlabConnectRequest = {
    ...(request.baseUrl !== undefined ? { baseUrl: request.baseUrl } : {}),
    ...(request.caCertPem !== undefined ? { caCertPem: request.caCertPem } : {}),
    ...(request.tokenExpiryWarningDays !== undefined ? { tokenExpiryWarningDays: request.tokenExpiryWarningDays } : {}),
    ...(request.intervalHours !== undefined ? { intervalHours: request.intervalHours } : {}),
    scheduleEnabled: Boolean(request.scheduleEnabled),
  };
  const payload = await requestGitlab(`${GITLAB_PATH}/connect`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return decodeGitlabStatus(payload, access);
}

export async function disconnectGitlab(access: WorkspaceAccess): Promise<GitlabConnectionStatus> {
  const payload = await requestGitlab(`${GITLAB_PATH}/disconnect`, access, {
    method: "POST",
  });
  return decodeGitlabStatus(payload, access);
}

export async function runGitlabCollection(
  access: WorkspaceAccess,
  request: GitlabRunRequest = {},
): Promise<GitlabRunSummary> {
  const body: GitlabRunRequest = {
    ...(request.windowFrom !== undefined ? { windowFrom: request.windowFrom } : {}),
    ...(request.windowUntil !== undefined ? { windowUntil: request.windowUntil } : {}),
  };
  const payload = await requestGitlab(`${GITLAB_PATH}/runs`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return decodeGitlabRunSummary(payload);
}

export async function configureGitlabSchedule(
  access: WorkspaceAccess,
  request: {
    intervalHours: number | null;
    enabled: boolean;
    /** Omit to preserve stored threshold; pass `null` to clear; pass `0..=400` to update. */
    tokenExpiryWarningDays?: number | null;
  },
): Promise<GitlabConnectionStatus> {
  const body: Record<string, unknown> = {
    intervalHours: request.intervalHours,
    enabled: request.enabled,
  };
  if ("tokenExpiryWarningDays" in request && request.tokenExpiryWarningDays !== undefined) {
    body.tokenExpiryWarningDays = request.tokenExpiryWarningDays;
  }
  const payload = await requestGitlab(`${GITLAB_PATH}/schedule`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return decodeGitlabStatus(payload, access);
}

export async function decideGitlabProject(
  access: WorkspaceAccess,
  projectId: number,
  request: GitlabDecideProjectRequest,
): Promise<GitlabProjectDecisionResponse> {
  const body: GitlabDecideProjectRequest = {
    decision: request.decision,
    ...(request.productionBranch !== undefined ? { productionBranch: request.productionBranch } : {}),
    ...(request.outOfScopeReason !== undefined ? { outOfScopeReason: request.outOfScopeReason } : {}),
  };
  const payload = await requestGitlab(`${GITLAB_PATH}/projects/${encodeURIComponent(String(projectId))}`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return decodeProjectDecisionResponse(payload);
}

export async function recordGitlabRetrospectiveApproval(
  access: WorkspaceAccess,
  request: GitlabRetrospectiveApprovalRequest,
): Promise<GitlabRetrospectiveApprovalReceipt> {
  // Strictly send only schema fields; `approvedAt` is stamped server-side and refused if sent.
  const body: GitlabRetrospectiveApprovalRequest = {
    projectId: request.projectId,
    mergeRequestIid: request.mergeRequestIid,
    approverGitlabUsername: request.approverGitlabUsername,
    reason: request.reason,
  };
  const payload = await requestGitlab(`${GITLAB_PATH}/retrospective-approvals`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return decodeRetrospectiveApprovalReceipt(payload);
}
