import { ApiError, isConnectorHealth, isRecord, type ConnectorHealth, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import type { PersonRecord } from "../ui/Person";

type Schemas = components["schemas"];

export type BitbucketConnectionView = Schemas["BitbucketConnectionView"];
export type BitbucketConnectionDetails = Schemas["BitbucketConnectionDetails"];
export type BitbucketConnectRequest = Schemas["BitbucketConnectRequest"];
export type BitbucketScheduleRequest = Schemas["BitbucketScheduleRequest"];
export type BitbucketDecideRepositoryRequest = Schemas["BitbucketDecideRepositoryRequest"];
export type BitbucketRepositoryDecision = Schemas["BitbucketRepositoryDecision"];
export type BitbucketRepositoryView = Schemas["BitbucketRepositoryView"];
export type BitbucketRepositoryNotCovered = Schemas["BitbucketRepositoryNotCovered"];
export type BitbucketNotCoveredChange = Schemas["BitbucketNotCoveredChange"];
export type BitbucketRetrospectiveApprovalRequest = Schemas["BitbucketRetrospectiveApprovalRequest"];
export type BitbucketRetrospectiveApprovalRecord = Schemas["BitbucketRetrospectiveApprovalRecord"];
export type BitbucketRetrospectiveApproverError = Schemas["BitbucketRetrospectiveApproverError"];
export type BitbucketManualEvidenceOutcome = Schemas["BitbucketManualEvidenceOutcome"];
export type BitbucketManualEvidenceRequest = Schemas["BitbucketManualEvidenceRequest"];
export type BitbucketManualEvidenceRecord = Schemas["BitbucketManualEvidenceRecord"];
export type BitbucketRunSummary = Schemas["BitbucketRunSummary"];
export type BitbucketRunFailure = Schemas["BitbucketRunFailure"];
export type BitbucketTestResult = Schemas["BitbucketTestResult"];
export type BitbucketScopePurpose = Schemas["BitbucketScopePurpose"];
export type BitbucketWorkspaceConflict = Schemas["BitbucketWorkspaceConflict"];

export const BITBUCKET_PATH = "/api/connectors/bitbucket";
export const EMERGENCY_RULE_ID = "bitbucket-merged-pr-approved";
export const EMERGENCY_TITLE_MARKER_KEY = "emergency_title_marker";
export const RETROSPECTIVE_WINDOW_DAYS_KEY = "retrospective_approval_window_days";
export const EMERGENCY_SETTING_KEYS = [
  EMERGENCY_TITLE_MARKER_KEY,
  RETROSPECTIVE_WINDOW_DAYS_KEY,
] as const;

export const MAX_REASON_CHARS = 1000;
export const MANUAL_TITLE_MAX = 160;
export const MANUAL_CUSTODIAN_REF_MAX = 160;

export const MANUAL_RULES = [
  {
    id: "bitbucket-production-branch-restricted",
    title: "Bitbucket production branch restricted",
    scope: "repository" as const,
  },
  {
    id: "bitbucket-approvals-required-to-merge",
    title: "Bitbucket approvals required to merge",
    scope: "repository" as const,
  },
  {
    id: "bitbucket-workspace-2fa-required",
    title: "Bitbucket workspace two-step verification required",
    scope: "workspace" as const,
  },
] as const;

export type ManualRuleId = (typeof MANUAL_RULES)[number]["id"];

export const BITBUCKET_RULES = [
  {
    ruleId: "bitbucket-merged-pr-approved",
    title: "Bitbucket merged pull requests approved",
  },
  {
    ruleId: "bitbucket-production-branch-restricted",
    title: "Bitbucket production branch restricted",
  },
  {
    ruleId: "bitbucket-approvals-required-to-merge",
    title: "Bitbucket approvals required to merge",
  },
  {
    ruleId: "bitbucket-workspace-2fa-required",
    title: "Bitbucket workspace two-step verification required",
  },
  {
    ruleId: "bitbucket-members-2fa",
    title: "Bitbucket workspace members have two-step verification",
  },
  {
    ruleId: "bitbucket-workspace-admins-approved",
    title: "Bitbucket workspace administrators approved",
  },
  {
    ruleId: "bitbucket-accounts-linked-to-current-people",
    title: "Bitbucket accounts linked to current people",
  },
  {
    ruleId: "bitbucket-repository-visibility-approved",
    title: "Bitbucket repository visibility approved",
  },
  {
    ruleId: "bitbucket-in-scope-repositories-covered",
    title: "Bitbucket in-scope repositories covered",
  },
] as const;

export class BitbucketScopeError extends Error {
  constructor() {
    super("Bitbucket Cloud response did not match the signed-in session");
    this.name = "BitbucketScopeError";
  }
}

export class BitbucketApiError extends ApiError {
  constructor(
    status: number,
    readonly code?: string,
    readonly payload?: unknown,
  ) {
    super(status);
    this.name = "BitbucketApiError";
  }
}

export function isWorkspaceConflictPayload(value: unknown): value is BitbucketWorkspaceConflict {
  return (
    isRecord(value)
    && value.error === "bitbucket_workspace_already_connected"
    && typeof value.currentWorkspace === "string"
    && typeof value.requestedWorkspace === "string"
    && typeof value.message === "string"
  );
}

export function isRetrospectiveApproverErrorPayload(value: unknown): value is BitbucketRetrospectiveApproverError {
  return (
    isRecord(value)
    && (value.error === "invalid_retrospective_approver" || value.error === "self_approval_not_allowed")
    && typeof value.approverBitbucketUuid === "string"
    && typeof value.message === "string"
  );
}

const BRACED_UUID = /^\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}$/;
const WORKSPACE_SLUG = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

const RUN_FAILURE_SET: ReadonlySet<string> = new Set<BitbucketRunFailure>([
  "token_unreadable",
  "token_refused",
  "scope_denied",
  "rate_limited",
  "unavailable",
]);
const DECISION_SET: ReadonlySet<string> = new Set<BitbucketRepositoryDecision>(["selected", "out_of_scope"]);
const NOT_COVERED_SET: ReadonlySet<string> = new Set<BitbucketNotCoveredChange>([
  "undecided",
  "not_listed_for_token",
  "renamed",
]);
const MANUAL_OUTCOME_SET: ReadonlySet<string> = new Set<BitbucketManualEvidenceOutcome>([
  "passed",
  "failed",
  "insufficient_evidence",
]);

export function isValidBracedUuid(value: string): boolean {
  return BRACED_UUID.test(value.trim());
}

export function isValidWorkspaceSlug(value: string): boolean {
  const trimmed = value.trim();
  return WORKSPACE_SLUG.test(trimmed) || BRACED_UUID.test(trimmed);
}

export function isValidEmail(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 254) return false;
  const at = trimmed.indexOf("@");
  if (at <= 0 || at !== trimmed.lastIndexOf("@")) return false;
  const domain = trimmed.slice(at + 1);
  if (!domain.includes(".") || domain.startsWith(".") || domain.endsWith(".")) return false;
  return !/[\s:"\\,()]/.test(trimmed) && /^[\x21-\x7e]+$/.test(trimmed);
}

export function isValidBranchName(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= 256 && !/\s/.test(trimmed) && !trimmed.includes("..") && !/[\x00-\x1f\x7f]/.test(trimmed);
}

export function isValidSha256Digest(value: string): boolean {
  return SHA256_DIGEST.test(value.trim());
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableTime(value: unknown): value is string | null {
  return value === null || isTime(value);
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isPerson(value: unknown): value is PersonRecord {
  return (
    isRecord(value)
    && typeof value.id === "string"
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean")
  );
}

function isNullablePerson(value: unknown): value is PersonRecord | null {
  return value === null || isPerson(value);
}

function isScopePurpose(value: unknown): value is BitbucketScopePurpose {
  return isRecord(value) && typeof value.scope === "string" && typeof value.reason === "string";
}

function isConnectionDetails(value: unknown): value is BitbucketConnectionDetails {
  return (
    isRecord(value)
    && typeof value.bbWorkspace === "string"
    && isNullableString(value.accountEmail)
    && typeof value.apiBaseUrl === "string"
    && (value.intervalHours === null || (typeof value.intervalHours === "number" && Number.isInteger(value.intervalHours)))
    && typeof value.scheduleEnabled === "boolean"
    && isNullableTime(value.nextDueAt)
    && typeof value.connected === "boolean"
    && isTime(value.connectedAt)
    && isPerson(value.connectedBy)
    && isNullableTime(value.disconnectedAt)
    && isNullablePerson(value.disconnectedBy)
  );
}

function isRepositoryView(value: unknown): value is BitbucketRepositoryView {
  return (
    isRecord(value)
    && typeof value.repositoryUuid === "string"
    && typeof value.slug === "string"
    && typeof value.fullName === "string"
    && isNullableString(value.mainBranch)
    && isNullableString(value.productionBranch)
    && (value.isPrivate === null || typeof value.isPrivate === "boolean")
    && typeof value.accessible === "boolean"
    && (value.decision === null || (typeof value.decision === "string" && DECISION_SET.has(value.decision)))
    && isNullableString(value.decidedName)
    && isNullableString(value.outOfScopeReason)
    && isNullablePerson(value.decidedBy)
    && isNullableTime(value.decidedAt)
    && isTime(value.lastSeenAt)
  );
}

function isNotCovered(value: unknown): value is BitbucketRepositoryNotCovered {
  return (
    isRecord(value)
    && typeof value.repositoryUuid === "string"
    && typeof value.fullName === "string"
    && isNullableString(value.previousName)
    && typeof value.change === "string"
    && NOT_COVERED_SET.has(value.change)
    && typeof value.detail === "string"
  );
}

function isRetrospectiveApproval(value: unknown): value is BitbucketRetrospectiveApprovalRecord {
  return (
    isRecord(value)
    && typeof value.repositoryUuid === "string"
    && typeof value.pullRequestId === "number"
    && Number.isSafeInteger(value.pullRequestId)
    && typeof value.approverMemberId === "string"
    && isNullableString(value.approverBitbucketUuid)
    && isTime(value.approvedAt)
    && typeof value.reason === "string"
  );
}

function isManualEvidence(value: unknown): value is BitbucketManualEvidenceRecord {
  return (
    isRecord(value)
    && typeof value.id === "number"
    && Number.isSafeInteger(value.id)
    && typeof value.ruleId === "string"
    && typeof value.targetId === "string"
    && typeof value.targetName === "string"
    && isNullableString(value.productionBranch)
    && (value.evidenceDocumentId === null || (typeof value.evidenceDocumentId === "number" && Number.isSafeInteger(value.evidenceDocumentId)))
    && (value.evidenceDocumentVersion === null || (typeof value.evidenceDocumentVersion === "number" && Number.isSafeInteger(value.evidenceDocumentVersion)))
    && typeof value.title === "string"
    && typeof value.evidenceDate === "string"
    && ISO_DATE.test(value.evidenceDate)
    && typeof value.custodianRef === "string"
    && typeof value.digest === "string"
    && typeof value.outcome === "string"
    && MANUAL_OUTCOME_SET.has(value.outcome)
    && isNullableString(value.notes)
    && typeof value.recordedByMemberId === "string"
    && isTime(value.recordedAt)
  );
}

function isTestResult(value: unknown): value is BitbucketTestResult {
  return (
    isRecord(value)
    && typeof value.checkId === "string"
    && typeof value.ruleId === "string"
    && typeof value.targetId === "string"
    && typeof value.targetName === "string"
    && typeof value.outcome === "string"
    && typeof value.description === "string"
  );
}

function isRunSummary(value: unknown): value is BitbucketRunSummary {
  return (
    isRecord(value)
    && typeof value.id === "number"
    && Number.isSafeInteger(value.id)
    && typeof value.bbWorkspace === "string"
    && typeof value.trigger === "string"
    && isTime(value.startedAt)
    && isTime(value.finishedAt)
    && typeof value.complete === "boolean"
    && (value.failure === null || (typeof value.failure === "string" && RUN_FAILURE_SET.has(value.failure)))
    && Array.isArray(value.checks)
    && value.checks.every(isTestResult)
  );
}

function requireMatchingScope(payload: Record<string, unknown>, access: WorkspaceAccess): void {
  if (
    access.role !== "operator"
    || !isRecord(payload.access)
    || payload.access.workspaceId !== access.workspaceId
    || payload.access.memberId !== access.memberId
    || payload.access.role !== "operator"
  ) {
    throw new BitbucketScopeError();
  }
}

export function decodeConnectionView(payload: unknown, access: WorkspaceAccess): BitbucketConnectionView {
  if (!isRecord(payload)) throw new Error("Invalid Bitbucket Cloud connection");
  requireMatchingScope(payload, access);
  if (
    typeof payload.configured !== "boolean"
    || typeof payload.encryptionConfigured !== "boolean"
    || !Array.isArray(payload.requiredScopes)
    || !payload.requiredScopes.every(isScopePurpose)
    || !(payload.connection === null || isConnectionDetails(payload.connection))
    || !Array.isArray(payload.repositories)
    || !payload.repositories.every(isRepositoryView)
    || !Array.isArray(payload.notCovered)
    || !payload.notCovered.every(isNotCovered)
    || !Array.isArray(payload.retrospectiveApprovals)
    || !payload.retrospectiveApprovals.every(isRetrospectiveApproval)
    || !Array.isArray(payload.manualEvidence)
    || !payload.manualEvidence.every(isManualEvidence)
    || !(payload.latestRun === null || isRunSummary(payload.latestRun))
    || !isConnectorHealth(payload.health)
  ) {
    throw new Error("Invalid Bitbucket Cloud connection");
  }
  return payload as unknown as BitbucketConnectionView;
}

function decodeRetrospectiveApproval(payload: unknown): BitbucketRetrospectiveApprovalRecord {
  if (!isRetrospectiveApproval(payload)) throw new Error("Invalid Bitbucket Cloud retrospective approval");
  return payload;
}

function decodeManualEvidence(payload: unknown): BitbucketManualEvidenceRecord {
  if (!isManualEvidence(payload)) throw new Error("Invalid Bitbucket Cloud manual evidence");
  return payload;
}

async function requestJson(path: string, access: WorkspaceAccess, options: RequestInit): Promise<unknown> {
  if (access.role !== "operator") throw new BitbucketScopeError();
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) {
    const code = isRecord(payload) && typeof payload.error === "string" ? payload.error : undefined;
    throw new BitbucketApiError(response.status, code, payload);
  }
  return payload;
}

export async function loadBitbucketConnection(
  access: WorkspaceAccess,
  signal?: AbortSignal,
): Promise<BitbucketConnectionView> {
  return decodeConnectionView(await requestJson(BITBUCKET_PATH, access, { signal }), access);
}

export async function connectBitbucketWorkspace(
  access: WorkspaceAccess,
  input: BitbucketConnectRequest,
): Promise<BitbucketConnectionView> {
  const payload = await requestJson(`${BITBUCKET_PATH}/connect`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  return decodeConnectionView(payload, access);
}

export async function disconnectBitbucketWorkspace(access: WorkspaceAccess): Promise<BitbucketConnectionView> {
  const payload = await requestJson(`${BITBUCKET_PATH}/disconnect`, access, { method: "POST" });
  return decodeConnectionView(payload, access);
}

export async function runBitbucketCollection(access: WorkspaceAccess): Promise<BitbucketConnectionView> {
  const payload = await requestJson(`${BITBUCKET_PATH}/runs`, access, { method: "POST" });
  return decodeConnectionView(payload, access);
}

export async function configureBitbucketSchedule(
  access: WorkspaceAccess,
  input: BitbucketScheduleRequest,
): Promise<BitbucketConnectionView> {
  const payload = await requestJson(`${BITBUCKET_PATH}/schedule`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  return decodeConnectionView(payload, access);
}

export async function decideBitbucketRepository(
  access: WorkspaceAccess,
  repositoryUuid: string,
  input: BitbucketDecideRepositoryRequest,
): Promise<BitbucketConnectionView> {
  const payload = await requestJson(
    `${BITBUCKET_PATH}/repositories/${encodeURIComponent(repositoryUuid)}`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(input),
    },
  );
  return decodeConnectionView(payload, access);
}

export async function recordBitbucketRetrospectiveApproval(
  access: WorkspaceAccess,
  input: BitbucketRetrospectiveApprovalRequest,
): Promise<BitbucketRetrospectiveApprovalRecord> {
  const payload = await requestJson(`${BITBUCKET_PATH}/retrospective-approvals`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  return decodeRetrospectiveApproval(payload);
}

export async function recordBitbucketManualEvidence(
  access: WorkspaceAccess,
  input: BitbucketManualEvidenceRequest,
): Promise<BitbucketManualEvidenceRecord> {
  const payload = await requestJson(`${BITBUCKET_PATH}/manual-evidence`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
  });
  return decodeManualEvidence(payload);
}

/** Human-readable titles and guidance for run-level failures, never exposing raw API codes. */
export const RUN_FAILURES: Record<BitbucketRunFailure, { title: string; description: string }> = {
  token_unreadable: {
    title: "The Bitbucket Cloud API token could not be read",
    description: "Check that the server token file is readable and contains a valid scoped Bitbucket Cloud API token, then run again.",
  },
  token_refused: {
    title: "Bitbucket Cloud refused the API token",
    description: "The API token may have been revoked or expired. Rotate the server token file and reconnect, then run again.",
  },
  scope_denied: {
    title: "Bitbucket Cloud refused a required read-only scope",
    description: "Ensure the API token grants pull request, repository, and workspace read scopes, then run again.",
  },
  rate_limited: {
    title: "Bitbucket Cloud rate-limited the collection run",
    description: "Wait for the rolling one-hour rate-limit window to clear, then run again.",
  },
  unavailable: {
    title: "Bitbucket Cloud could not be reached",
    description: "The service was unreachable or did not return a complete response. Try running again.",
  },
};

export function connectErrorMessage(error: unknown): string {
  if (!(error instanceof BitbucketApiError)) {
    return "Could not connect to Bitbucket Cloud. Try again.";
  }
  if (error.status === 409) {
    if (isWorkspaceConflictPayload(error.payload)) {
      return `Bitbucket Cloud is currently connected to workspace ${error.payload.currentWorkspace}. Disconnect it before connecting to ${error.payload.requestedWorkspace}.`;
    }
    switch (error.code) {
      case "bitbucket_not_configured":
        return "Bitbucket Cloud is not configured on this server. Check Setup check for missing server settings.";
      case "bitbucket_token_unreadable":
        return "The server API token file could not be read or does not contain a valid scoped API token.";
      case "bitbucket_token_refused":
        return "Bitbucket Cloud refused the server API token. Check the token file and optional account email, then try again.";
      case "bitbucket_scope_denied":
        return "The server API token is missing one of the required read-only Bitbucket Cloud scopes.";
      case "bitbucket_workspace_not_found":
        return "That Bitbucket Cloud workspace was not found or is not accessible to the configured API token.";
      case "connector_disconnected":
        return "Bitbucket Cloud was disconnected while connecting. Refresh and try again.";
      case "collection_paused":
        return "Collection is paused until an administrator confirms this restored installation.";
      default:
        return "Bitbucket Cloud could not be connected because the connection state changed. Refresh and try again.";
    }
  }
  if (error.status === 502) {
    return error.code === "bitbucket_rate_limited"
      ? "Bitbucket Cloud rate-limited the request. Wait and try again."
      : "Bitbucket Cloud could not be reached or repository discovery did not complete. Try again.";
  }
  if (error.status === 400) {
    return "Check the Bitbucket workspace slug, account email, and schedule interval.";
  }
  return "Could not connect to Bitbucket Cloud. Try again.";
}

export function runErrorMessage(error: unknown): string {
  if (!(error instanceof BitbucketApiError)) return "The Bitbucket Cloud run could not start.";
  if (error.status === 404) return "Bitbucket Cloud is not connected.";
  if (error.status === 409) {
    switch (error.code) {
      case "bitbucket_run_in_progress":
        return "A Bitbucket Cloud run is already in progress.";
      case "bitbucket_not_configured":
        return "Bitbucket Cloud is not configured on this server.";
      case "collection_paused":
        return "Collection is paused until an administrator confirms this restored installation.";
      default:
        return "The run could not start right now. Try again.";
    }
  }
  return "The Bitbucket Cloud run could not complete. Try again.";
}

export function scheduleErrorMessage(error: unknown): string {
  if (!(error instanceof BitbucketApiError)) return "The schedule could not be saved. Try again.";
  if (error.status === 404) return "Bitbucket Cloud is not connected.";
  if (error.status === 400) return "Enter a whole number of hours from 1 to 168.";
  return "The schedule could not be saved. Try again.";
}

export function disconnectErrorMessage(error: unknown): string {
  if (error instanceof BitbucketApiError && error.status === 404) {
    return "Bitbucket Cloud is already disconnected.";
  }
  return "Bitbucket Cloud could not be disconnected. Try again.";
}

export function repositoryDecisionErrorMessage(error: unknown): string {
  if (!(error instanceof BitbucketApiError)) return "The repository decision could not be saved. Try again.";
  if (error.status === 404) return "That repository or connection is no longer available.";
  if (error.status === 400) return "Check the production branch name or out-of-scope reason and try again.";
  return "The repository decision could not be saved. Try again.";
}

export function retrospectiveApprovalError(error: unknown): { field?: "approver"; message: string } {
  if (!(error instanceof BitbucketApiError)) {
    return { message: "The retrospective approval could not be recorded. Try again." };
  }
  if (error.status === 404) {
    return { message: "The Bitbucket Cloud connection or repository was not found." };
  }
  if (error.status === 400) {
    if (isRetrospectiveApproverErrorPayload(error.payload)) {
      if (error.payload.error === "self_approval_not_allowed") {
        return {
          field: "approver",
          message: `Approver ${error.payload.approverBitbucketUuid} authored this pull request and cannot approve their own change.`,
        };
      }
      return {
        field: "approver",
        message: `Approver ${error.payload.approverBitbucketUuid} is not a recognized Bitbucket user UUID for this workspace.`,
      };
    }
    return { message: "Check the repository, pull request number, approver UUID, and reason." };
  }
  return { message: "The retrospective approval could not be recorded. Try again." };
}

export function manualEvidenceErrorMessage(error: unknown): string {
  if (!(error instanceof BitbucketApiError)) {
    return "The manual evidence could not be recorded. Try again.";
  }
  if (error.status === 404) {
    return "The active Bitbucket Cloud connection, target, or evidence document version was not found.";
  }
  if (error.status === 400) {
    return "Check the check target, production branch, date, evidence document or SHA-256 digest, and notes.";
  }
  return "The manual evidence could not be recorded. Try again.";
}

export function effectiveHealth(view: BitbucketConnectionView): ConnectorHealth {
  if (!view.configured || !view.connection || !view.connection.connected) {
    return "not_configured";
  }
  return view.health;
}
