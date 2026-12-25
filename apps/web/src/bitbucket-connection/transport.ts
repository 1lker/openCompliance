import { connectorText } from "../connectors/connectorText";
import { isConnectorHealth, type ConnectorHealth, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { sameMemberScope } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import {
  isNullableBoolean,
  isNullableString,
  isNullableTimestamp,
  isRecord,
  isTimestamp,
} from "../shared/decoders";
import { EMAIL_MAX } from "../shared/limits";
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

export const MANUAL_RULES = [
  {
    id: "bitbucket-production-branch-restricted",
    get title() { return connectorText("providers.bitbucket.bitbucketProductionBranchRestricted"); },
    scope: "repository" as const,
  },
  {
    id: "bitbucket-approvals-required-to-merge",
    get title() { return connectorText("providers.bitbucket.bitbucketApprovalsRequiredToMerge"); },
    scope: "repository" as const,
  },
  {
    id: "bitbucket-workspace-2fa-required",
    get title() { return connectorText("providers.bitbucket.bitbucketWorkspaceTwoStepVerificationRequired"); },
    scope: "workspace" as const,
  },
] as const;

export type ManualRuleId = (typeof MANUAL_RULES)[number]["id"];

export const BITBUCKET_RULES = [
  {
    ruleId: "bitbucket-merged-pr-approved",
    get title() { return connectorText("providers.bitbucket.bitbucketMergedPullRequestsApproved"); },
  },
  {
    ruleId: "bitbucket-production-branch-restricted",
    get title() { return connectorText("providers.bitbucket.bitbucketProductionBranchRestricted"); },
  },
  {
    ruleId: "bitbucket-approvals-required-to-merge",
    get title() { return connectorText("providers.bitbucket.bitbucketApprovalsRequiredToMerge"); },
  },
  {
    ruleId: "bitbucket-workspace-2fa-required",
    get title() { return connectorText("providers.bitbucket.bitbucketWorkspaceTwoStepVerificationRequired"); },
  },
  {
    ruleId: "bitbucket-members-2fa",
    get title() { return connectorText("providers.bitbucket.bitbucketWorkspaceMembersHaveTwoStepVerification"); },
  },
  {
    ruleId: "bitbucket-workspace-admins-approved",
    get title() { return connectorText("providers.bitbucket.bitbucketWorkspaceAdministratorsApproved"); },
  },
  {
    ruleId: "bitbucket-accounts-linked-to-current-people",
    get title() { return connectorText("providers.bitbucket.bitbucketAccountsLinkedToCurrentPeople"); },
  },
  {
    ruleId: "bitbucket-repository-visibility-approved",
    get title() { return connectorText("providers.bitbucket.bitbucketRepositoryVisibilityApproved"); },
  },
  {
    ruleId: "bitbucket-in-scope-repositories-covered",
    get title() { return connectorText("providers.bitbucket.bitbucketInScopeRepositoriesCovered"); },
  },
] as const;

export class BitbucketScopeError extends Error {
  constructor() {
    super("Bitbucket Cloud response did not match the signed-in session");
    this.name = "BitbucketScopeError";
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
  if (trimmed.length === 0 || trimmed.length > EMAIL_MAX) return false;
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
    && isNullableTimestamp(value.nextDueAt)
    && typeof value.connected === "boolean"
    && isTimestamp(value.connectedAt)
    && isPerson(value.connectedBy)
    && isNullableTimestamp(value.disconnectedAt)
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
    && isNullableBoolean(value.isPrivate)
    && typeof value.accessible === "boolean"
    && (value.decision === null || (typeof value.decision === "string" && DECISION_SET.has(value.decision)))
    && isNullableString(value.decidedName)
    && isNullableString(value.outOfScopeReason)
    && isNullablePerson(value.decidedBy)
    && isNullableTimestamp(value.decidedAt)
    && isTimestamp(value.lastSeenAt)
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
    && isTimestamp(value.approvedAt)
    && typeof value.reason === "string"
    && (value.recordedByName === undefined || isNullableString(value.recordedByName))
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
    && isTimestamp(value.recordedAt)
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
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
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
    || typeof payload.access.workspaceId !== "string"
    || typeof payload.access.memberId !== "string"
    || typeof payload.access.role !== "string"
    || !sameMemberScope(
      {
        workspaceId: payload.access.workspaceId,
        memberId: payload.access.memberId,
        role: payload.access.role as WorkspaceAccess["role"],
      },
      access,
    )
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
    throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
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
    get title() { return connectorText("providers.bitbucket.theBitbucketCloudAPITokenCouldNotBe"); },
    get description() { return connectorText("providers.bitbucket.checkThatTheServerTokenFileIsReadable"); },
  },
  token_refused: {
    get title() { return connectorText("providers.bitbucket.bitbucketCloudRefusedTheAPIToken"); },
    get description() { return connectorText("providers.bitbucket.theAPITokenMayHaveBeenRevokedOr"); },
  },
  scope_denied: {
    get title() { return connectorText("providers.bitbucket.bitbucketCloudRefusedARequiredScope"); },
    get description() { return connectorText("providers.bitbucket.ensureTheAPITokenGrantsPullRequestRepository"); },
  },
  rate_limited: {
    get title() { return connectorText("providers.bitbucket.bitbucketCloudRateLimitedTheCollectionRun"); },
    get description() { return connectorText("providers.bitbucket.waitForTheRollingOneHourRateLimit"); },
  },
  unavailable: {
    get title() { return connectorText("providers.bitbucket.bitbucketCloudCouldNotBeReached"); },
    get description() { return connectorText("providers.bitbucket.theServiceWasUnreachableOrDidNotReturn"); },
  },
};

export function connectErrorMessage(error: unknown): string {
  if (!(error instanceof ApiError)) {
    return connectorText("providers.bitbucket.couldNotConnectToBitbucketCloudTryAgain");
  }
  if (error.status === 409) {
    if (isWorkspaceConflictPayload(error.payload)) {
      return connectorText("providers.bitbucket.bitbucketCloudIsCurrentlyConnectedToWorkspaceDisconnect", { v0: error.payload.currentWorkspace, v1: error.payload.requestedWorkspace });
    }
    switch (error.code) {
      case "bitbucket_not_configured":
        return connectorText("providers.bitbucket.bitbucketCloudIsNotConfiguredOnThisServer");
      case "bitbucket_token_unreadable":
        return connectorText("providers.bitbucket.theServerAPITokenFileCouldNotBe");
      case "bitbucket_token_refused":
        return connectorText("providers.bitbucket.bitbucketCloudRefusedTheServerAPITokenCheck");
      case "bitbucket_scope_denied":
        return connectorText("providers.bitbucket.theServerAPITokenIsMissingOneOf");
      case "bitbucket_workspace_not_found":
        return connectorText("providers.bitbucket.thatBitbucketCloudWorkspaceWasNotFoundOr");
      case "connector_disconnected":
        return connectorText("providers.bitbucket.bitbucketCloudWasDisconnectedWhileConnectingRefreshAnd");
      case "collection_paused":
        return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2");
      default:
        return connectorText("providers.bitbucket.bitbucketCloudCouldNotBeConnectedBecauseThe");
    }
  }
  if (error.status === 502) {
    return error.code === "bitbucket_rate_limited"
      ? connectorText("providers.bitbucket.bitbucketCloudRateLimitedTheRequestWaitAnd")
      : connectorText("providers.bitbucket.bitbucketCloudCouldNotBeReachedOrRepository");
  }
  if (error.status === 400) {
    return connectorText("providers.bitbucket.checkTheBitbucketWorkspaceSlugAccountEmailAnd");
  }
  return connectorText("providers.bitbucket.couldNotConnectToBitbucketCloudTryAgain");
}

export function runErrorMessage(error: unknown): string {
  if (!(error instanceof ApiError)) return connectorText("providers.bitbucket.theBitbucketCloudRunCouldNotStart");
  if (error.status === 404) return connectorText("providers.bitbucket.bitbucketCloudIsNotConnected");
  if (error.status === 409) {
    switch (error.code) {
      case "bitbucket_run_in_progress":
        return connectorText("providers.bitbucket.aBitbucketCloudRunIsAlreadyInProgress");
      case "bitbucket_not_configured":
        return connectorText("providers.bitbucket.bitbucketCloudIsNotConfiguredOnThisServer2");
      case "collection_paused":
        return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2");
      default:
        return connectorText("providers.bitbucket.theRunCouldNotStartRightNowTry");
    }
  }
  return connectorText("providers.bitbucket.theBitbucketCloudRunCouldNotCompleteTry");
}

export function scheduleErrorMessage(error: unknown): string {
  if (!(error instanceof ApiError)) return connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain");
  if (error.status === 404) return connectorText("providers.bitbucket.bitbucketCloudIsNotConnected");
  if (error.status === 400) return connectorText("providers.common.enterAWholeNumberOfHoursFrom12");
  return connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain");
}

export function disconnectErrorMessage(error: unknown): string {
  if (error instanceof ApiError && error.status === 404) {
    return connectorText("providers.bitbucket.bitbucketCloudIsAlreadyDisconnected");
  }
  return connectorText("providers.bitbucket.bitbucketCloudCouldNotBeDisconnectedTryAgain");
}

export function repositoryDecisionErrorMessage(error: unknown): string {
  if (!(error instanceof ApiError)) return connectorText("providers.common.theRepositoryDecisionCouldNotBeSavedTry");
  if (error.status === 404) return connectorText("providers.bitbucket.thatRepositoryOrConnectionIsNoLongerAvailable");
  if (error.status === 400) return connectorText("providers.bitbucket.checkTheProductionBranchNameOrOutOf");
  return connectorText("providers.common.theRepositoryDecisionCouldNotBeSavedTry");
}

export function retrospectiveApprovalError(error: unknown): { field?: "approver"; message: string } {
  if (!(error instanceof ApiError)) {
    return { message: connectorText("providers.common.theRetrospectiveApprovalCouldNotBeRecordedTry") };
  }
  if (error.status === 404) {
    return { message: connectorText("providers.bitbucket.theBitbucketCloudConnectionOrRepositoryWasNot") };
  }
  if (error.status === 400) {
    if (isRetrospectiveApproverErrorPayload(error.payload)) {
      if (error.payload.error === "self_approval_not_allowed") {
        return {
          field: "approver",
          message: connectorText("providers.bitbucket.approverAuthoredThisPullRequestAndCannotApprove", { v0: error.payload.approverBitbucketUuid }),
        };
      }
      return {
        field: "approver",
        message: connectorText("providers.bitbucket.approverIsNotARecognizedBitbucketUserUUID", { v0: error.payload.approverBitbucketUuid }),
      };
    }
    return { message: connectorText("providers.bitbucket.checkTheRepositoryPullRequestNumberApproverUUID") };
  }
  return { message: connectorText("providers.common.theRetrospectiveApprovalCouldNotBeRecordedTry") };
}

export function manualEvidenceErrorMessage(error: unknown): string {
  if (!(error instanceof ApiError)) {
    return connectorText("providers.bitbucket.theManualEvidenceCouldNotBeRecordedTry");
  }
  if (error.status === 404) {
    return connectorText("providers.bitbucket.theActiveBitbucketCloudConnectionTargetOrEvidence");
  }
  if (error.status === 400) {
    return connectorText("providers.bitbucket.checkTheCheckTargetProductionBranchDateEvidence");
  }
  return connectorText("providers.bitbucket.theManualEvidenceCouldNotBeRecordedTry");
}

export function effectiveHealth(view: BitbucketConnectionView): ConnectorHealth {
  if (!view.configured || !view.connection || !view.connection.connected) {
    return "not_configured";
  }
  return view.health;
}
