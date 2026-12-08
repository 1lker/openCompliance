import { decodeWorkspaceAccess, isRecord, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import type { components } from "../generated/schema";

type Schemas = components["schemas"];

export type AzureDevopsAuthKind = Schemas["AzureDevopsAuthKind"];
export type AzureDevopsConnectionView = Schemas["AzureDevopsConnectionView"];
export type AzureDevopsConnectionDetails = Schemas["AzureDevopsConnectionDetails"];
export type AzureDevopsSchedule = Schemas["AzureDevopsSchedule"];
export type AzureDevopsScopePurpose = Schemas["AzureDevopsScopePurpose"];
export type AzureDevopsRepository = Schemas["AzureDevopsRepository"];
export type AzureDevopsRepositoryDecision = Schemas["AzureDevopsRepositoryDecision"];
export type AzureDevopsNotCoveredRepository = Schemas["AzureDevopsNotCoveredRepository"];
export type AzureDevopsNotCoveredReason = Schemas["AzureDevopsNotCoveredReason"];
export type AzureDevopsRun = Schemas["AzureDevopsRun"];
export type AzureDevopsRunCheck = Schemas["AzureDevopsRunCheck"];
export type AzureDevopsPrReceipt = Schemas["AzureDevopsPrReceipt"];
export type AzureDevopsPrVerdict = Schemas["AzureDevopsPrVerdict"];
export type AzureDevopsRetrospectiveApproval = Schemas["AzureDevopsRetrospectiveApproval"];
export type AzureDevopsConnectRequest = Schemas["AzureDevopsConnectRequest"];
export type AzureDevopsScheduleRequest = Schemas["AzureDevopsScheduleRequest"];
export type AzureDevopsRepositoryDecisionRequest = Schemas["AzureDevopsRepositoryDecisionRequest"];
export type AzureDevopsRetrospectiveApprovalRequest = Schemas["AzureDevopsRetrospectiveApprovalRequest"];

export const AZURE_DEVOPS_PATH = "/api/connectors/azure-devops";

const HEALTH_STATES: ReadonlySet<string> = new Set([
  "not_configured",
  "configured",
  "verified",
  "degraded",
  "revoked",
]);

const AUTH_KINDS: ReadonlySet<string> = new Set<AzureDevopsAuthKind>([
  "entra_client_secret",
  "entra_client_certificate",
  "entra_managed_identity",
  "pat",
  "delegated_token",
]);

const NOT_COVERED_REASONS: ReadonlySet<string> = new Set<AzureDevopsNotCoveredReason>([
  "undecided",
  "no_longer_accessible",
  "disabled",
  "in_maintenance",
  "renamed",
  "no_production_branch",
]);

const PR_VERDICTS: ReadonlySet<string> = new Set<AzureDevopsPrVerdict>([
  "approved",
  "emergency_retro_approved",
  "creator_only_approval",
  "group_only_approval",
  "unapproved",
  "rejected_by_reviewer",
  "emergency_past_deadline",
  "emergency_inside_window",
  "retro_approver_unverifiable",
  "missing_emergency_label_setting",
  "missing_retro_approval_time_setting",
  "labels_unreadable",
  "invalid_status_or_target_branch",
  "missing_required_fields",
]);

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

function isOptionalNullableString(value: unknown): value is string | null | undefined {
  return value === undefined || value === null || typeof value === "string";
}

function isNullableBoolean(value: unknown): value is boolean | null {
  return value === null || typeof value === "boolean";
}

function isOptionalNullableBoolean(value: unknown): value is boolean | null | undefined {
  return value === undefined || value === null || typeof value === "boolean";
}

function isOptionalNullableNumber(value: unknown): value is number | null | undefined {
  return value === undefined || value === null || typeof value === "number";
}

function isStrings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isAuthKind(value: unknown): value is AzureDevopsAuthKind {
  return typeof value === "string" && AUTH_KINDS.has(value);
}

function isPersonRef(value: unknown): boolean {
  return isRecord(value)
    && typeof value.id === "string"
    && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function isSchedule(value: unknown): value is AzureDevopsSchedule | null {
  return value === null
    || (isRecord(value) && typeof value.enabled === "boolean" && typeof value.intervalHours === "number");
}

function isConnectionDetails(value: unknown): value is AzureDevopsConnectionDetails {
  return isRecord(value)
    && typeof value.organization === "string"
    && isAuthKind(value.authKind)
    && isNullableString(value.tenantId)
    && isNullableString(value.clientId)
    && isNullableString(value.auditingPolicyConfirmed)
    && isSchedule(value.schedule)
    && (value.nextRunAt === null || isTime(value.nextRunAt))
    && typeof value.running === "boolean"
    && typeof value.disconnected === "boolean"
    && (value.disconnectedAt === null || isTime(value.disconnectedAt))
    && isTime(value.connectedAt)
    && isPersonRef(value.connectedBy);
}

function isScopePurpose(value: unknown): value is AzureDevopsScopePurpose {
  return isRecord(value) && typeof value.scope === "string" && typeof value.purpose === "string";
}

function isRepository(value: unknown): value is AzureDevopsRepository {
  return isRecord(value)
    && typeof value.repositoryId === "string"
    && typeof value.projectId === "string"
    && typeof value.projectName === "string"
    && typeof value.name === "string"
    && isNullableString(value.webUrl)
    && isNullableString(value.defaultBranch)
    && isNullableString(value.productionBranch)
    && isNullableString(value.decision)
    && isNullableString(value.outOfScopeReason)
    && isNullableString(value.decidedName)
    && (value.decidedAt === null || isTime(value.decidedAt))
    && typeof value.accessible === "boolean"
    && isNullableBoolean(value.isDisabled)
    && isNullableBoolean(value.isInMaintenance)
    && isNullableBoolean(value.isFork)
    && isTime(value.lastSeenAt);
}

function isNotCovered(value: unknown): value is AzureDevopsNotCoveredRepository {
  return isRecord(value)
    && typeof value.repositoryId === "string"
    && typeof value.fullName === "string"
    && Array.isArray(value.reasons)
    && value.reasons.every((reason) => typeof reason === "string" && NOT_COVERED_REASONS.has(reason));
}

function isRetrospectiveApproval(value: unknown): value is AzureDevopsRetrospectiveApproval {
  return isRecord(value)
    && typeof value.approverMemberId === "string"
    && isOptionalNullableString(value.approverAdoId)
    && isOptionalNullableString(value.approverResolvedId)
    && isTime(value.approvedAt)
    && typeof value.reason === "string";
}

function isPrReviewer(value: unknown): boolean {
  return isRecord(value)
    && isOptionalNullableString(value.id)
    && isOptionalNullableString(value.uniqueName)
    && isOptionalNullableNumber(value.vote)
    && isOptionalNullableBoolean(value.isRequired)
    && isOptionalNullableBoolean(value.isContainer)
    && isOptionalNullableBoolean(value.hasDeclined)
    && isStrings(value.votedFor);
}

function isPrReceipt(value: unknown): value is AzureDevopsPrReceipt {
  return isRecord(value)
    && typeof value.pullRequestId === "number"
    && typeof value.repositoryId === "string"
    && typeof value.repositoryName === "string"
    && isOptionalNullableString(value.status)
    && isOptionalNullableString(value.targetRefName)
    && (value.closedDate === undefined || value.closedDate === null || isTime(value.closedDate))
    && isOptionalNullableString(value.createdById)
    && isOptionalNullableString(value.createdByUniqueName)
    && isOptionalNullableString(value.closedById)
    && isOptionalNullableString(value.lastMergeSourceCommit)
    && isOptionalNullableString(value.lastMergeCommit)
    && isOptionalNullableBoolean(value.bypassPolicy)
    && isOptionalNullableString(value.bypassReason)
    && (value.reviewersPresent === undefined || typeof value.reviewersPresent === "boolean")
    && Array.isArray(value.reviewers)
    && value.reviewers.every(isPrReviewer)
    && typeof value.labelsRead === "boolean"
    && isStrings(value.labels)
    && isOptionalNullableString(value.emergencyLabelMatched)
    && isOptionalNullableNumber(value.retrospectiveApprovalDays)
    && (value.retrospectiveDeadline === undefined
      || value.retrospectiveDeadline === null
      || isTime(value.retrospectiveDeadline))
    && (value.retrospectiveApproval === undefined
      || value.retrospectiveApproval === null
      || isRetrospectiveApproval(value.retrospectiveApproval))
    && typeof value.verdict === "string"
    && PR_VERDICTS.has(value.verdict)
    && typeof value.outcome === "string";
}

function isRunCheck(value: unknown): value is AzureDevopsRunCheck {
  return isRecord(value)
    && typeof value.checkId === "string"
    && typeof value.ruleId === "string"
    && typeof value.targetId === "string"
    && typeof value.targetName === "string"
    && typeof value.outcome === "string"
    && typeof value.coverage === "string";
}

function isRun(value: unknown): value is AzureDevopsRun {
  if (
    !isRecord(value)
    || typeof value.id !== "number"
    || typeof value.organization !== "string"
    || typeof value.trigger !== "string"
    || !isTime(value.startedAt)
    || !isTime(value.finishedAt)
    || typeof value.complete !== "boolean"
    || !isNullableString(value.failure)
    || !Array.isArray(value.checks)
    || !value.checks.every(isRunCheck)
    || !isRecord(value.receipt)
  ) {
    return false;
  }
  const { receipt } = value;
  return typeof receipt.organization === "string"
    && isTime(receipt.startedAt)
    && isTime(receipt.finishedAt)
    && Array.isArray(receipt.prReceipts)
    && receipt.prReceipts.every(isPrReceipt)
    && Array.isArray(receipt.entries);
}

function requireOperatorScope(payload: unknown, access: WorkspaceAccess): WorkspaceAccess {
  if (!isRecord(payload) || access.role !== "operator") {
    throw new ControlScopeError();
  }
  let returned: WorkspaceAccess;
  try {
    returned = decodeWorkspaceAccess(payload.access);
  } catch {
    throw new ControlScopeError();
  }
  if (
    returned.role !== "operator"
    || returned.workspaceId !== access.workspaceId
    || returned.memberId !== access.memberId
  ) {
    throw new ControlScopeError();
  }
  return returned;
}

function decodeConnectionView(payload: unknown, access: WorkspaceAccess): AzureDevopsConnectionView {
  const returnedAccess = requireOperatorScope(payload, access);
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || !(payload.configuredAuthKind === null || isAuthKind(payload.configuredAuthKind))
    || !(payload.connection === null || isConnectionDetails(payload.connection))
    || typeof payload.health !== "string"
    || !HEALTH_STATES.has(payload.health)
    || !Array.isArray(payload.scopes)
    || !payload.scopes.every(isScopePurpose)
    || !Array.isArray(payload.repositories)
    || !payload.repositories.every(isRepository)
    || !Array.isArray(payload.notCovered)
    || !payload.notCovered.every(isNotCovered)
    || !(payload.latestRun === null || isRun(payload.latestRun))
  ) {
    throw new Error("Invalid Azure DevOps connection");
  }
  return {
    ...(payload as unknown as AzureDevopsConnectionView),
    access: returnedAccess,
  };
}

function decodeRepository(payload: unknown): AzureDevopsRepository {
  if (!isRepository(payload)) throw new Error("Invalid Azure DevOps repository");
  return payload;
}

function decodeRetrospectiveApproval(payload: unknown): AzureDevopsRetrospectiveApproval {
  if (!isRetrospectiveApproval(payload)) throw new Error("Invalid Azure DevOps retrospective approval");
  return payload;
}

async function requestJson(path: string, access: WorkspaceAccess, options: RequestInit): Promise<unknown> {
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

/** Reads the workspace's Azure DevOps connection, discovered repositories, scopes and latest run. */
export async function loadAzureDevOpsConnection(
  access: WorkspaceAccess,
  signal: AbortSignal,
): Promise<AzureDevopsConnectionView> {
  const payload = await requestJson(AZURE_DEVOPS_PATH, access, { signal });
  return decodeConnectionView(payload, access);
}

/** Connects or re-verifies the workspace's Azure DevOps organisation using server-configured credentials. */
export async function connectAzureDevOps(
  access: WorkspaceAccess,
  body: AzureDevopsConnectRequest,
): Promise<AzureDevopsConnectionView> {
  const payload = await requestJson(`${AZURE_DEVOPS_PATH}/connect`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return decodeConnectionView(payload, access);
}

/** Disconnects Azure DevOps, wiping sealed credentials and stopping scheduled runs. */
export async function disconnectAzureDevOps(
  access: WorkspaceAccess,
): Promise<AzureDevopsConnectionView> {
  const payload = await requestJson(`${AZURE_DEVOPS_PATH}/disconnect`, access, {
    method: "POST",
  });
  return decodeConnectionView(payload, access);
}

/** Starts a manual Azure DevOps collection run (HTTP 202). */
export async function runAzureDevOpsNow(
  access: WorkspaceAccess,
): Promise<AzureDevopsConnectionView> {
  const payload = await requestJson(`${AZURE_DEVOPS_PATH}/runs`, access, {
    method: "POST",
  });
  return decodeConnectionView(payload, access);
}

/** Updates scheduled collection settings and/or operator auditing confirmation. */
export async function configureAzureDevOpsSchedule(
  access: WorkspaceAccess,
  body: AzureDevopsScheduleRequest,
): Promise<AzureDevopsConnectionView> {
  const payload = await requestJson(`${AZURE_DEVOPS_PATH}/schedule`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return decodeConnectionView(payload, access);
}

/** Records a repository scope decision (selected + optional production branch, or out_of_scope + reason). */
export async function decideAzureDevOpsRepository(
  access: WorkspaceAccess,
  repositoryId: string,
  body: AzureDevopsRepositoryDecisionRequest,
): Promise<AzureDevopsRepository> {
  const payload = await requestJson(
    `${AZURE_DEVOPS_PATH}/repositories/${encodeURIComponent(repositoryId)}`,
    access,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    },
  );
  return decodeRepository(payload);
}

/** Records a server-timestamped retrospective approval for an emergency pull request. */
export async function recordAzureDevOpsRetrospectiveApproval(
  access: WorkspaceAccess,
  body: AzureDevopsRetrospectiveApprovalRequest,
): Promise<AzureDevopsRetrospectiveApproval> {
  const payload = await requestJson(`${AZURE_DEVOPS_PATH}/retrospective-approvals`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  return decodeRetrospectiveApproval(payload);
}

export type OrganizationConflict = {
  connectedOrganization: string;
  requestedOrganization: string;
};

/** Extracts structured organisation-switch conflict details from a 409 `different_organization_connected` error. */
export function parseOrganizationConflict(error: unknown): OrganizationConflict | null {
  if (!(error instanceof ControlApiError) || error.status !== 409 || error.code !== "different_organization_connected") {
    return null;
  }
  if (
    !isRecord(error.payload)
    || typeof error.payload.connectedOrganization !== "string"
    || typeof error.payload.requestedOrganization !== "string"
  ) {
    return null;
  }
  return {
    connectedOrganization: error.payload.connectedOrganization,
    requestedOrganization: error.payload.requestedOrganization,
  };
}

export type RetrospectiveApproverRejection = {
  code: "invalid_retrospective_approver" | "self_approval_not_allowed";
  approverId: string;
  message: string;
};

/** Extracts structured approver rejection details from a 400 retrospective-approval error. */
export function parseRetrospectiveApproverRejection(error: unknown): RetrospectiveApproverRejection | null {
  if (
    !(error instanceof ControlApiError)
    || error.status !== 400
    || (error.code !== "invalid_retrospective_approver" && error.code !== "self_approval_not_allowed")
  ) {
    return null;
  }
  if (
    !isRecord(error.payload)
    || typeof error.payload.approverId !== "string"
    || typeof error.payload.message !== "string"
  ) {
    return null;
  }
  return {
    code: error.code,
    approverId: error.payload.approverId,
    message: error.payload.message,
  };
}
