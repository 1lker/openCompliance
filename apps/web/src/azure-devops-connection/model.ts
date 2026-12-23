import { connectorText } from "../connectors/connectorText";
import { formatNumber } from "../i18n";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { DOMAIN_MAX, TEXT_MAX } from "../shared/limits";
import { stateValueText, type TestSetting } from "../test-catalog/settings";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import { meets, reachesSection } from "../workspace-session/capabilities";
import {
  parseOrganizationConflict,
  parseRetrospectiveApproverRejection,
  type AzureDevopsAuthKind,
  type AzureDevopsNotCoveredReason,
  type AzureDevopsPrReceipt,
  type AzureDevopsPrVerdict,
  type AzureDevopsRepository,
  type AzureDevopsRun,
  type AzureDevopsRunCheck,
  type AzureDevopsTest,
} from "./transport";

export const EMERGENCY_RULE_ID = "ado-merged-pr-approved";
export const EMERGENCY_SETTING_KEYS = ["emergency_label", "retrospective_approval_days"] as const;

export const AUTH_KIND_LABELS: Record<AzureDevopsAuthKind, string> = {
  get entra_client_secret() { return connectorText("providers.azureDevops.entraClientSecret"); },
  get entra_client_certificate() { return connectorText("providers.azureDevops.entraCertificate"); },
  get entra_managed_identity() { return connectorText("providers.azureDevops.entraManagedIdentity"); },
  get pat() { return connectorText("providers.azureDevops.personalAccessToken"); },
  get delegated_token() { return connectorText("providers.azureDevops.entraDelegatedToken"); },
};

export const RUN_FAILURES: Record<string, { title: string; description: string }> = {
  credential_unreadable: {
    get title() { return connectorText("providers.azureDevops.theAzureDevOpsCredentialCouldNotBeRead"); },
    get description() { return connectorText("providers.azureDevops.nothingWasReadCheckTheServerSConfigured"); },
  },
  credential_refused: {
    get title() { return connectorText("providers.azureDevops.azureDevOpsRefusedTheCredential"); },
    get description() { return connectorText("providers.azureDevops.nothingWasReadTheCredentialMayHaveExpired"); },
  },
  missing_permission: {
    get title() { return connectorText("providers.azureDevops.azureDevOpsRefusedRequiredPermissions"); },
    get description() { return connectorText("providers.azureDevops.nothingWasReadGrantTheReadOnlyScopes"); },
  },
  rate_limited: {
    get title() { return connectorText("providers.azureDevops.azureDevOpsRateLimitedTheRun"); },
    get description() { return connectorText("providers.azureDevops.theRunStoppedBeforeReadingTheFullOrganisation"); },
  },
  run_budget_reached: {
    get title() { return connectorText("providers.azureDevops.theAzureDevOpsRunStoppedAtItsTime"); },
    get description() { return connectorText("providers.azureDevops.theRunStoppedBeforeReadingTheFullOrganisation2"); },
  },
  unavailable: {
    get title() { return connectorText("providers.azureDevops.azureDevOpsCouldNotBeReached"); },
    get description() { return connectorText("providers.azureDevops.nothingWasReadRunAgainConnectionHealthShows"); },
  },
};

export const NOT_COVERED_REASON_LABELS: Record<AzureDevopsNotCoveredReason, string> = {
  get undecided() { return connectorText("providers.common.notDecided"); },
  get no_longer_accessible() { return connectorText("providers.azureDevops.noLongerAccessible"); },
  get disabled() { return connectorText("providers.azureDevops.disabled"); },
  get in_maintenance() { return connectorText("providers.azureDevops.inMaintenance"); },
  get renamed() { return connectorText("providers.azureDevops.renamed"); },
  get no_production_branch() { return connectorText("providers.common.noProductionBranch"); },
};

export const PR_VERDICT_LABELS: Record<AzureDevopsPrVerdict, string> = {
  get approved() { return connectorText("providers.azureDevops.approvedByAnIndependentReviewer"); },
  get emergency_retro_approved() { return connectorText("providers.azureDevops.emergencyChangeRetrospectivelyApprovedInTime"); },
  get creator_only_approval() { return connectorText("providers.azureDevops.approvedOnlyByItsCreator"); },
  get group_only_approval() { return connectorText("providers.azureDevops.approvedOnlyByAGroupReviewer"); },
  get unapproved() { return connectorText("providers.azureDevops.completedWithoutAnIndependentApproval"); },
  get rejected_by_reviewer() { return connectorText("providers.azureDevops.completedDespiteAReviewerRejection"); },
  get emergency_past_deadline() { return connectorText("providers.azureDevops.emergencyChangeMissedItsRetrospectiveApprovalDeadline"); },
  get emergency_inside_window() { return connectorText("providers.azureDevops.emergencyChangeAwaitingRetrospectiveApproval"); },
  get retro_approver_unverifiable() { return connectorText("providers.azureDevops.retrospectiveApproverIndependenceCouldNotBeVerified"); },
  get missing_emergency_label_setting() { return connectorText("providers.azureDevops.emergencyChangeLabelIsNotSetYet"); },
  get missing_retro_approval_time_setting() { return connectorText("providers.azureDevops.retrospectiveApprovalWindowIsNotSetYet"); },
  get labels_unreadable() { return connectorText("providers.azureDevops.pullRequestLabelsCouldNotBeRead"); },
  get invalid_status_or_target_branch() { return connectorText("providers.azureDevops.pullRequestStatusOrTargetBranchDidNot"); },
  get missing_required_fields() { return connectorText("providers.azureDevops.requiredPullRequestFieldsWereMissing"); },
};

const EMERGENCY_VERDICTS: ReadonlySet<AzureDevopsPrVerdict> = new Set([
  "emergency_retro_approved",
  "emergency_past_deadline",
  "emergency_inside_window",
  "retro_approver_unverifiable",
  "missing_emergency_label_setting",
  "missing_retro_approval_time_setting",
]);

/** Matches `Members(ADMINISTER)` on all `/api/connectors/azure-devops*` routes. */
export function canAdministerAzureDevOps(access: WorkspaceAccess): boolean {
  return meets(access, "workspace_administration:workspace");
}

/** Matches `Members(READ_TESTS)` on `GET /api/test-catalog/{ruleId}`. */
export function canReadAzureDevOpsTests(access: WorkspaceAccess): boolean {
  return meets(access, "contribution:own_controls | test_settings:workspace");
}

/** Matches `Members(SET_TEST_SETTINGS)` on `PUT /api/test-catalog/{ruleId}/settings/{parameter}`. */
export function canChangeEmergencySettings(access: WorkspaceAccess): boolean {
  return reachesSection(access, "changeTestSettings");
}

export function requiresTenantAndClient(authKind: AzureDevopsAuthKind | null): boolean {
  return authKind === "entra_client_secret" || authKind === "entra_client_certificate";
}

export function isManagedIdentity(authKind: AzureDevopsAuthKind | null): boolean {
  return authKind === "entra_managed_identity";
}

/** Validates an Azure DevOps Services organisation name (1-49 ASCII letters/digits/hyphens). */
export function isValidOrganization(raw: string): boolean {
  const value = raw.trim();
  if (value.length === 0 || value.length > 49) return false;
  return /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/.test(value);
}

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DOMAIN_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;

export function isValidGuid(raw: string): boolean {
  return GUID_RE.test(raw.trim());
}

export function isValidDnsDomain(raw: string): boolean {
  const value = raw.trim();
  if (value.length === 0 || value.length > DOMAIN_MAX || !value.includes(".")) return false;
  return value.split(".").every((label) => DOMAIN_LABEL_RE.test(label));
}

export function isValidTenantId(raw: string): boolean {
  return isValidGuid(raw) || isValidDnsDomain(raw);
}

export function isValidApproverId(raw: string): boolean {
  const value = raw.trim();
  if (isValidGuid(value)) return true;
  const at = value.indexOf("@");
  if (at <= 0 || at !== value.lastIndexOf("@")) return false;
  const local = value.slice(0, at);
  const domain = value.slice(at + 1);
  if (local.length > 64 || !/^[\x21-\x7e]+$/.test(local) || /[:"\\,()<> ;]/.test(local)) return false;
  return isValidDnsDomain(domain);
}

export function repoFullName(repo: Pick<AzureDevopsRepository, "projectName" | "name">): string {
  return `${repo.projectName}/${repo.name}`;
}

export function shortBranch(ref: string | null): string {
  if (!ref) return "";
  return ref.startsWith("refs/heads/") ? ref.slice("refs/heads/".length) : ref;
}

export function notCoveredReasonText(reasons: readonly AzureDevopsNotCoveredReason[]): string {
  return reasons.map((reason) => NOT_COVERED_REASON_LABELS[reason]).join(", ");
}

/** Shows unset emergency-change settings explicitly as "Not set yet", never as a default. */
export function emergencySettingValueText(setting: TestSetting): string {
  if (setting.current.state === "unset") return connectorText("providers.common.notSetYet");
  return stateValueText(setting.current);
}

/** Selects the two emergency-change settings (`emergency_label`, `retrospective_approval_days`). */
export function pickEmergencySettings(settings: readonly TestSetting[]): TestSetting[] {
  const byKey = new Map(settings.map((setting) => [setting.key, setting]));
  const picked: TestSetting[] = [];
  for (const key of EMERGENCY_SETTING_KEYS) {
    const found = byKey.get(key);
    if (found) picked.push(found);
  }
  return picked;
}

export function filterEmergencyPullRequests(run: AzureDevopsRun | null): AzureDevopsPrReceipt[] {
  if (!run) return [];
  return run.receipt.prReceipts.filter(
    (receipt) =>
      receipt.emergencyLabelMatched != null
      || receipt.retrospectiveApproval != null
      || EMERGENCY_VERDICTS.has(receipt.verdict),
  );
}

export function normalizeCheckResult(value: string): CheckResult {
  if (value === "passed" || value === "failed" || value === "insufficient_evidence" || value === "not_applicable") {
    return value;
  }
  return "insufficient_evidence";
}

export type AzureDevOpsTestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  targetCount: number;
  finishedAt: string | null;
  checkId: string | null;
  checks?: readonly { checkId: string; result: CheckResult }[];
};

const OUTCOME_PRIORITY: readonly CheckResult[] = [
  "failed",
  "insufficient_evidence",
  "passed",
  "not_applicable",
  "not_run",
];

function summarizeChecks(checks: readonly AzureDevopsRunCheck[]): {
  result: CheckResult;
  coverage: Coverage;
  checkId: string | null;
} {
  let worst: CheckResult = "not_run";
  let representative: AzureDevopsRunCheck | undefined;
  for (const candidate of OUTCOME_PRIORITY) {
    const match = checks.find((check) => normalizeCheckResult(check.outcome) === candidate);
    if (match) {
      worst = candidate;
      representative = match;
      break;
    }
  }
  const hasUnknown = checks.some((check) => check.coverage === "unknown");
  const hasPartial = checks.some((check) => check.coverage === "partial");
  const coverage: Coverage = hasUnknown ? "not_assessed" : hasPartial ? "partial" : "covered";
  return { result: worst, coverage, checkId: representative?.checkId ?? null };
}

/** Builds the Tests table, one row per check the API lists, from the latest Azure DevOps run. */
export function buildAzureDevOpsTestRows(
  tests: readonly AzureDevopsTest[],
  run: AzureDevopsRun | null,
): AzureDevOpsTestRow[] {
  const byRule = new Map<string, AzureDevopsRunCheck[]>();
  for (const check of run?.checks ?? []) {
    const existing = byRule.get(check.ruleId);
    if (existing) existing.push(check);
    else byRule.set(check.ruleId, [check]);
  }
  return tests.map((rule) => {
    const checks = byRule.get(rule.ruleId) ?? [];
    if (!run || checks.length === 0) {
      return {
        ruleId: rule.ruleId,
        title: rule.title,
        result: "not_run",
        coverage: null,
        targetCount: 0,
        finishedAt: null,
        checkId: null,
      };
    }
    const summary = summarizeChecks(checks);
    return {
      ruleId: rule.ruleId,
      title: rule.title,
      result: summary.result,
      coverage: summary.coverage,
      targetCount: checks.length,
      finishedAt: run.finishedAt,
      checkId: summary.checkId,
      checks: checks.map((check) => ({ checkId: check.checkId, result: normalizeCheckResult(check.outcome) })),
    };
  });
}

export function distinctProjectCount(repositories: readonly AzureDevopsRepository[]): number {
  return new Set(repositories.map((repo) => repo.projectId)).size;
}

export function runFailureDetails(failure: string | null): { title: string; description: string } | null {
  if (!failure) return null;
  return RUN_FAILURES[failure] ?? {
    title: connectorText("providers.azureDevops.theLatestAzureDevOpsRunFailed"),
    description: connectorText("providers.azureDevops.nothingWasReadCheckWorkspaceSettingsAndRun"),
  };
}

export function connectErrorMessage(error: unknown): string {
  const conflict = parseOrganizationConflict(error);
  if (conflict) {
    return connectorText("providers.azureDevops.thisWorkspaceIsAlreadyConnectedToOrganisationDisconnect", { v0: conflict.connectedOrganization, v1: conflict.requestedOrganization });
  }
  if (error instanceof ApiError) {
    switch (error.code) {
      case "azure_devops_not_configured":
        return connectorText("providers.azureDevops.azureDevOpsCredentialsAreNotConfiguredOnThis");
      case "collection_paused":
        return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2");
      case "credential_unreadable":
        return connectorText("providers.azureDevops.theServerCouldNotReadTheConfiguredAzure");
      case "invalid_credential_secret":
      case "credential_refused":
        return connectorText("providers.azureDevops.azureDevOpsRefusedTheServerSConfiguredCredential");
      case "missing_permission":
        return connectorText("providers.azureDevops.theAzureDevOpsCredentialLacksPermissionToList");
      case "invalid_organization":
        return connectorText("providers.azureDevops.enterAValidAzureDevOpsOrganisationNameLetters");
      case "tenant_and_client_required":
        return connectorText("providers.azureDevops.enterBothTheMicrosoftEntraTenantIDAnd");
      case "invalid_tenant_id":
        return connectorText("providers.azureDevops.enterAValidMicrosoftEntraTenantGUIDOr");
      case "invalid_client_id":
        return connectorText("providers.azureDevops.enterAValidMicrosoftEntraApplicationClientID");
      case "managed_identity_config_is_operator_only":
        return connectorText("providers.azureDevops.managedIdentitySettingsComeFromTheServerEnvironment");
      case "invalid_schedule_interval":
        return connectorText("providers.common.enterAWholeNumberOfHoursFrom12");
      case "invalid_auditing_policy_confirmed":
        return connectorText("providers.azureDevops.auditingConfirmationWasNotAcceptedByTheServer");
      case "azure_devops_rate_limited":
        return connectorText("providers.azureDevops.azureDevOpsRateLimitedTheVerificationRequestWait");
      case "azure_devops_unavailable":
        return connectorText("providers.azureDevops.azureDevOpsCouldNotBeReachedTryAgain");
      case "connector_disconnected":
        return connectorText("providers.azureDevops.theConnectionChangedWhileVerifyingRefreshAndTry");
      default:
        break;
    }
    if (error.status === 404) return connectorText("providers.azureDevops.azureDevOpsCannotBeConnectedInThisWorkspace");
    if (error.status === 429) return connectorText("providers.azureDevops.azureDevOpsRateLimitedTheVerificationRequestTry");
    if (error.status === 502) return connectorText("providers.azureDevops.azureDevOpsCouldNotBeReachedTryAgain");
  }
  return connectorText("providers.azureDevops.azureDevOpsCouldNotBeConnectedTryAgain");
}

export function runNowErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.code) {
      case "azure_devops_run_in_progress":
        return connectorText("providers.common.aRunIsAlreadyInProgress");
      case "connector_disconnected":
        return connectorText("providers.azureDevops.azureDevOpsIsDisconnected");
      case "azure_devops_not_configured":
        return connectorText("providers.azureDevops.azureDevOpsIsNotConfiguredOnThisServer");
      case "collection_paused":
        return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2");
      default:
        break;
    }
    if (error.status === 404) return connectorText("providers.azureDevops.noAzureDevOpsConnectionExistsForThisWorkspace");
  }
  return connectorText("providers.azureDevops.theAzureDevOpsCheckCouldNotRun");
}

/** The schedule and the auditing confirmation are saved by one request; `fallback` names the one that was being saved. */
export function scheduleErrorMessage(
  error: unknown,
  fallback = connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain"),
): string {
  if (error instanceof ApiError) {
    switch (error.code) {
      case "connector_disconnected":
        return connectorText("providers.azureDevops.azureDevOpsIsDisconnected");
      case "invalid_schedule_interval":
        return connectorText("providers.common.enterAWholeNumberOfHoursFrom12");
      case "invalid_auditing_policy_confirmed":
        return connectorText("providers.azureDevops.theAuditingConfirmationCouldNotBeSaved");
      default:
        break;
    }
    if (error.status === 404) return connectorText("providers.azureDevops.noAzureDevOpsConnectionExistsForThisWorkspace");
  }
  return fallback;
}

export function disconnectErrorMessage(error: unknown): string {
  if (error instanceof ApiError && error.status === 404) {
    return connectorText("providers.azureDevops.azureDevOpsIsAlreadyDisconnected");
  }
  return connectorText("providers.azureDevops.azureDevOpsCouldNotBeDisconnectedTryAgain");
}

export function repositoryDecisionErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.code) {
      case "invalid_production_branch":
        return connectorText("providers.azureDevops.enterAValidGitBranchNameOrRefs");
      case "out_of_scope_reason_required":
        return connectorText("providers.common.enterAReasonForMarkingThisRepositoryOut");
      case "out_of_scope_reason_too_long":
        return connectorText("providers.common.useUpToCharacters", { v0: formatNumber(TEXT_MAX) });
      case "connector_disconnected":
        return connectorText("providers.azureDevops.azureDevOpsIsDisconnectedReconnectBeforeChangingRepository");
      default:
        break;
    }
    if (error.status === 404) return connectorText("providers.azureDevops.thisRepositoryWasNotFoundInTheWorkspace");
  }
  return connectorText("providers.common.theRepositoryDecisionCouldNotBeSavedTry");
}

export type RetroApprovalError = {
  field?: "approverAdoId" | "reason" | "pullRequestId";
  message: string;
};

export function retrospectiveApprovalError(error: unknown): RetroApprovalError {
  const rejection = parseRetrospectiveApproverRejection(error);
  if (rejection) {
    return { field: "approverAdoId", message: rejection.message };
  }
  if (error instanceof ApiError) {
    switch (error.code) {
      case "invalid_retrospective_approval":
        return { field: "pullRequestId", message: connectorText("providers.azureDevops.chooseARepositoryAndEnterAPositivePull") };
      case "invalid_retrospective_approval_reason":
        return { field: "reason", message: connectorText("providers.azureDevops.enterAReasonUpToCharacters", { v0: formatNumber(TEXT_MAX) }) };
      case "connector_disconnected":
        return { message: connectorText("providers.azureDevops.azureDevOpsIsDisconnectedReconnectBeforeRecordingRetrospective") };
      default:
        break;
    }
    if (error.status === 404) {
      return { message: connectorText("providers.azureDevops.theRepositoryOrConnectionWasNotFoundIn") };
    }
  }
  return { message: connectorText("providers.common.theRetrospectiveApprovalCouldNotBeRecordedTry") };
}
