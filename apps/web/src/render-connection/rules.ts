import { connectorText } from "../connectors/connectorText";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import type { RenderPlan, RenderRuleAssessment, RenderRun, RenderRunFailure } from "./transport";

export type RenderRuleInfo = {
  ruleId: string;
  title: string;
};

/** All 29 shipped Render compliance rules, in catalog order. */
export const RENDER_RULES: readonly RenderRuleInfo[] = [
  { ruleId: "render-admins-mfa", get title() { return connectorText("providers.render.everyActiveRenderWorkspaceAdministratorHasMFAEnabled"); } },
  { ruleId: "render-all-members-mfa", get title() { return connectorText("providers.render.everyActiveRenderWorkspaceMemberHasMFAEnabled"); } },
  { ruleId: "render-leavers-removed", get title() { return connectorText("providers.render.everyPersonRecordedAsHavingLeftIsRemoved"); } },
  { ruleId: "render-workspace-audit-logs-active", get title() { return connectorText("providers.render.renderWorkspaceAuditLogsAreAvailableAndRecording"); } },
  { ruleId: "render-org-audit-logs-active", get title() { return connectorText("providers.render.renderOrganizationAuditLogsAreAvailableAndRecording"); } },
  { ruleId: "render-admin-count", get title() { return connectorText("providers.render.theNumberOfRenderWorkspaceAdministratorsStaysWithin"); } },
  { ruleId: "render-members-linked-to-people", get title() { return connectorText("providers.render.everyActiveRenderWorkspaceMemberBelongsToA"); } },
  { ruleId: "render-members-allowed-domains", get title() { return connectorText("providers.render.onlyAccountsFromApprovedEmailDomainsHoldAccess"); } },
  { ruleId: "render-no-inactive-members", get title() { return connectorText("providers.render.noRenderWorkspaceMemberRemainsInAnInactive"); } },
  { ruleId: "render-postgres-ip-allowlist-restricted", get title() { return connectorText("providers.render.noRenderPostgresDatabaseAllowsUnrestrictedPublicInternet"); } },
  { ruleId: "render-key-value-ip-allowlist-restricted", get title() { return connectorText("providers.render.noRenderKeyValueInstanceAllowsUnrestrictedPublic"); } },
  { ruleId: "render-postgres-pitr-available", get title() { return connectorText("providers.render.everyPaidPrimaryRenderPostgresDatabaseHasPoint"); } },
  { ruleId: "render-postgres-supported-version", get title() { return connectorText("providers.render.everyActiveRenderPostgresDatabaseRunsAnUpstream"); } },
  { ruleId: "render-production-environments-protected", get title() { return connectorText("providers.render.productionProjectEnvironmentsAreMarkedProtectedSoOnly"); } },
  { ruleId: "render-log-stream-configured", get title() { return connectorText("providers.render.workspaceServiceAndDatastoreLogsAreStreamedTo"); } },
  { ruleId: "render-environment-network-isolation", get title() { return connectorText("providers.render.projectEnvironmentsBlockCrossEnvironmentPrivateNetworkTraffic"); } },
  { ruleId: "render-public-services-approved", get title() { return connectorText("providers.render.onlyOperatorApprovedRenderServicesAreDeployedAs"); } },
  { ruleId: "render-custom-domains-verified", get title() { return connectorText("providers.render.allCustomDomainsAttachedToActiveRenderServices"); } },
  { ruleId: "render-postgres-high-availability", get title() { return connectorText("providers.render.eligibleProductionRenderPostgresDatabasesHaveHighAvailability"); } },
  { ruleId: "render-disks-snapshots-recent", get title() { return connectorText("providers.render.everyRenderPersistentDiskHasARecentAutomated"); } },
  { ruleId: "render-env-groups-scoped-to-environments", get title() { return connectorText("providers.render.environmentGroupsAreScopedToASingleProject"); } },
  { ruleId: "render-key-value-supported-engine", get title() { return connectorText("providers.render.noRenderKeyValueInstanceRunsUnmaintainedLegacy"); } },
  { ruleId: "render-services-deploy-after-ci-or-manual", get title() { return connectorText("providers.render.gitBackedProductionRenderServicesDoNotAuto"); } },
  { ruleId: "render-web-services-ip-allowlist-restricted", get title() { return connectorText("providers.render.designatedInternalOrRestrictedRenderWebServicesAnd"); } },
  { ruleId: "render-custom-domain-onrender-subdomain-disabled", get title() { return connectorText("providers.render.webServicesAndStaticSitesFrontedByVerified"); } },
  { ruleId: "render-static-sites-hsts-header", get title() { return connectorText("providers.render.renderStaticSitesSetAStrictTransportSecurity"); } },
  { ruleId: "render-key-value-persistence-enabled", get title() { return connectorText("providers.render.statefulRenderKeyValueInstancesEnableDiskBacked"); } },
  { ruleId: "render-postgres-storage-autoscaling", get title() { return connectorText("providers.render.flexiblePaidRenderPostgresDatabasesEnableStorageAutoscaling"); } },
  { ruleId: "render-postgres-credential-rotation", get title() { return connectorText("providers.render.renderManagedPostgresCredentialsAreRotatedRegularlyAnd"); } },
];

export const PLAN_LABELS: Record<RenderPlan, string> = {
  get unknown() { return connectorText("providers.render.notDeclared"); },
  get hobby() { return connectorText("providers.render.hobby"); },
  get pro() { return connectorText("providers.render.pro"); },
  get scale() { return connectorText("providers.render.scale"); },
  get enterprise() { return connectorText("providers.common.enterprise"); },
};

export const PLAN_OPTIONS: { value: RenderPlan; label: string }[] = (
  ["unknown", "hobby", "pro", "scale", "enterprise"] as const
).map((value) => ({ value, get label() { return PLAN_LABELS[value]; } }));

export function isRenderPlan(value: string | null): value is RenderPlan {
  return value !== null && Object.hasOwn(PLAN_LABELS, value);
}

/** Matches the server's Render owner/organization ID check: 1..128 printable ASCII chars, no `/`, not `.` or `..`. */
export function isValidRenderIdentifier(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 128 || trimmed === "." || trimmed === "..") return false;
  for (let index = 0; index < trimmed.length; index += 1) {
    const code = trimmed.charCodeAt(index);
    if (code < 0x21 || code > 0x7e || code === 0x2f) return false;
  }
  return true;
}

export const COVERAGE_KINDS: Record<RenderRuleAssessment["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

export type RenderNoticeFailure = {
  title: string;
  description: string;
};

/** Why a run read nothing, in plain language without exposing raw API error codes. */
export const RUN_FAILURES: Record<RenderRunFailure, RenderNoticeFailure> = {
  token_unreadable: {
    get title() { return connectorText("providers.render.theRenderAPIKeyCouldNotBeRead"); },
    get description() { return connectorText("providers.render.nothingWasReadCheckWorkspaceSettingsToConfirm"); },
  },
  token_refused: {
    get title() { return connectorText("providers.render.renderRefusedTheAPIKey"); },
    get description() { return connectorText("providers.render.nothingWasReadTheKeyMayHaveExpired"); },
  },
  no_scope: {
    get title() { return connectorText("providers.render.renderGrantedNoneOfTheRequiredReadOnly"); },
    get description() { return connectorText("providers.render.nothingWasReadGrantTheRequiredScopedRead"); },
  },
  unavailable: {
    get title() { return connectorText("providers.render.renderCouldNotBeReached"); },
    get description() { return connectorText("providers.render.nothingWasReadRunAgainConnectionHealthUpdates2"); },
  },
};

export type RenderTestRow = {
  ruleId: string;
  title: string;
  outcome: CheckResult;
  summary: string | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkId: string | null;
};

export function buildTestRows(latestRun: RenderRun | null): RenderTestRow[] {
  const titles = new Map(RENDER_RULES.map((rule) => [rule.ruleId, rule.title]));
  const checksById = new Map((latestRun?.checks ?? []).map((check) => [check.ruleId, check]));
  const assessmentsById = new Map((latestRun?.receipt.assessments ?? []).map((item) => [item.ruleId, item]));
  const ruleIds = [
    ...new Set([
      ...RENDER_RULES.map((rule) => rule.ruleId),
      ...(latestRun?.checks.map((check) => check.ruleId) ?? []),
    ]),
  ];
  return ruleIds.map((ruleId) => {
    const check = checksById.get(ruleId);
    const assessment = assessmentsById.get(ruleId);
    const outcome = (check?.outcome ?? assessment?.outcome ?? "not_run") as CheckResult;
    return {
      ruleId,
      title: titles.get(ruleId) ?? ruleId,
      outcome,
      summary: check?.description ?? assessment?.summary ?? null,
      coverage: assessment ? COVERAGE_KINDS[assessment.coverage] : null,
      coverageReasons: assessment?.coverageReasons ?? [],
      checkId: check?.checkId ?? null,
    };
  });
}

/** A signed-out or refused response: handled centrally by the query client's session scope. */
export function isAccessFailure(error: unknown): boolean {
  return isAuthError(error);
}

export function connectErrorMessage(error: unknown): string {
  const code = apiErrorCode(error);
  switch (code) {
    case "render_token_file_unreadable":
      return connectorText("providers.render.theServerSRenderAPIKeyFileCould");
    case "render_org_audit_pair_required":
      return connectorText("providers.render.configureTheOrganizationAuditLogAPIKeyFile");
    case "render_org_audit_token_file_unreadable":
      return connectorText("providers.render.theServerSOrganizationAuditLogAPIKey");
    case "render_token_refused":
      return connectorText("providers.render.renderRefusedTheWorkspaceAPIKeyFromThe");
    case "render_org_audit_token_refused":
      return connectorText("providers.render.renderRefusedTheOrganizationAuditLogAPIKey");
    case "render_scope_missing":
      return connectorText("providers.render.renderRefusedARequiredReadOnlyScopeOn");
    case "render_owner_not_found":
      return connectorText("providers.render.noMatchingRenderWorkspaceWasFoundForThis");
    case "render_plan_not_included":
      return connectorText("providers.render.theRenderWorkspacePlanDoesNotIncludeThe");
    case "render_rate_limited":
      return connectorText("providers.render.renderLimitedAPIRequestsWaitAMomentAnd");
    case "render_unavailable":
      return connectorText("providers.render.renderCouldNotBeReachedTryAgain");
    case "render_seal_unavailable":
      return connectorText("providers.render.theServerCouldNotSealTheRenderAPI");
    case "collection_paused":
      return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis");
    default:
      if (error instanceof ApiError && error.status === 404) {
        return connectorText("providers.render.theRenderConnectorIsNotEnabledForThis");
      }
      return connectorText("providers.render.renderCouldNotBeConnectedCheckTheIDs");
  }
}

export function verifyFailureNotice(error: unknown): RenderNoticeFailure {
  const code = apiErrorCode(error);
  switch (code) {
    case "render_token_refused":
      return {
        title: connectorText("providers.render.renderRefusedTheStoredAPIKey"),
        description: connectorText("providers.render.theAPIKeyMayHaveBeenRevokedOr"),
      };
    case "render_org_audit_token_refused":
      return {
        title: connectorText("providers.render.renderRefusedTheOrganizationAuditLogKey"),
        description: connectorText("providers.render.updateTheOrganizationAuditLogAPIKeyFile"),
      };
    case "render_scope_missing":
      return {
        title: connectorText("providers.render.renderRefusedARequiredReadOnlyScope"),
        description: connectorText("providers.render.grantTheRequiredScopedReadPermissionsOnThe"),
      };
    case "render_owner_not_found":
      return {
        title: connectorText("providers.render.theConnectedRenderWorkspaceCouldNotBeFound"),
        description: connectorText("providers.render.theStoredAPIKeyNoLongerSeesThe"),
      };
    case "render_plan_not_included":
      return {
        title: connectorText("providers.render.theRenderWorkspacePlanDoesNotIncludeThis"),
        description: connectorText("providers.render.confirmTheWorkspacePlanInRenderOrUpdate"),
      };
    case "connector_disconnected":
      return {
        title: connectorText("providers.render.renderIsDisconnected"),
        description: connectorText("providers.render.connectRenderAgainBeforeVerifyingTheConnection"),
      };
    case "collection_paused":
      return {
        title: connectorText("providers.common.collectionIsPaused"),
        description: connectorText("providers.common.anAdministratorMustConfirmThisRestoredInstallationBefore"),
      };
    case "render_connection_changed":
      return {
        title: connectorText("providers.render.theRenderConnectionChangedDuringVerification"),
        description: connectorText("providers.render.theConnectionWasUpdatedWhileVerifyingVerifyAgain"),
      };
    case "render_rate_limited":
      return {
        title: connectorText("providers.render.renderLimitedAPIRequests"),
        description: connectorText("providers.render.waitAMomentAndVerifyTheConnectionAgain"),
      };
    case "render_unavailable":
      return {
        title: connectorText("providers.render.renderCouldNotBeReached"),
        description: connectorText("providers.render.checkOutboundAccessToRenderAndVerifyAgain"),
      };
    default:
      if (error instanceof ApiError && error.status === 404) {
        return {
          title: connectorText("providers.render.noRenderConnectionIsSaved"),
          description: connectorText("providers.render.connectRenderBeforeVerifyingTheConnection"),
        };
      }
      return {
        title: connectorText("providers.render.theRenderConnectionCouldNotBeVerified"),
        description: connectorText("providers.render.tryAgainWorkspaceSettingsListsAnyServerConfiguration"),
      };
  }
}

export function runErrorMessage(error: unknown): { message: string; retryable: boolean; shouldRefresh: boolean } {
  const code = apiErrorCode(error);
  if (code === "render_run_in_progress") {
    return { message: connectorText("providers.common.aRunIsAlreadyInProgress"), retryable: false, shouldRefresh: true };
  }
  if (code === "connector_disconnected") {
    return { message: connectorText("providers.render.renderIsDisconnected2"), retryable: false, shouldRefresh: true };
  }
  if (code === "collection_paused") {
    return {
      message: connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis"),
      retryable: false,
      shouldRefresh: true,
    };
  }
  if (code === "render_connection_changed" || code === "render_run_superseded") {
    return { message: connectorText("providers.render.theRenderConnectionChangedDuringTheRunTry"), retryable: true, shouldRefresh: true };
  }
  if (error instanceof ApiError && error.status === 404) {
    return { message: connectorText("providers.render.noRenderConnectionExistsForThisWorkspace"), retryable: false, shouldRefresh: true };
  }
  return { message: connectorText("providers.render.renderTestsCouldNotRun"), retryable: true, shouldRefresh: false };
}

export function scheduleErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  const code = apiErrorCode(error);
  if (code === "connector_disconnected") {
    return { message: connectorText("providers.render.renderIsDisconnectedConnectRenderAgainToSchedule"), shouldRefresh: true };
  }
  if (code === "invalid_schedule_interval") {
    return { message: connectorText("providers.common.enterAWholeNumberOfHoursFrom1"), shouldRefresh: false };
  }
  if (error instanceof ApiError && error.status === 404) {
    return { message: connectorText("providers.render.noRenderConnectionExistsForThisWorkspace"), shouldRefresh: true };
  }
  return { message: connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain"), shouldRefresh: true };
}

export function disconnectErrorMessage(error: unknown): { message: string; shouldRefresh: boolean } {
  if (error instanceof ApiError && error.status === 404) {
    return { message: connectorText("providers.render.noRenderConnectionExistsForThisWorkspace"), shouldRefresh: true };
  }
  return { message: connectorText("providers.render.renderCouldNotBeDisconnectedTryAgain"), shouldRefresh: false };
}
