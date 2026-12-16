import { connectorText } from "../connectors/connectorText";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import type { MongodbAtlasRuleAssessment, MongodbAtlasRun, MongodbAtlasRunFailure } from "./transport";

/** All 25 strictly read-only MongoDB Atlas rules shipped in the connector catalog. */
export const MONGODB_ATLAS_RULES: readonly { ruleId: string; title: string }[] = [
  {
    ruleId: "mongodb-atlas-org-mfa-required",
    get title() { return connectorText("providers.mongodbAtlas.mongodbAtlasOrganizationRequiresMultiFactorAuthenticationMFA"); },
  },
  {
    ruleId: "mongodb-atlas-org-owners-bounded",
    get title() { return connectorText("providers.mongodbAtlas.organizationOwnerPrivilegesAreLimitedToApprovedPrincipals"); },
  },
  {
    ruleId: "mongodb-atlas-leavers-removed",
    get title() { return connectorText("providers.mongodbAtlas.everyPersonRecordedAsHavingLeftHasBeen"); },
  },
  {
    ruleId: "mongodb-atlas-org-api-access-list-required",
    get title() { return connectorText("providers.mongodbAtlas.organizationRequiresIPAccessListsForTheAtlas"); },
  },
  {
    ruleId: "mongodb-atlas-database-users-least-privilege",
    get title() { return connectorText("providers.mongodbAtlas.databaseUsersFollowLeastPrivilegeWithBoundedAtlasAdmin"); },
  },
  {
    ruleId: "mongodb-atlas-org-users-allowed-domains",
    get title() { return connectorText("providers.mongodbAtlas.allMongoDBAtlasOrganizationUsersBelongToApproved"); },
  },
  {
    ruleId: "mongodb-atlas-inactive-users-and-stale-invites",
    get title() { return connectorText("providers.mongodbAtlas.noActiveAtlasUserIsDormantPastThe"); },
  },
  {
    ruleId: "mongodb-atlas-service-account-secret-hygiene",
    get title() { return connectorText("providers.mongodbAtlas.oauth2ServiceAccountSecretsHaveBoundedValidityAnd"); },
  },
  {
    ruleId: "mongodb-atlas-database-users-auth-method",
    get title() { return connectorText("providers.mongodbAtlas.databaseUsersAvoidUnapprovedStaticSCRAMPasswordsAnd"); },
  },
  {
    ruleId: "mongodb-atlas-org-session-timeouts-and-support-access",
    get title() { return connectorText("providers.mongodbAtlas.organizationEnforcesAtlasUISessionTimeoutsPublicPreview"); },
  },
  {
    ruleId: "mongodb-atlas-control-plane-events-no-unremediated-weakening",
    get title() { return connectorText("providers.mongodbAtlas.noRecentControlPlaneSecurityDowngradesRemainUnremediated"); },
  },
  {
    ruleId: "mongodb-atlas-ip-access-list-no-wildcard",
    get title() { return connectorText("providers.mongodbAtlas.noMongoDBAtlasProjectIPAccessListAllows"); },
  },
  {
    ruleId: "mongodb-atlas-tls-min-version-and-ciphers",
    get title() { return connectorText("providers.mongodbAtlas.dedicatedMongoDBAtlasClustersEnforceMinimumTLS1"); },
  },
  {
    ruleId: "mongodb-atlas-cloud-backups-enabled",
    get title() { return connectorText("providers.mongodbAtlas.dedicatedAndFlexMongoDBAtlasClustersHaveCloud"); },
  },
  {
    ruleId: "mongodb-atlas-supported-mongodb-version",
    get title() { return connectorText("providers.mongodbAtlas.everyMongoDBAtlasClusterRunsASupportedNon"); },
  },
  {
    ruleId: "mongodb-atlas-private-connectivity",
    get title() { return connectorText("providers.mongodbAtlas.projectsWithDedicatedMongoDBAtlasClustersUsePrivate"); },
  },
  {
    ruleId: "mongodb-atlas-cmk-encryption-at-rest",
    get title() { return connectorText("providers.mongodbAtlas.dedicatedMongoDBAtlasClustersEnableEncryptionAtRest"); },
  },
  {
    ruleId: "mongodb-atlas-backup-pitr-and-retention",
    get title() { return connectorText("providers.mongodbAtlas.dedicatedMongoDBAtlasClustersEnableContinuousCloudBackups"); },
  },
  {
    ruleId: "mongodb-atlas-resource-policy-compliance",
    get title() { return connectorText("providers.mongodbAtlas.organizationAtlasResourcePoliciesAreActiveAndReport"); },
  },
  {
    ruleId: "mongodb-atlas-security-alerts-configured-and-addressed",
    get title() { return connectorText("providers.mongodbAtlas.securityRelevantMongoDBAtlasAlertsAreEnabledAnd"); },
  },
  {
    ruleId: "mongodb-atlas-cluster-termination-protection",
    get title() { return connectorText("providers.mongodbAtlas.productionMongoDBAtlasClustersEnableTerminationProtection"); },
  },
  {
    ruleId: "mongodb-atlas-backup-restore-tested",
    get title() { return connectorText("providers.mongodbAtlas.backupRestoreJobsShowACompletedRestoreTest"); },
  },
  {
    ruleId: "mongodb-atlas-cluster-hardening-process-args",
    get title() { return connectorText("providers.mongodbAtlas.dedicatedMongoDBAtlasClustersDisableServerSideJavaScript"); },
  },
  {
    ruleId: "mongodb-atlas-cmk-private-networking",
    get title() { return connectorText("providers.mongodbAtlas.awsKMSAndAzureKeyVaultCustomerKey"); },
  },
  {
    ruleId: "mongodb-atlas-project-ai-and-data-explorer-settings",
    get title() { return connectorText("providers.mongodbAtlas.projectSettingsBlockSendingSampleDatabaseDocumentsTo"); },
  },
];

export type MongodbAtlasTestRow = {
  ruleId: string;
  title: string;
  outcome: CheckResult;
  summary: string | null;
  checkId: string | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
};

const COVERAGE_KINDS: Record<MongodbAtlasRuleAssessment["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

/** Joins the 25 shipped rules with the latest run's checks and receipt assessments. */
export function buildTestRows(latestRun: MongodbAtlasRun | null): MongodbAtlasTestRow[] {
  const checksByRule = new Map((latestRun?.checks ?? []).map((item) => [item.ruleId, item]));
  const assessmentsByRule = new Map((latestRun?.receipt.assessments ?? []).map((item) => [item.ruleId, item]));
  const titlesByRule = new Map(MONGODB_ATLAS_RULES.map((rule) => [rule.ruleId, rule.title]));
  const orderedIds = [
    ...MONGODB_ATLAS_RULES.map((rule) => rule.ruleId),
    ...(latestRun?.checks ?? []).map((item) => item.ruleId),
    ...(latestRun?.receipt.assessments ?? []).map((item) => item.ruleId),
  ];
  const seen = new Set<string>();
  const rows: MongodbAtlasTestRow[] = [];

  for (const ruleId of orderedIds) {
    if (seen.has(ruleId)) continue;
    seen.add(ruleId);
    const check = checksByRule.get(ruleId);
    const assessment = assessmentsByRule.get(ruleId);
    rows.push({
      ruleId,
      title: titlesByRule.get(ruleId) ?? ruleId,
      outcome: (check?.outcome ?? assessment?.outcome ?? "not_run") as CheckResult,
      summary: assessment?.summary ?? check?.description ?? null,
      checkId: check?.checkId ?? null,
      coverage: assessment ? COVERAGE_KINDS[assessment.coverage] : null,
      coverageReasons: (assessment?.coverageReasons ?? []) as CoverageReason[],
    });
  }
  return rows;
}

/** Matches server `valid_atlas_id`: 1..=64 ASCII alphanumeric, hyphen, or underscore characters. */
export function isValidAtlasId(value: string): boolean {
  const trimmed = value.trim();
  return /^[A-Za-z0-9_-]{1,64}$/.test(trimmed);
}

/** Matches server `valid_client_id`: 1..=256 printable non-whitespace ASCII characters without ':' (RFC 7617 §2). */
export function isValidClientId(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.length >= 1 && trimmed.length <= 256 && /^[\x21-\x39\x3B-\x7E]+$/.test(trimmed);
}

/** Why a run read nothing, in plain words without exposing raw API codes. */
export const RUN_FAILURES: Record<MongodbAtlasRunFailure, { title: string; description: string }> = {
  token_unreadable: {
    get title() { return connectorText("providers.mongodbAtlas.theServiceAccountSecretCouldNotBeOpened"); },
    get description() { return connectorText("providers.mongodbAtlas.nothingWasReadCheckTheEncryptionKeyAnd"); },
  },
  token_refused: {
    get title() { return connectorText("providers.mongodbAtlas.mongodbAtlasRefusedTheServiceAccountCredentials"); },
    get description() { return connectorText("providers.mongodbAtlas.nothingWasReadTheClientSecretMayHave"); },
  },
  no_scope: {
    get title() { return connectorText("providers.mongodbAtlas.mongodbAtlasRefusedTheServiceAccountPermissions"); },
    get description() { return connectorText("providers.mongodbAtlas.nothingWasReadConfirmTheServiceAccountHolds"); },
  },
  unavailable: {
    get title() { return connectorText("providers.mongodbAtlas.mongodbAtlasCouldNotBeReached"); },
    get description() { return connectorText("providers.mongodbAtlas.nothingWasReadRunAgainConnectionHealthUpdates"); },
  },
};

export function isAccessFailure(error: unknown): boolean {
  return isAuthError(error);
}

export function verifyErrorDetails(error: unknown): { title: string; description: string } {
  const code = apiErrorCode(error);
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return {
      title: connectorText("providers.mongodbAtlas.mongodbAtlasIsNotConnected"),
      description: connectorText("providers.mongodbAtlas.noStoredMongoDBAtlasConnectionWasFoundFor"),
    };
  }
  switch (code) {
    case "connector_disconnected":
      return {
        title: connectorText("providers.mongodbAtlas.mongodbAtlasIsDisconnected"),
        description: connectorText("providers.mongodbAtlas.reconnectMongoDBAtlasBeforeVerifyingCredentials"),
      };
    case "collection_paused":
      return {
        title: connectorText("providers.common.collectionIsPaused"),
        description: connectorText("providers.common.anAdministratorMustConfirmThisRestoredInstallationBefore"),
      };
    case "mongodb_atlas_credentials_refused":
      return {
        title: connectorText("providers.mongodbAtlas.mongodbAtlasRefusedTheServiceAccountCredentials"),
        description: connectorText("providers.mongodbAtlas.checkTheClientIDAndServerSecretFile"),
      };
    case "mongodb_atlas_permission_denied":
      return {
        title: connectorText("providers.mongodbAtlas.mongodbAtlasDeniedOrganizationAccess"),
        description: connectorText("providers.mongodbAtlas.assignTheOrganizationReadOnlyRoleToThe"),
      };
    case "mongodb_atlas_plan_not_included":
      return {
        title: connectorText("providers.mongodbAtlas.thisAtlasTierDidNotAllowVerification"),
        description: connectorText("providers.mongodbAtlas.checkTheTargetOrganizationIDAndVerifyAgain"),
      };
    case "mongodb_atlas_rate_limited":
      return {
        title: connectorText("providers.mongodbAtlas.mongodbAtlasRateLimitedTheVerification"),
        description: connectorText("providers.mongodbAtlas.waitAMomentAndVerifyAgain"),
      };
    case "mongodb_atlas_unavailable":
      return {
        title: connectorText("providers.mongodbAtlas.mongodbAtlasCouldNotBeReached"),
        description: connectorText("providers.mongodbAtlas.tryVerifyingAgainOnceMongoDBAtlasResponds"),
      };
    default:
      return {
        title: connectorText("providers.mongodbAtlas.theMongoDBAtlasConnectionCouldNotBeVerified"),
        description: connectorText("providers.mongodbAtlas.tryAgainWorkspaceSettingsListsServerSetupIssues"),
      };
  }
}

export function connectErrorMessage(error: unknown): string {
  const code = apiErrorCode(error);
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return connectorText("providers.mongodbAtlas.mongodbAtlasIsNotConfiguredOnThisServer");
  }
  switch (code) {
    case "invalid_mongodb_atlas_request":
      return connectorText("providers.mongodbAtlas.checkTheOrganizationIDClientIDAndThat");
    case "mongodb_atlas_credentials_refused":
      return connectorText("providers.mongodbAtlas.mongodbAtlasRefusedTheServiceAccountCredentialsCheck");
    case "mongodb_atlas_permission_denied":
      return connectorText("providers.mongodbAtlas.mongodbAtlasDeniedAccessToThatOrganizationCheck");
    case "mongodb_atlas_plan_not_included":
      return connectorText("providers.mongodbAtlas.mongodbAtlasReportedThatTheTargetOrganizationPlan");
    case "mongodb_atlas_rate_limited":
      return connectorText("providers.mongodbAtlas.mongodbAtlasRateLimitedTheRequestWaitA");
    case "mongodb_atlas_unavailable":
      return connectorText("providers.mongodbAtlas.mongodbAtlasCouldNotBeReachedTryAgain");
    case "collection_paused":
      return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis");
    default:
      return connectorText("providers.mongodbAtlas.mongodbAtlasCouldNotBeConnectedTryAgain");
  }
}

export function runErrorFeedback(error: unknown): { message: string; retryable: boolean; shouldRefresh: boolean } {
  const code = apiErrorCode(error);
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return { message: connectorText("providers.mongodbAtlas.mongodbAtlasIsNotConnected2"), retryable: false, shouldRefresh: true };
  }
  switch (code) {
    case "mongodb_atlas_run_in_progress":
      return { message: connectorText("providers.common.aRunIsAlreadyInProgress"), retryable: false, shouldRefresh: true };
    case "connector_disconnected":
      return { message: connectorText("providers.mongodbAtlas.mongodbAtlasIsDisconnected2"), retryable: false, shouldRefresh: true };
    case "collection_paused":
      return {
        message: connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis"),
        retryable: false,
        shouldRefresh: true,
      };
    case "mongodb_atlas_not_connected":
      return { message: connectorText("providers.mongodbAtlas.theConnectionChangedDuringTheRunTryRunning"), retryable: false, shouldRefresh: true };
    case "mongodb_atlas_run_superseded":
      return { message: connectorText("providers.mongodbAtlas.anotherRunSupersededThisOne"), retryable: false, shouldRefresh: true };
    default:
      return { message: connectorText("providers.mongodbAtlas.theMongoDBAtlasTestsCouldNotRun"), retryable: true, shouldRefresh: false };
  }
}

export function scheduleErrorFeedback(error: unknown): { message: string; shouldRefresh: boolean } {
  const code = apiErrorCode(error);
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return { message: connectorText("providers.mongodbAtlas.mongodbAtlasIsNotConnected2"), shouldRefresh: true };
  }
  if (code === "connector_disconnected") {
    return { message: connectorText("providers.mongodbAtlas.mongodbAtlasIsDisconnected2"), shouldRefresh: true };
  }
  if (code === "invalid_schedule_interval") {
    return { message: connectorText("providers.common.enterAWholeNumberOfHoursFrom1"), shouldRefresh: false };
  }
  return { message: connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain"), shouldRefresh: true };
}

export function disconnectErrorFeedback(error: unknown): { message: string; shouldRefresh: boolean } {
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) {
    return { message: connectorText("providers.mongodbAtlas.mongodbAtlasIsAlreadyDisconnected"), shouldRefresh: true };
  }
  return { message: connectorText("providers.mongodbAtlas.mongodbAtlasCouldNotBeDisconnectedTryAgain"), shouldRefresh: false };
}
