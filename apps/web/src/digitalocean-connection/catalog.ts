import { connectorText } from "../connectors/connectorText";
import { ApiError } from "../shared/apiError";
import type { components } from "../generated/schema";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import type { DigitaloceanPlan, DigitaloceanRun, DigitaloceanRunFailure } from "./transport";

/** All 32 automated DigitalOcean posture checks in catalog order. */
export const DIGITALOCEAN_TESTS: readonly { ruleId: string; title: string }[] = [
  { ruleId: "digitalocean-spaces-keys-least-privilege", get title() { return connectorText("providers.digitalocean.spacesAccessKeysAreScopedPerBucketRather"); } },
  { ruleId: "digitalocean-spaces-keys-rotated", get title() { return connectorText("providers.digitalocean.spacesAccessKeysAreRotatedWithinTheOperator"); } },
  { ruleId: "digitalocean-ssh-keys-strong-algorithms", get title() { return connectorText("providers.digitalocean.teamSSHPublicKeysUseApprovedModernKey"); } },
  { ruleId: "digitalocean-ssh-keys-approved-inventory", get title() { return connectorText("providers.digitalocean.onlyOperatorApprovedSSHPublicKeysAreRegistered"); } },
  { ruleId: "digitalocean-log-export-configured", get title() { return connectorText("providers.digitalocean.infrastructureAppPlatformAndWorkloadLogsAreForwarded"); } },
  { ruleId: "digitalocean-microvm-tokens-expire", get title() { return connectorText("providers.digitalocean.microvmAccessTokensHaveAnExpirationDateSet"); } },
  { ruleId: "digitalocean-firewall-no-open-admin-ports", get title() { return connectorText("providers.digitalocean.noCloudFirewallAllowsInboundSSHOrRDP"); } },
  { ruleId: "digitalocean-firewall-no-open-sensitive-ports", get title() { return connectorText("providers.digitalocean.noCloudFirewallExposesSensitiveDatabaseOrInternal"); } },
  { ruleId: "digitalocean-droplets-have-firewall", get title() { return connectorText("providers.digitalocean.everyActivePublicFacingDropletIsProtectedBy"); } },
  { ruleId: "digitalocean-vpc-custom-isolation", get title() { return connectorText("providers.digitalocean.productionWorkloadsResideInDedicatedNonDefaultVPC"); } },
  { ruleId: "digitalocean-lb-https-and-redirect", get title() { return connectorText("providers.digitalocean.externalHTTPLoadBalancersEnforceHTTPSAndRedirect"); } },
  { ruleId: "digitalocean-lb-strong-tls-cipher-policy", get title() { return connectorText("providers.digitalocean.tlsTerminatingLoadBalancersUseTheSTRONGTLS"); } },
  { ruleId: "digitalocean-database-trusted-sources-restricted", get title() { return connectorText("providers.digitalocean.everyManagedDatabaseClusterRestrictsInboundAccessVia"); } },
  { ruleId: "digitalocean-database-tls-enforced", get title() { return connectorText("providers.digitalocean.everyManagedDatabaseClusterRequiresTLSSSLFor"); } },
  { ruleId: "digitalocean-database-supported-version", get title() { return connectorText("providers.digitalocean.everyManagedDatabaseClusterRunsASupportedEngine"); } },
  { ruleId: "digitalocean-database-backups-present", get title() { return connectorText("providers.digitalocean.everyBackupCapableManagedDatabaseClusterHasRecent"); } },
  { ruleId: "digitalocean-database-high-availability", get title() { return connectorText("providers.digitalocean.productionManagedDatabaseClustersRunWithHighAvailability"); } },
  { ruleId: "digitalocean-database-logsink-and-audit-logging", get title() { return connectorText("providers.digitalocean.managedDatabaseClustersForwardLogsToASecure"); } },
  { ruleId: "digitalocean-doks-supported-version-and-auto-upgrade", get title() { return connectorText("providers.digitalocean.everyDOKSClusterRunsASupportedKubernetesVersion"); } },
  { ruleId: "digitalocean-doks-ha-and-surge-upgrade", get title() { return connectorText("providers.digitalocean.productionDOKSClustersEnableHighAvailabilityControlPlane"); } },
  { ruleId: "digitalocean-doks-network-isolation-and-control-plane-firewall", get title() { return connectorText("providers.digitalocean.doksClustersArePlacedInAVPCAnd"); } },
  { ruleId: "digitalocean-doks-sso-enforced", get title() { return connectorText("providers.digitalocean.doksClustersEnforceOIDCSingleSignOnFor"); } },
  { ruleId: "digitalocean-certificates-valid-and-not-expiring", get title() { return connectorText("providers.digitalocean.allDigitalOceanTLSCertificatesAreVerifiedAndNot"); } },
  { ruleId: "digitalocean-cdn-custom-domain-tls", get title() { return connectorText("providers.digitalocean.everySpacesCDNCustomDomainUsesAVerified"); } },
  { ruleId: "digitalocean-app-platform-tls-and-threat-control", get title() { return connectorText("providers.digitalocean.appPlatformDomainsEnforceTLS12With"); } },
  { ruleId: "digitalocean-droplet-backups-enabled", get title() { return connectorText("providers.digitalocean.everyInScopeDropletHasAutomatedBackupsEnabled"); } },
  { ruleId: "digitalocean-volume-snapshots-recent", get title() { return connectorText("providers.digitalocean.everyInScopeBlockStorageVolumeHasA"); } },
  { ruleId: "digitalocean-monitoring-alert-policies-active", get title() { return connectorText("providers.digitalocean.activeMonitoringAlertPoliciesCoverProductionDropletsAnd"); } },
  { ruleId: "digitalocean-app-platform-secrets-encrypted", get title() { return connectorText("providers.digitalocean.sensitiveAppPlatformEnvironmentVariablesAreStoredAs"); } },
  { ruleId: "digitalocean-secrets-manager-rotation-hygiene", get title() { return connectorText("providers.digitalocean.digitaloceanSecretsManagerSecretsAreRotatedWithinThe"); } },
  { ruleId: "digitalocean-cspm-recent-scan-completed", get title() { return connectorText("providers.digitalocean.digitaloceanCSPMIsEnabledAndHasCompletedA"); } },
  { ruleId: "digitalocean-cspm-no-critical-high-findings", get title() { return connectorText("providers.digitalocean.noUnresolvedCriticalOrHighDigitalOceanCSPMFindings"); } },
];

export const PLAN_LABELS: Record<DigitaloceanPlan, string> = {
  standard: "Standard (CSPM Free)",
  cspm_basic: "CSPM Basic",
  get unknown() { return connectorText("providers.common.notSpecified"); },
};

export const PLAN_OPTIONS: readonly { value: DigitaloceanPlan; label: string }[] = [
  { value: "standard", label: PLAN_LABELS.standard },
  { value: "cspm_basic", label: PLAN_LABELS.cspm_basic },
  { value: "unknown", label: PLAN_LABELS.unknown },
];

export function isDigitaloceanPlan(value: string | null): value is DigitaloceanPlan {
  return value !== null && Object.hasOwn(PLAN_LABELS, value);
}

export const COVERAGE_KINDS: Record<components["schemas"]["ConnectorCoverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

/** Why a collection run read nothing, in plain words without exposing API error codes. */
export const RUN_FAILURES: Record<DigitaloceanRunFailure, { title: string; description: string }> = {
  token_unreadable: {
    get title() { return connectorText("providers.digitalocean.thePersonalAccessTokenCouldNotBeRead"); },
    get description() { return connectorText("providers.digitalocean.nothingWasReadCheckThatOPENCOMPLIANCEDIGITALOCEAN"); },
  },
  token_refused: {
    get title() { return connectorText("providers.digitalocean.digitaloceanRefusedThePersonalAccessToken"); },
    get description() { return connectorText("providers.digitalocean.nothingWasReadTheTokenMayHaveExpired"); },
  },
  no_scope: {
    get title() { return connectorText("providers.digitalocean.digitaloceanGrantedNoneOfTheRequiredReadScopes"); },
    get description() { return connectorText("providers.digitalocean.nothingWasReadIssueACustomScopedRead"); },
  },
  unavailable: {
    get title() { return connectorText("providers.digitalocean.digitaloceanCouldNotBeReached"); },
    get description() { return connectorText("providers.digitalocean.nothingWasReadTryRunningAgainConnectionHealth"); },
  },
};

export type DigitalOceanTestRow = {
  ruleId: string;
  title: string;
  checkId: string | null;
  outcome: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  evaluatedCount: number | null;
  failingCount: number | null;
};

/** Joins the 32 shipped DigitalOcean checks with the latest run's recorded checks and rule assessments. */
export function buildTestRows(latestRun: DigitaloceanRun | null): DigitalOceanTestRow[] {
  const checksByRule = new Map((latestRun?.checks ?? []).map((check) => [check.ruleId, check]));
  const assessmentsByRule = new Map(
    (latestRun?.receipt.assessments ?? []).map((assessment) => [assessment.ruleId, assessment]),
  );
  const titleByRule = new Map(DIGITALOCEAN_TESTS.map((item) => [item.ruleId, item.title]));
  const orderedIds = [
    ...DIGITALOCEAN_TESTS.map((item) => item.ruleId),
    ...(latestRun?.checks ?? []).map((check) => check.ruleId).filter((ruleId) => !titleByRule.has(ruleId)),
  ];

  return orderedIds.map((ruleId) => {
    const check = checksByRule.get(ruleId);
    const assessment = assessmentsByRule.get(ruleId);
    const title = titleByRule.get(ruleId) ?? ruleId;
    if (!check && !assessment) {
      return {
        ruleId,
        title,
        checkId: null,
        outcome: "not_run",
        coverage: null,
        coverageReasons: [],
        evaluatedCount: null,
        failingCount: null,
      };
    }
    return {
      ruleId,
      title,
      checkId: check?.checkId ?? null,
      outcome: (check?.outcome ?? assessment?.outcome ?? "not_run") as CheckResult,
      coverage: assessment ? COVERAGE_KINDS[assessment.coverage] : null,
      coverageReasons: assessment?.coverageReasons ?? [],
      evaluatedCount: assessment?.evaluatedCount ?? null,
      failingCount: assessment?.failingCount ?? null,
    };
  });
}

export function countMissingPermissionTests(latestRun: DigitaloceanRun | null): number {
  if (!latestRun) return 0;
  return latestRun.receipt.assessments.filter((assessment) =>
    assessment.coverageReasons.includes("missing_permission"),
  ).length;
}

export type FailureNotice = { title: string; description: string };

/** Translates a connect error into plain operator guidance without raw API codes. */
export function connectErrorMessage(error: unknown): string {
  const code = error instanceof ApiError ? error.code : undefined;
  const status = error instanceof ApiError ? error.status : undefined;
  switch (code) {
    case "digitalocean_token_unreadable":
      return connectorText("providers.digitalocean.theServerCouldNotReadTheDigitalOceanToken");
    case "digitalocean_token_refused":
      return connectorText("providers.digitalocean.digitaloceanRefusedThePersonalAccessTokenCheckThat");
    case "digitalocean_missing_account_scope":
      return connectorText("providers.digitalocean.digitaloceanAcceptedTheTokenButItLacksThe");
    case "digitalocean_plan_restricted":
      return connectorText("providers.digitalocean.digitaloceanReportedAPlanRestrictionForThisToken");
    case "collection_paused":
      return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2");
    case "digitalocean_unavailable":
      return connectorText("providers.digitalocean.digitaloceanCouldNotBeReachedTryAgain");
    default:
      if (status === 404) return connectorText("providers.digitalocean.digitaloceanIsNotConfiguredForThisWorkspaceOn");
      if (status === 400) return connectorText("providers.digitalocean.theConnectionSettingsWereRejectedCheckYourSelection");
      if (status === 502) return connectorText("providers.digitalocean.digitaloceanCouldNotBeReachedTryAgain");
      return connectorText("providers.digitalocean.digitaloceanCouldNotBeConnectedTryAgain");
  }
}

/** Translates a verify error into a notice title and description without raw API codes. */
export function verifyFailureNotice(error: unknown): FailureNotice {
  const code = error instanceof ApiError ? error.code : undefined;
  const status = error instanceof ApiError ? error.status : undefined;
  switch (code) {
    case "digitalocean_token_refused":
      return {
        title: connectorText("providers.digitalocean.digitaloceanRefusedTheStoredPersonalAccessToken"),
        description: connectorText("providers.digitalocean.theTokenMayHaveExpiredOrBeenRevoked"),
      };
    case "digitalocean_missing_account_scope":
      return {
        title: connectorText("providers.digitalocean.theTokenLacksTheAccountReadScope"),
        description: connectorText("providers.digitalocean.digitaloceanRefusedIdentityVerificationBecauseAccountReadIs"),
      };
    case "digitalocean_plan_restricted":
      return {
        title: connectorText("providers.digitalocean.digitaloceanReportedAPlanRestriction"),
        description: connectorText("providers.digitalocean.checkTheTeamSDigitalOceanPlanEntitlementsAnd"),
      };
    case "digitalocean_target_changed":
      return {
        title: connectorText("providers.digitalocean.theTokenNowResolvesToADifferentDigitalOcean"),
        description: connectorText("providers.digitalocean.verificationStoppedBeforeRecordingChangesReconnectDigitalOceanTo"),
      };
    case "connector_disconnected":
      return {
        title: connectorText("providers.digitalocean.digitaloceanIsDisconnected"),
        description: connectorText("providers.digitalocean.reconnectDigitalOceanBeforeVerifyingTheConnection"),
      };
    case "collection_paused":
      return {
        title: connectorText("providers.digitalocean.collectionIsPaused"),
        description: connectorText("providers.digitalocean.anAdministratorMustConfirmThisRestoredInstallationBefore"),
      };
    case "digitalocean_unavailable":
      return {
        title: connectorText("providers.digitalocean.digitaloceanCouldNotBeReached"),
        description: connectorText("providers.digitalocean.digitaloceanDidNotAnswerTheVerificationRequestTry"),
      };
    default:
      if (status === 404) {
        return {
          title: connectorText("providers.digitalocean.digitaloceanIsNotConnected"),
          description: connectorText("providers.digitalocean.connectDigitalOceanBeforeVerifyingTheConnection"),
        };
      }
      if (status === 502) {
        return {
          title: connectorText("providers.digitalocean.digitaloceanCouldNotBeReached"),
          description: connectorText("providers.digitalocean.digitaloceanDidNotAnswerTheVerificationRequestTry"),
        };
      }
      return {
        title: connectorText("providers.digitalocean.theDigitalOceanConnectionCouldNotBeVerified"),
        description: connectorText("providers.digitalocean.tryAgainWorkspaceSettingsListsWhatTheServer"),
      };
  }
}

/** Translates a manual run failure into a concise toast message without raw API codes. */
export function runErrorMessage(error: unknown): string {
  const code = error instanceof ApiError ? error.code : undefined;
  const status = error instanceof ApiError ? error.status : undefined;
  switch (code) {
    case "digitalocean_run_in_progress":
      return connectorText("providers.common.aRunIsAlreadyInProgress2");
    case "connector_disconnected":
      return connectorText("providers.digitalocean.digitaloceanIsDisconnected");
    case "digitalocean_target_changed":
      return connectorText("providers.digitalocean.theTokenNowResolvesToADifferentDigitalOcean2");
    case "digitalocean_run_superseded":
      return connectorText("providers.digitalocean.thisRunWasSupersededByANewerRun");
    case "digitalocean_connection_changed":
      return connectorText("providers.digitalocean.theDigitalOceanConnectionChangedDuringTheRunTry");
    case "collection_paused":
      return connectorText("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis2");
    default:
      if (status === 404) return connectorText("providers.digitalocean.digitaloceanIsNotConnected2");
      return connectorText("providers.digitalocean.theDigitalOceanTestsCouldNotRun");
  }
}

/** Translates a schedule mutation failure into plain operator text. */
export function scheduleErrorMessage(error: unknown): string {
  const code = error instanceof ApiError ? error.code : undefined;
  const status = error instanceof ApiError ? error.status : undefined;
  if (code === "connector_disconnected") return connectorText("providers.digitalocean.digitaloceanIsDisconnected2");
  if (code === "invalid_schedule_interval" || status === 400) return connectorText("providers.common.enterAWholeNumberOfHoursFrom12");
  if (status === 404) return connectorText("providers.digitalocean.digitaloceanIsNotConnected2");
  return connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain");
}

/** Translates a disconnect failure into plain operator text. */
export function disconnectErrorMessage(error: unknown): string {
  const status = error instanceof ApiError ? error.status : undefined;
  if (status === 404) return connectorText("providers.digitalocean.digitaloceanIsAlreadyDisconnected");
  return connectorText("providers.digitalocean.digitaloceanCouldNotBeDisconnectedTryAgain");
}
