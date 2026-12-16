import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { Code } from "@astryxdesign/core/Code";
import { Fragment, type ReactNode } from "react";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testHref } from "../test-catalog/display";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { PageFailure, SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  DEFENDER_API_PERMISSIONS,
  DEFENDER_SCOPE,
  GRAPH_API_PERMISSIONS,
  GRAPH_SCOPE,
  isMissingOrIncompleteRoster,
  isNoMachinesInRetention,
  MACHINE_READ_ALL_PERMISSION,
  parameterLabel,
  SECURITY_ALERT_READ_ALL_PERMISSION,
  SECURITY_INCIDENT_READ_ALL_PERMISSION,
  SENSOR_COVERAGE_RULE_ID,
  VULNERABILITY_READ_ALL_PERMISSION,
  type DataFailure,
} from "./defenderMeta";
import type {
  MicrosoftDefenderEndpointConnection,
  MicrosoftDefenderEndpointCredentialSource,
  MicrosoftDefenderEndpointRunFailure,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";

const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

function formatCodeList(items: readonly string[]): ReactNode {
  return items.map((item, index) => (
    <Fragment key={item}>
      {index > 0 && (index === items.length - 1 ? (items.length > 2 ? connectorText("providers.common.and") : connectorText("providers.common.and2")) : ", ")}
      <Code size="inherit"><BreakAtSeparators value={item} /></Code>
    </Fragment>
  ));
}

function credentialFileReference(
  credentialSource: MicrosoftDefenderEndpointCredentialSource | null,
): ReactNode {
  if (credentialSource === "client_secret") {
    return (
      <>
        <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE" /> {connectorText("providers.microsoftDefenderEndpoint.namesAReadableFileHoldingTheAppSecret2")}
      </>
    );
  }
  if (credentialSource === "client_certificate") {
    return (
      <>
        <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> {connectorText("providers.microsoftDefenderEndpoint.namesAReadablePEMFileContainingTheX")}
      </>
    );
  }
  return (
    <>
      <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE" /> {connectorText("providers.common.or")}{" "}
      <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> {connectorText("providers.microsoftDefenderEndpoint.namesAReadableCredentialFileOnTheServer")}
    </>
  );
}

function failureNotice(
  failure: MicrosoftDefenderEndpointRunFailure,
  credentialSource: MicrosoftDefenderEndpointCredentialSource | null,
): { title: string; description: ReactNode } {
  switch (failure) {
    case "credential_unreadable":
      return {
        title: connectorText("providers.microsoftDefenderEndpoint.theMicrosoftDefenderForEndpointCredentialFileCould"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.nothingWasReadFromMicrosoftDefenderForEndpoint")}{" "}
            {credentialFileReference(credentialSource)}{connectorText("providers.common.thenRunAgain")}
          </>
        ),
      };
    case "not_rsa_key":
      return {
        title: connectorText("providers.common.theCertificateSPrivateKeyIsNotAn"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.nothingWasReadFromMicrosoftDefenderForEndpoint2")}{" "}
            <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> {connectorText("providers.common.withAnRSACertificateAndKeyThenRun")}
          </>
        ),
      };
    case "consent_missing":
      return {
        title: connectorText("providers.microsoftDefenderEndpoint.adminConsentIsMissingForWindowsDefenderATPPermissions"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.microsoftEntraIDRefusedTokenIssuanceFor")}{" "}
            <Code size="inherit"><BreakAtSeparators value={DEFENDER_SCOPE} /></Code> {connectorText("providers.microsoftDefenderEndpoint.becauseTenantAdminConsentHasNotBeenGranted")}{" "}
            {formatCodeList([MACHINE_READ_ALL_PERMISSION, VULNERABILITY_READ_ALL_PERMISSION])}{connectorText("providers.microsoftDefenderEndpoint.grantAdminConsentOnTheAppRegistrationAnd")}
          </>
        ),
      };
    case "token_refused":
      return {
        title: connectorText("providers.microsoftDefenderEndpoint.microsoftEntraIDRefusedTheDefenderAppCredential"),
        description:
          connectorText("providers.microsoftDefenderEndpoint.nothingWasReadFromMicrosoftDefenderForEndpoint3"),
      };
    case "rate_limited":
      return {
        title: connectorText("providers.microsoftDefenderEndpoint.microsoftEntraIDThrottledTokenRequests"),
        description:
          connectorText("providers.microsoftDefenderEndpoint.tokenAcquisitionExceededTheRetryBudgetAfterRequests"),
      };
    case "token_unavailable":
      return {
        title: connectorText("providers.microsoftDefenderEndpoint.microsoftEntraIDCouldNotBeReached"),
        description:
          connectorText("providers.microsoftDefenderEndpoint.nothingWasReadFromMicrosoftDefenderForEndpoint4"),
      };
  }
}

function graphFailureNotice(
  failure: MicrosoftDefenderEndpointRunFailure,
  credentialSource: MicrosoftDefenderEndpointCredentialSource | null,
): { status: "error" | "warning"; title: string; description: ReactNode } {
  const scope = <Code size="inherit"><BreakAtSeparators value={GRAPH_SCOPE} /></Code>;
  switch (failure) {
    case "credential_unreadable":
      return {
        status: "error",
        title: connectorText("providers.microsoftDefenderEndpoint.microsoftGraphTokenAcquisitionCouldNotReadThe"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.microsoftGraphSecurityChecksCouldNotObtainA")} {scope}{connectorText("providers.microsoftDefenderEndpoint.checkThat")}{" "}
            {credentialFileReference(credentialSource)}{connectorText("providers.common.thenRunAgain")}
          </>
        ),
      };
    case "not_rsa_key":
      return {
        status: "error",
        title: connectorText("providers.microsoftDefenderEndpoint.microsoftGraphCertificateAssertionsRequireAnRSAPrivate"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.microsoftGraphSecurityChecksCouldNotObtainA")} {scope} {connectorText("providers.microsoftDefenderEndpoint.becauseThePEMFileAt")}{" "}
            <SettingCode value="OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE" /> {connectorText("providers.microsoftDefenderEndpoint.doesNotHoldAnRSAPrivateKeyPS256")}
          </>
        ),
      };
    case "token_refused":
      return {
        status: "error",
        title: connectorText("providers.microsoftDefenderEndpoint.microsoftEntraIDRefusedTheAppCredentialFor"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.microsoftGraphSecurityChecksCouldNotObtainA")} {scope}{connectorText("providers.microsoftDefenderEndpoint.theClientSecretOrCertificateMayHaveExpired")}
          </>
        ),
      };
    case "consent_missing":
      return {
        status: "warning",
        title: connectorText("providers.microsoftDefenderEndpoint.adminConsentIsMissingForMicrosoftGraphSecurity"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.microsoftEntraIDRefusedTokenIssuanceFor")} {scope}{connectorText("providers.microsoftDefenderEndpoint.grantTenantAdminConsentOnTheAppRegistration")}{" "}
            {formatCodeList([SECURITY_ALERT_READ_ALL_PERMISSION, SECURITY_INCIDENT_READ_ALL_PERMISSION])}{connectorText("providers.common.thenRunAgain")}
          </>
        ),
      };
    case "rate_limited":
      return {
        status: "warning",
        title: connectorText("providers.microsoftDefenderEndpoint.microsoftEntraIDThrottledMicrosoftGraphTokenRequests"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.tokenAcquisitionFor")} {scope} {connectorText("providers.microsoftDefenderEndpoint.exceededTheRetryBudgetAfterRequestsWereThrottled")}
          </>
        ),
      };
    case "token_unavailable":
      return {
        status: "warning",
        title: connectorText("providers.microsoftDefenderEndpoint.microsoftEntraIDCouldNotIssueAMicrosoft"),
        description: (
          <>
            {connectorText("providers.microsoftDefenderEndpoint.microsoftGraphSecurityChecksCouldNotReachThe")} {scope}{connectorText("providers.microsoftDefenderEndpoint.runAgainOnceConnectivityRecovers")}
          </>
        ),
      };
  }
}

function missingPermissionsNotice(
  missingPermissions: readonly string[],
): { title: string; description: ReactNode } {
  const missingDefender = missingPermissions.filter((permission) => DEFENDER_API_PERMISSIONS.has(permission));
  const missingGraph = missingPermissions.filter((permission) => GRAPH_API_PERMISSIONS.has(permission));
  const missingOther = missingPermissions.filter(
    (permission) => !DEFENDER_API_PERMISSIONS.has(permission) && !GRAPH_API_PERMISSIONS.has(permission),
  );
  const defenderScope = <Code size="inherit"><BreakAtSeparators value={DEFENDER_SCOPE} /></Code>;
  const graphScope = <Code size="inherit"><BreakAtSeparators value={GRAPH_SCOPE} /></Code>;

  if (missingDefender.length > 0 && missingGraph.length === 0 && missingOther.length === 0) {
    return {
      title: connectorText("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointRefused", { v0: listFormat().format(missingDefender) }),
      description: (
        <>
          {connectorText("providers.microsoftDefenderEndpoint.grantTheEntraAppRegistrationWindowsDefenderATPApplication")}{" "}
          {connectorText("providers.microsoftDefenderEndpoint.permissionWord", { count: missingDefender.length })} {formatCodeList(missingDefender)} {connectorText("providers.microsoftDefenderEndpoint.withTenantAdminConsentForScope")} {defenderScope}.
        </>
      ),
    };
  }

  if (missingGraph.length > 0 && missingDefender.length === 0 && missingOther.length === 0) {
    return {
      title: connectorText("providers.common.microsoftGraphRefused", { v0: listFormat().format(missingGraph) }),
      description: (
        <>
          {connectorText("providers.microsoftDefenderEndpoint.grantTheEntraAppRegistrationMicrosoftGraphApplication")}{" "}
          {connectorText("providers.microsoftDefenderEndpoint.permissionWord", { count: missingGraph.length })} {formatCodeList(missingGraph)} {connectorText("providers.microsoftDefenderEndpoint.withTenantAdminConsentForScope")} {graphScope}.
        </>
      ),
    };
  }

  if (missingDefender.length > 0 && missingGraph.length > 0 && missingOther.length === 0) {
    return {
      title: connectorText("providers.microsoftDefenderEndpoint.requiredPermissionsWereRefused", { v0: listFormat().format(missingPermissions) }),
      description: (
        <>
          {connectorText("providers.microsoftDefenderEndpoint.grantTenantAdminConsentOnTheEntraApp")}{" "}
          {formatCodeList(missingDefender)} {connectorText("providers.microsoftDefenderEndpoint.scope2")} {defenderScope}{connectorText("providers.microsoftDefenderEndpoint.andMicrosoftGraph2")}{" "}
          {formatCodeList(missingGraph)} {connectorText("providers.microsoftDefenderEndpoint.scope2")} {graphScope}).
        </>
      ),
    };
  }

  return {
    title: connectorText("providers.microsoftDefenderEndpoint.requiredPermissionsWereRefused", { v0: listFormat().format(missingPermissions) }),
    description: (
      <>
        {connectorText("providers.microsoftDefenderEndpoint.grantTenantAdminConsentOnTheEntraApp2")} {formatCodeList(missingPermissions)}{connectorText("providers.common.thenRunAgain")}
      </>
    ),
  };
}

/**
 * The single prioritized notice shown above the connection facts strip:
 * refresh/catalog failures, disconnected state, token acquisition failure, missing permissions,
 * missing operator parameters, Defender API / retention / pagination errors, or missing/incomplete device roster.
 */
export default function MicrosoftDefenderEndpointNotice({ connection, dataFailure }: {
  connection: MicrosoftDefenderEndpointConnection;
  dataFailure: DataFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointDataCouldNotBe")}
          description={dataFailure.connectionLoadedAt
            ? <>{t("providers.common.showingConnectionResultsLoadedAt2")} <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : t("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <PageFailure
          kind="refresh"
          title={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointDataAndTheTests")}
          loadedAt={loadedAt ?? undefined}
          description={loadedAt ? undefined : t("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointDataCouldNotBe2")}
          loadedAt={dataFailure.connectionLoadedAt ?? undefined}
          description={dataFailure.connectionLoadedAt ? undefined : t("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={t("providers.common.theTestsCatalogCouldNotBeRefreshed")}
          loadedAt={dataFailure.testsLoadedAt ?? undefined}
          description={dataFailure.testsLoadedAt ? undefined : t("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.common.theTestsCatalogCouldNotBeLoaded")}
          description={t("providers.microsoftDefenderEndpoint.catalogMetadataForMicrosoftDefenderForEndpointTests")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointIsDisconnected2")}
        description={(
          <>
            {t("providers.microsoftDefenderEndpoint.scheduledRunsAreStoppedAndEarlierResultsStay5")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunChecksAgain")}
          </>
        )}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = failureNotice(run.failure, connection.credentialSource);
    return <Banner status="error" role="alert" title={notice.title} description={notice.description} />;
  }

  if (run?.graphFailure) {
    const notice = graphFailureNotice(run.graphFailure, connection.credentialSource);
    return (
      <Banner
        status={notice.status}
        role={notice.status === "error" ? "alert" : "status"}
        title={notice.title}
        description={notice.description}
      />
    );
  }

  const missingPermissions = connection.permissions
    .filter((item) => !item.optional && item.granted === false)
    .map((item) => item.permission);
  if (missingPermissions.length > 0) {
    const notice = missingPermissionsNotice(missingPermissions);
    return (
      <Banner
        status="warning"
        role="status"
        title={notice.title}
        description={notice.description}
      />
    );
  }

  if (run) {
    const { assessment } = run;

    if (assessment.missingParameters.length > 0) {
      const names = assessment.missingParameters.map(parameterLabel);
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.common.notSet2", { v0: listFormat().format(names) })}
          description={(
            <>
              {t("providers.microsoftDefenderEndpoint.failingComputersCanBeExemptedOnlyAfterAn")}{" "}
              <TextLink href={testHref(SENSOR_COVERAGE_RULE_ID)}>{t("providers.microsoftDefenderEndpoint.sensorCoverageSettings")}</TextLink>.
            </>
          )}
        />
      );
    }

    if (!hasCompleteCollection(assessment)) {
      if (connection.health === "revoked") {
        const machinesUnauthorized = run.machinesError === "unauthorized"
          || run.machinesError === "authentication";
        return machinesUnauthorized ? (
          <Banner
            status="error"
            role="alert"
            title={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointRejectedTheBearerToken")}
            description={t("providers.microsoftDefenderEndpoint.theMachinesEndpointRejectedTheCredentialsAsUnauthorized")}
          />
        ) : (
          <Banner
            status="error"
            role="alert"
            title={t("providers.microsoftDefenderEndpoint.aDefenderOrMicrosoftGraphEndpointRejectedThe")}
            description={t("providers.microsoftDefenderEndpoint.oneOrMoreDefenderOrMicrosoftGraphChecks")}
          />
        );
      }
      if (assessment.coverageReasons.includes("rate_limit")) {
        return (
          <Banner
            status="warning"
            role="status"
            title={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointThrottledRequests")}
            description={t("providers.microsoftDefenderEndpoint.theMachinesListingWasThrottledBeyondTheRetry")}
          />
        );
      }
      if (assessment.coverageReasons.includes("pagination_gap")) {
        return (
          <Banner
            status="warning"
            role="status"
            title={t("providers.microsoftDefenderEndpoint.theLatestRunStoppedBeforeReadingEveryDefender")}
            description={t("providers.microsoftDefenderEndpoint.paginationStoppedMidListingOrReturnedAnInvalid")}
          />
        );
      }
      if (isNoMachinesInRetention(connection)) {
        return (
          <Banner
            status="warning"
            role="status"
            title={t("providers.microsoftDefenderEndpoint.noMachinesReportedWithinDefenderSRetentionWindow")}
            description={t("providers.microsoftDefenderEndpoint.checkThatDevicesAreOnboardedAndReportingTo")}
          />
        );
      }
      if (isMissingOrIncompleteRoster(connection)) {
        if (!assessment.rosterSource) {
          return (
            <Banner
              status="warning"
              role="status"
              title={t("providers.microsoftDefenderEndpoint.noDeviceRosterIsRecordedForThisWorkspace2")}
              description={(
                <>
                  {t("providers.microsoftDefenderEndpoint.runADeviceConnectorSuchAsMicrosoftIntune")}{" "}
                  <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.microsoftDefenderEndpoint.toRecordACompleteRosterThenRunAgain")}
                </>
              )}
            />
          );
        }
        return (
          <Banner
            status="warning"
            role="status"
            title={t("providers.microsoftDefenderEndpoint.theLatestDeviceRosterFromIsIncomplete", { v0: assessment.rosterSource })}
            description={t("providers.microsoftDefenderEndpoint.runTheDeviceConnectorUntilItRecordsA")}
          />
        );
      }
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.microsoftDefenderEndpoint.theLatestRunDidNotReadMicrosoftDefender2")}
          description={t("providers.microsoftDefenderEndpoint.theMachinesEndpointWasUnavailableOrReturnedAn")}
        />
      );
    }

    if (connection.health === "revoked") {
      return (
        <Banner
          status="error"
          role="alert"
          title={t("providers.microsoftDefenderEndpoint.aDefenderOrMicrosoftGraphEndpointRejectedThe")}
          description={t("providers.microsoftDefenderEndpoint.oneOrMoreDefenderOrMicrosoftGraphChecks")}
        />
      );
    }

    if (connection.health === "degraded") {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.microsoftDefenderEndpoint.oneOrMoreCompanionDefenderChecksCouldNot")}
          description={t("providers.microsoftDefenderEndpoint.sensorCoverageFinishedWhileACompanionDefenderOr")}
        />
      );
    }

    if (assessment.inScope === 0 && assessment.outcome === "insufficient_evidence") {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.microsoftDefenderEndpoint.noManagedComputersWereInScope")}
          description={t("providers.microsoftDefenderEndpoint.theLatestDeviceRosterContainedNoInScope")}
        />
      );
    }
  }

  return null;
}
