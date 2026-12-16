import { connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { PageFailure, SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  SENSOR_COVERAGE_RULE_ID,
  type CrowdstrikeFalconConnection,
  type CrowdstrikeFalconRunFailure,
  type CrowdstrikeFalconScope,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const SECRET_FILE_SETTING = "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE";
const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

export const PARAMETER_LABELS: Record<string, string> = {
  get maxDaysSinceLastSeen() { return connectorText("providers.crowdstrikeFalcon.lastSeenWindow"); },
  get maxComputersWithoutSerial() { return connectorText("providers.crowdstrikeFalcon.computersWithoutASerialNumberAllowed"); },
  get excludedSerialNumbers() { return connectorText("providers.crowdstrikeFalcon.excludedSerialNumbers"); },
};

const FAILURES: Record<CrowdstrikeFalconRunFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  secret_unreadable: {
    status: "error",
    get title() { return connectorText("providers.crowdstrikeFalcon.theCrowdStrikeFalconClientSecretFileCouldNot"); },
    description: (
      <>
        <Trans ns="evidence-connectors" i18nKey="providers.crowdstrikeFalcon.crowdstrikefalconUnreadable" components={{ part0: <SettingCode value={SECRET_FILE_SETTING} /> }} />
      </>
    ),
  },
  token_refused: {
    status: "error",
    get title() { return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconRefusedTheAPIClientCredentials"); },
    description: (
      <>
        <Trans ns="evidence-connectors" i18nKey="providers.crowdstrikeFalcon.crowdstrikefalconRefused" components={{ part0: <SettingCode value={SECRET_FILE_SETTING} /> }} />
      </>
    ),
  },
  rate_limited: {
    status: "warning",
    get title() { return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconRateLimitedTokenIssuance"); },
    get description() { return connectorText("providers.crowdstrikeFalcon.nothingWasReadBecauseCrowdStrikeFalconThrottledRequests"); },
  },
  token_unavailable: {
    status: "warning",
    get title() { return connectorText("providers.crowdstrikeFalcon.crowdstrikeFalconCouldNotBeReached"); },
    get description() { return connectorText("providers.crowdstrikeFalcon.nothingWasReadFromTheFalconTokenEndpoint"); },
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat().format(names.map((name) => PARAMETER_LABELS[name] ?? name));
}

export const HOSTS_READ_SCOPE = "Hosts: READ";

/** Returns the `Hosts: READ` scope entry for this connection, if present. */
export function hostsScope(connection: CrowdstrikeFalconConnection): CrowdstrikeFalconScope | undefined {
  return connection.scopes.find((scope) => scope.scope === HOSTS_READ_SCOPE);
}

/** Whether CrowdStrike Falcon refused the `Hosts: READ` host-listing scope. */
export function isHostsScopeDenied(connection: CrowdstrikeFalconConnection): boolean {
  return hostsScope(connection)?.granted === false;
}

/** Whether the latest run read Falcon hosts cleanly, but the workspace lacked a complete device roster. */
export function isMissingOrIncompleteRoster(connection: CrowdstrikeFalconConnection): boolean {
  const run = connection.latestRun;
  if (!run || run.failure !== null || connection.health === "revoked") return false;
  const hostScope = hostsScope(connection);
  const hostsReadCleanly = hostScope ? hostScope.granted === true : connection.health === "verified";
  if (!hostsReadCleanly) return false;
  const { coverage, coverageReasons, rosterSource, rosterComplete } = run.assessment;
  if (coverage === "complete") return false;
  if (
    coverageReasons.includes("missing_permission")
    || coverageReasons.includes("rate_limit")
    || coverageReasons.includes("pagination_gap")
  ) {
    return false;
  }
  return !rosterSource || !rosterComplete;
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, refused scope, host pagination or
 * throttling gaps, revoked credentials, missing/incomplete device roster, incomplete host listing,
 * missing operator settings, or degraded health.
 */
export default function CrowdStrikeFalconNotice({ connection, dataFailure }: {
  connection: CrowdstrikeFalconConnection;
  dataFailure: DataFailure | null;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconDataCouldNotBeRefreshedAnd")}
          description={dataFailure.connectionLoadedAt
            ? <>{tProvider("providers.common.showingConnectionResultsLoadedAt")} <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : tProvider("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconDataAndTheTestsCatalogCould")}
          loadedAt={loadedAt ?? undefined}
          description={loadedAt ? undefined : tProvider("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconDataCouldNotBeRefreshed")}
          loadedAt={dataFailure.connectionLoadedAt ?? undefined}
          description={dataFailure.connectionLoadedAt ? undefined : tProvider("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.common.theTestsCatalogCouldNotBeRefreshed")}
          loadedAt={dataFailure.testsLoadedAt ?? undefined}
          description={dataFailure.testsLoadedAt ? undefined : tProvider("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={tProvider("providers.common.theTestsCatalogCouldNotBeLoaded")}
          description={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconConnectionDetailsAreShownBelowBut")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconIsDisconnected2")}
        description={tProvider("providers.common.scheduledAndManualRunsAreStoppedEveryEarlier")}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const failure = FAILURES[run.failure];
    return (
      <Banner
        status={failure.status}
        role={failure.status === "error" ? "alert" : "status"}
        title={failure.title}
        description={failure.description}
      />
    );
  }

  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={missingScopes.length === 1
          ? tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconRefusedARequiredReadScope")
          : tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconRefusedRequiredReadScopes")}
        description={tProvider("providers.crowdstrikeFalcon.grantToTheFalconAPIClientNoWrite", { v0: listFormat().format(missingScopes) })}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconCredentialsWereRefused")}
      description={(
        <>
          <Trans ns="evidence-connectors" i18nKey="providers.crowdstrikeFalcon.crowdstrikefalconReplace" components={{ part0: <SettingCode value={SECRET_FILE_SETTING} /> }} />
        </>
      )}
    />
  );

  const assessment = run?.assessment;
  if (assessment && assessment.coverage !== "complete") {
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconRateLimitedTheHostListing")}
          description={tProvider("providers.crowdstrikeFalcon.theRunStoppedBeforeEveryHostCouldBe")}
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.crowdstrikeFalcon.theCrowdStrikeFalconHostListingEndedEarly")}
          description={tProvider("providers.crowdstrikeFalcon.aPaginationErrorPreventedReadingTheCompleteHost")}
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (isMissingOrIncompleteRoster(connection)) {
      if (!assessment.rosterSource) {
        return (
          <Banner
            status="warning"
            role="status"
            title={tProvider("providers.crowdstrikeFalcon.noDeviceRosterIsRecordedYet")}
            description={(
              <>
                <Trans ns="evidence-connectors" i18nKey="providers.crowdstrikeFalcon.compareHosts" components={{ part0: <TextLink href={views.connectors.href}>{tProvider("providers.crowdstrikeFalcon.connectors")}</TextLink> }} />
              </>
            )}
          />
        );
      }
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.crowdstrikeFalcon.theLatestDeviceRosterFromIsIncomplete", { v0: assessment.rosterSource })}
          description={(
            <>
              <Trans ns="evidence-connectors" i18nKey="providers.crowdstrikeFalcon.sensorCoverageHelp" components={{ part0: <TextLink href={views.connectors.href}>{tProvider("providers.crowdstrikeFalcon.connectors")}</TextLink> }} />
            </>
          )}
        />
      );
    }
    if (assessment.coverageReasons.includes("source_unavailable")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconHostsCouldNotBeReadCompletely")}
          description={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconDidNotReturnACompleteHost")}
        />
      );
    }
  }

  if (assessment && assessment.missingParameters.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.crowdstrikeFalcon.setBeforeDecidingCoverage", { v0: missingParameterNames(assessment.missingParameters) })}
        description={(
          <>
            <Trans ns="evidence-connectors" i18nKey="providers.crowdstrikeFalcon.crowdStrikeThresholds" components={{ part0: <TextLink href={testHref(SENSOR_COVERAGE_RULE_ID)}>{tProvider("providers.common.theTestSSettingsPage")}</TextLink> }} />
          </>
        )}
      />
    );
  }

  if (connection.health === "revoked") {
    return revokedBanner;
  }

  if (connection.health === "degraded") {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconNeedsAttention")}
        description={tProvider("providers.common.theLatestAttemptDidNotCompleteCleanlyRun")}
      />
    );
  }

  return null;
}
