import { connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { PageFailure, SettingCode } from "../ui/layout";
import {
  DATADOG_RULE_ID,
  type DatadogConnection,
  type DatadogRunFailure,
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

const API_KEY_FILE_SETTING = "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE";
const APP_KEY_FILE_SETTING = "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE";
const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

const requiredRetentionLabelText = () => connectorText("providers.datadog.requiredLogRetentionPeriod");

export const PARAMETER_LABELS: Record<string, string> = {
  minLogRetentionDays: requiredRetentionLabelText(),
  min_log_retention_days: requiredRetentionLabelText(),
};

const FAILURES: Record<DatadogRunFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  secret_unreadable: {
    status: "error",
    get title() { return connectorText("providers.datadog.aDatadogKeyFileCouldNotBeRead"); },
    description: (
      <>
        <Trans ns="evidence-connectors" i18nKey="providers.datadog.datadogUnreadable" components={{ part0: <SettingCode value={API_KEY_FILE_SETTING} />, part1: <SettingCode value={APP_KEY_FILE_SETTING} /> }} />
      </>
    ),
  },
  credentials_refused: {
    status: "error",
    get title() { return connectorText("providers.datadog.datadogRefusedTheAPIOrApplicationKey"); },
    description: (
      <>
        <Trans ns="evidence-connectors" i18nKey="providers.datadog.datadogRefused" components={{ part0: <SettingCode value={API_KEY_FILE_SETTING} />, part1: <SettingCode value={APP_KEY_FILE_SETTING} /> }} />
      </>
    ),
  },
  rate_limited: {
    status: "warning",
    get title() { return connectorText("providers.datadog.datadogRateLimitedAPIRequests"); },
    get description() { return connectorText("providers.datadog.nothingWasReadBecauseDatadogThrottledRequestsBeyond"); },
  },
  source_unavailable: {
    status: "warning",
    get title() { return connectorText("providers.datadog.datadogCouldNotBeReached"); },
    get description() { return connectorText("providers.datadog.nothingWasReadFromTheDatadogAPICheck"); },
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat().format(names.map((name) => PARAMETER_LABELS[name] ?? name));
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, key/connection failure, refused permission,
 * revoked credentials, out-of-licence product, rate-limit or pagination gaps, unavailable source,
 * unset required retention setting, or degraded health.
 */
export default function DatadogNotice({ connection, dataFailure }: {
  connection: DatadogConnection;
  dataFailure: DataFailure | null;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={tProvider("providers.datadog.datadogDataCouldNotBeRefreshedAndThe")}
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
          title={tProvider("providers.datadog.datadogDataAndTheTestsCatalogCouldNot")}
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
          title={tProvider("providers.datadog.datadogDataCouldNotBeRefreshed")}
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
          description={tProvider("providers.datadog.datadogConnectionDetailsAreShownBelowButTest")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={tProvider("providers.datadog.datadogIsDisconnected2")}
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

  const assessment = run?.assessment;
  const refusedFromPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);
  const missingPermissions = refusedFromPermissions.length > 0
    ? refusedFromPermissions
    : (assessment?.missingPermissions ?? []);

  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={tProvider("providers.datadog.datadogRefusedARequiredReadPermission")}
        description={tProvider("providers.datadog.grantToTheDatadogServiceAccountRoleAnd", { v0: listFormat().format(missingPermissions) })}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title={tProvider("providers.datadog.datadogCredentialsWereRefused")}
      description={(
        <>
          <Trans ns="evidence-connectors" i18nKey="providers.datadog.datadogReplace" components={{ part0: <SettingCode value={API_KEY_FILE_SETTING} />, part1: <SettingCode value={APP_KEY_FILE_SETTING} /> }} />
        </>
      )}
    />
  );

  if (connection.health === "revoked") {
    return revokedBanner;
  }

  if (assessment && assessment.coverage !== "complete") {
    if (assessment.coverageReasons.includes("out_of_licence")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.datadog.aDatadogProductIsNotEnabledOnThis")}
          description={tProvider("providers.datadog.datadogReportedThatLogManagementIndexesOrArchives")}
        />
      );
    }
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.datadog.datadogRateLimitedTheLatestRun")}
          description={tProvider("providers.datadog.theRunStoppedBeforeEveryLogConfigurationSecurity")}
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.datadog.aDatadogListingEndedEarly")}
          description={tProvider("providers.datadog.aPaginationErrorPreventedReadingTheFullList")}
        />
      );
    }
    if (assessment.coverageReasons.includes("source_unavailable")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.datadog.datadogDataCouldNotBeReadCompletely")}
          description={tProvider("providers.datadog.oneOrMoreDatadogEndpointsWereUnavailableOr")}
        />
      );
    }
  }

  if (assessment && (assessment.missingParameters.length > 0 || assessment.coverageReasons.includes("setting_not_set"))) {
    const names = assessment.missingParameters.length > 0
      ? missingParameterNames(assessment.missingParameters)
      : requiredRetentionLabelText();
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.datadog.setToEvaluateLogRetention", { v0: names })}
        description={(
          <>
            <Trans ns="evidence-connectors" i18nKey="providers.datadog.datadogThresholds" components={{ part0: <TextLink href={testHref(DATADOG_RULE_ID)}>{tProvider("providers.common.theTestSSettingsPage")}</TextLink> }} />
          </>
        )}
      />
    );
  }

  if (connection.health === "degraded") {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.datadog.datadogNeedsAttention")}
        description={tProvider("providers.common.theLatestAttemptDidNotCompleteCleanlyRun")}
      />
    );
  }

  return null;
}
