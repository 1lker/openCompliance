import { connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import type { PeriodFailure } from "../hr-roster/HrRosterRegion";
import { DateText } from "../ui/DateText";
import { PageFailure, SettingCode } from "../ui/layout";
import type { BamboohrConnection, BamboohrCredentialSource, BamboohrRunFailure } from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  periodFailure: PeriodFailure | null;
  retry: () => void;
};

const API_KEY_SETTING = "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE";
const ACCESS_TOKEN_SETTING = "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE";
const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

function credentialSettingNode(source: BamboohrCredentialSource | null): ReactNode {
  if (source === "api_key") return <SettingCode value={API_KEY_SETTING} />;
  if (source === "access_token") return <SettingCode value={ACCESS_TOKEN_SETTING} />;
  return (
    <>
      <Trans ns="evidence-connectors" i18nKey="providers.bamboohr.credentialChoice" components={{ api: <SettingCode value={API_KEY_SETTING} />, token: <SettingCode value={ACCESS_TOKEN_SETTING} /> }} />
    </>
  );
}

function failureNotice(
  failure: BamboohrRunFailure,
  source: BamboohrCredentialSource | null,
): { title: string; description: ReactNode } {
  const setting = credentialSettingNode(source);
  if (failure === "credential_unreadable") {
    return {
      title: connectorText("providers.bamboohr.theBambooHRCredentialFileCouldNotBeRead"),
      description: (
        <>
          <Trans ns="evidence-connectors" i18nKey="providers.bamboohr.bamboohrUnreadable" components={{ part0: <>{setting}</> }} />
        </>
      ),
    };
  }
  return {
    title: connectorText("providers.bamboohr.bamboohrRefusedTheConfiguredCredential"),
    description: (
      <>
        <Trans ns="evidence-connectors" i18nKey="providers.bamboohr.bamboohrRefused" components={{ part0: <>{setting}</> }} />
      </>
    ),
  };
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, credential failure, refused scope or restricted fields,
 * throttling or pagination gaps, revoked credentials, unavailable listing, incomplete/empty roster, or degraded health.
 */
export default function BambooHRNotice({ connection, dataFailure }: {
  connection: BamboohrConnection;
  dataFailure: DataFailure | null;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (dataFailure) {
    const { periodFailure } = dataFailure;
    const hasCoreFailure = dataFailure.connectionRefetchFailed || dataFailure.testsLoadFailed || dataFailure.testsRefetchFailed;

    if (periodFailure && !hasCoreFailure) {
      if (periodFailure.kind === "invalid_period") {
        return (
          <Banner
            status="error"
            role="alert"
            title={tProvider("providers.common.invalidDateRange")}
            description={tProvider("providers.common.chooseValidStartAndEndDatesWhereThe")}
          />
        );
      }
      if (periodFailure.kind === "refetch_failed") {
        return (
          <PageFailure
            kind="refresh"
            title={tProvider("providers.common.joinersAndLeaversCouldNotBeRefreshed")}
            loadedAt={periodFailure.loadedAt ?? undefined}
            description={periodFailure.loadedAt ? undefined : tProvider("providers.common.tryAgain")}
            onRetry={dataFailure.retry}
          />
        );
      }
      return (
        <PageFailure
          kind="load"
          title={tProvider("providers.common.joinersAndLeaversCouldNotBeListed")}
          description={tProvider("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }

    if (periodFailure && hasCoreFailure) {
      const parts: string[] = [];
      if (dataFailure.connectionRefetchFailed) parts.push(tProvider("providers.bamboohr.bamboohrData"));
      if (dataFailure.testsLoadFailed || dataFailure.testsRefetchFailed) parts.push(tProvider("providers.common.theTestsCatalog"));
      parts.push(tProvider("providers.common.joinersAndLeavers"));
      const joined = listFormat().format(parts);
      const subject = joined.charAt(0).toUpperCase() + joined.slice(1);
      const hasHardError = dataFailure.testsLoadFailed || periodFailure.kind !== "refetch_failed";
      const loadedAt = (dataFailure.connectionRefetchFailed ? dataFailure.connectionLoadedAt : null)
        ?? (dataFailure.testsRefetchFailed ? dataFailure.testsLoadedAt : null)
        ?? periodFailure.loadedAt;
      if (hasHardError) {
        const description = periodFailure.kind === "invalid_period"
          ? loadedAt
            ? <>{tProvider("providers.common.chooseValidStartAndEndDatesWhereThe2")} <DateText value={loadedAt} withTime />.</>
            : tProvider("providers.common.chooseValidStartAndEndDatesWhereThe3")
          : loadedAt
            ? <>{tProvider("providers.common.showingResultsLoadedAt")} <DateText value={loadedAt} withTime />.</>
            : tProvider("providers.common.tryAgain");
        return (
          <PageFailure
            kind="load"
            title={tProvider("providers.common.couldNotBeUpdated", { v0: subject })}
            description={description}
            onRetry={dataFailure.retry}
          />
        );
      }
      return (
        <PageFailure
          kind="refresh"
          title={tProvider("providers.common.couldNotBeRefreshed", { v0: subject })}
          loadedAt={loadedAt ?? undefined}
          description={loadedAt ? undefined : tProvider("providers.common.tryAgain")}
          onRetry={dataFailure.retry}
        />
      );
    }

    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={tProvider("providers.bamboohr.bamboohrDataCouldNotBeRefreshedAndThe")}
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
          title={tProvider("providers.bamboohr.bamboohrDataAndTheTestsCatalogCouldNot")}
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
          title={tProvider("providers.bamboohr.bamboohrDataCouldNotBeRefreshed")}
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
          description={tProvider("providers.bamboohr.bamboohrConnectionDetailsAreShownBelowButDownstream")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={tProvider("providers.bamboohr.bamboohrIsDisconnected2")}
        description={tProvider("providers.bamboohr.scheduledAndManualRunsAreStoppedAndBambooHR")}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = failureNotice(run.failure, connection.credentialSource);
    return (
      <Banner
        status="error"
        role="alert"
        title={notice.title}
        description={notice.description}
      />
    );
  }

  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={tProvider("providers.bamboohr.bamboohrRefusedAccess", { v0: listFormat().format(missingScopes) })}
        description={tProvider("providers.bamboohr.grantReadAccessToTheEmployeeScopeAnd")}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title={tProvider("providers.bamboohr.bamboohrCredentialsWereRefused")}
      description={(
        <>
          <Trans ns="evidence-connectors" i18nKey="providers.bamboohr.bamboohrReplace" components={{ part0: <>{credentialSettingNode(connection.credentialSource)}</> }} />
        </>
      )}
    />
  );

  const assessment = run?.assessment;
  if (assessment && assessment.coverage !== "complete") {
    if (assessment.coverageReasons.includes("missing_permission")) {
      return (
        <Banner
          status="warning"
          role="alert"
          title={tProvider("providers.bamboohr.bamboohrRestrictedRequiredEmployeeFields")}
          description={tProvider("providers.bamboohr.oneOrMoreRequiredFieldsStatusHireDate")}
        />
      );
    }
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.bamboohr.bamboohrRateLimitedTheEmployeeListing")}
          description={tProvider("providers.bamboohr.theRunStoppedBeforeEveryEmployeeCouldBe")}
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.bamboohr.theBambooHREmployeeListingEndedEarly")}
          description={tProvider("providers.bamboohr.aPaginationGapOrTruncatedResponsePreventedReading")}
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (assessment.coverageReasons.includes("source_unavailable")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.bamboohr.bamboohrEmployeesCouldNotBeReadCompletely")}
          description={tProvider("providers.bamboohr.bamboohrDidNotReturnACompleteEmployeeListing")}
        />
      );
    }
  }

  if (assessment && !assessment.rosterComplete) {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.bamboohr.theBambooHRPeopleRosterIsIncomplete")}
        description={assessment.coverage === "complete" && assessment.totalPeople === 0
          ? tProvider("providers.bamboohr.bamboohrReturnedZeroEmployeesSoTheCheckRecorded")
          : tProvider("providers.bamboohr.joinersAndLeaversAreWithheldUntilARun")}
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
        title={tProvider("providers.bamboohr.bamboohrNeedsAttention")}
        description={tProvider("providers.common.theLatestAttemptDidNotCompleteCleanlyRun")}
      />
    );
  }

  return null;
}
