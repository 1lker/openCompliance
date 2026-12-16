import { connectorText } from "../connectors/connectorText";
import { Trans, useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import type { PeriodFailure } from "../hr-roster/HrRosterRegion";
import { DateText } from "../ui/DateText";
import { PageFailure, SettingCode } from "../ui/layout";
import type { DeelConnection, DeelRunFailure } from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  periodFailure: PeriodFailure | null;
  retry: () => void;
};

const TOKEN_FILE_SETTING = "OPEN_COMPLIANCE_DEEL_TOKEN_FILE";
const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

const FAILURES: Record<DeelRunFailure, { title: string; description: ReactNode }> = {
  token_unreadable: {
    get title() { return connectorText("providers.deel.theDeelAPITokenFileCouldNotBe"); },
    description: (
      <>
        <Trans ns="evidence-connectors" i18nKey="providers.deel.deelUnreadable" components={{ part0: <SettingCode value={TOKEN_FILE_SETTING} /> }} />
      </>
    ),
  },
  token_refused: {
    get title() { return connectorText("providers.deel.deelRefusedTheOrganizationAPIToken"); },
    description: (
      <>
        <Trans ns="evidence-connectors" i18nKey="providers.deel.deelRefused" components={{ part0: <SettingCode value={TOKEN_FILE_SETTING} /> }} />
      </>
    ),
  },
};

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, refused scope or hidden PII fields,
 * throttling or pagination gaps, revoked token, unavailable listing, incomplete/empty roster, or degraded health.
 */
export default function DeelNotice({ connection, dataFailure }: {
  connection: DeelConnection;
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
      if (dataFailure.connectionRefetchFailed) parts.push(tProvider("providers.deel.deelData"));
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
          title={tProvider("providers.deel.deelDataCouldNotBeRefreshedAndThe")}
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
          title={tProvider("providers.deel.deelDataAndTheTestsCatalogCouldNot")}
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
          title={tProvider("providers.deel.deelDataCouldNotBeRefreshed")}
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
          description={tProvider("providers.deel.deelConnectionDetailsAreShownBelowButDownstream")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={tProvider("providers.deel.deelIsDisconnected2")}
        description={tProvider("providers.deel.scheduledAndManualRunsAreStoppedAndDeel")}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = FAILURES[run.failure];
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
        title={tProvider("providers.deel.deelRefusedAccess", { v0: listFormat().format(missingScopes) })}
        description={tProvider("providers.deel.useADeelOrganizationTokenWithTheRead")}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title={tProvider("providers.deel.deelAPITokenWasRefused")}
      description={(
        <>
          <Trans ns="evidence-connectors" i18nKey="providers.deel.deelReplace" components={{ part0: <SettingCode value={TOKEN_FILE_SETTING} /> }} />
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
          title={tProvider("providers.deel.deelRedactedOrHidRequiredPeopleFields")}
          description={tProvider("providers.deel.ensureTheOrganizationTokenUsesTheReadOnly")}
        />
      );
    }
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.deel.deelRateLimitedThePeopleListing")}
          description={tProvider("providers.deel.theRunStoppedBeforeEveryPersonCouldBe")}
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={tProvider("providers.deel.theDeelPeopleListingEndedEarly")}
          description={tProvider("providers.deel.aPaginationGapOrTruncatedResponsePreventedReading2")}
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
          title={tProvider("providers.deel.deelPeopleCouldNotBeReadCompletely")}
          description={tProvider("providers.deel.deelDidNotReturnACompletePeopleListing")}
        />
      );
    }
  }

  if (assessment && !assessment.rosterComplete) {
    return (
      <Banner
        status="warning"
        role="status"
        title={tProvider("providers.deel.theDeelPeopleRosterIsIncomplete")}
        description={assessment.coverage === "complete" && assessment.totalPeople === 0
          ? tProvider("providers.deel.deelReturnedZeroPeopleSoTheCheckRecorded")
          : tProvider("providers.deel.joinersAndLeaversAreWithheldUntilARun2")}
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
        title={tProvider("providers.deel.deelNeedsAttention")}
        description={tProvider("providers.common.theLatestAttemptDidNotCompleteCleanlyRun")}
      />
    );
  }

  return null;
}
