import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { PageFailure, SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  isAnonymizedOrUnidentifiableResponse,
  isMissingOrIncompleteRoster,
  parameterLabel,
  type DataFailure,
} from "./knowbe4Meta";
import {
  TRAINING_COMPLETION_RULE_ID,
  type Knowbe4Connection,
  type Knowbe4RunFailure,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { sourceNotRead } from "../connectors/connectionState";

const API_KEY_FILE_SETTING = "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE";
const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

const FAILURES: Record<Knowbe4RunFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  secret_unreadable: {
    status: "error",
    get title() { return connectorText("providers.knowbe4.theKnowBe4ReportingAPIKeyFileCouldNot"); },
    description: (
      <>
        {connectorText("providers.knowbe4.nothingWasReadFromKnowBe4CheckThat")} <SettingCode value={API_KEY_FILE_SETTING} /> {connectorText("providers.knowbe4.namesAReadableFileOnTheServerHolding")}
      </>
    ),
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat().format(names.map(parameterLabel));
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, unreadable key file, refused endpoint scope,
 * rate limit, pagination gap, revoked token, plan/licence exclusion, missing/incomplete HR roster,
 * anonymized console or source unavailability, unset test settings, degraded health, or empty active roster.
 */
export default function KnowBe4Notice({ connection, dataFailure }: {
  connection: Knowbe4Connection;
  dataFailure: DataFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.knowbe4.knowbe4DataCouldNotBeRefreshedAndThe")}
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
          title={t("providers.knowbe4.knowbe4DataAndTheTestsCatalogCouldNot")}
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
          title={t("providers.knowbe4.knowbe4DataCouldNotBeRefreshed")}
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
          description={t("providers.knowbe4.knowbe4ConnectionDetailsAreShownBelowButTest")}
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
        title={t("providers.knowbe4.knowbe4IsDisconnected2")}
        description={t("providers.common.scheduledAndManualRunsAreStoppedEveryEarlier2")}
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
        role="status"
        title={t("providers.knowbe4.knowbe4RefusedARequiredReportingAPIReadEndpoint")}
        description={t("providers.knowbe4.confirmTheTokenIsAKnowBe4ReportingAPI", { v0: listFormat().format(missingScopes) })}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title={t("providers.knowbe4.knowbe4RefusedTheReportingAPIBearerToken")}
      description={(
        <>
          {t("providers.knowbe4.replaceTheReadOnlyReportingAPIBearerToken")} <SettingCode value={API_KEY_FILE_SETTING} /> {t("providers.knowbe4.onTheServerNeverAUserEventAPI")}
        </>
      )}
    />
  );

  const assessment = run?.assessment;
  if (assessment && !hasCompleteCollection(assessment)) {
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.knowbe4.knowbe4RateLimitedTheReportingAPIListing")}
          description={t("providers.knowbe4.theRunStoppedBeforeEveryUserCampaignAnd")}
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.knowbe4.theKnowBe4ListingEndedEarly")}
          description={t("providers.knowbe4.aCursorPaginationGapPreventedReadingEveryKnowBe4")}
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (assessment.coverageReasons.includes("out_of_licence")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.knowbe4.knowbe4ReportingAPIIsNotIncludedInThis")}
          description={t("providers.knowbe4.reportingAPIAccessRequiresKnowBe4PlatinumDiamondSAT")}
        />
      );
    }
    if (isMissingOrIncompleteRoster(connection)) {
      if (!assessment.rosterSource) {
        return (
          <Banner
            status="warning"
            role="status"
            title={t("providers.knowbe4.noHRRosterIsRecordedYet")}
            description={(
              <>
                {t("providers.knowbe4.knowbe4ComparesTrainingEnrolmentsAgainstTheWorkspaceApos")}{" "}
                <TextLink href={views.connectors.href}>{t("providers.common.connectors")}</TextLink>{t("providers.common.thenRunAgain")}
              </>
            )}
          />
        );
      }
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.knowbe4.theLatestHRRosterFromIsIncomplete", { v0: assessment.rosterSource })}
          description={(
            <>
              {t("providers.knowbe4.trainingCompletionStaysUndecidedUntilACompleteHR")}{" "}
              <TextLink href={views.connectors.href}>{t("providers.common.connectors")}</TextLink> {t("providers.common.andRunAgainOnceTheRosterCompletes")}
            </>
          )}
        />
      );
    }
    if (isAnonymizedOrUnidentifiableResponse(connection)) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.knowbe4.knowbe4ReturnedAnonymizedOrUnidentifiableRecords")}
          description={t("providers.knowbe4.activeKnowBe4UsersOrTrainingEnrolmentsArrivedWithout")}
        />
      );
    }
    if (assessment.coverageReasons.includes("missing_permission")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.knowbe4.knowbe4RefusedAccessToTheReportingAPI")}
          description={t("providers.knowbe4.confirmTheServerSecretFileHoldsAKnowBe4")}
        />
      );
    }
    if (sourceNotRead(assessment.coverageReasons)) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.knowbe4.knowbe4RecordsCouldNotBeReadCompletely")}
          description={t("providers.knowbe4.knowbe4DidNotReturnACompleteUserCampaign")}
        />
      );
    }
  }

  if (assessment && assessment.missingParameters.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.knowbe4.setBeforeDecidingTrainingCompletion", { v0: missingParameterNames(assessment.missingParameters) })}
        description={(
          <>
            {t("providers.knowbe4.knowbe4DefinesNoDefaultTrainingWindowOnboardingGrace")}{" "}
            <TextLink href={testRecordHref(TRAINING_COMPLETION_RULE_ID, "settings")}>
              {t("providers.knowbe4.theTestAposSSettingsTab")}
            </TextLink>
            {t("providers.common.thenRunAgain")}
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
        title={t("providers.knowbe4.knowbe4NeedsAttention")}
        description={t("providers.common.theLatestAttemptDidNotCompleteCleanlyRun2")}
      />
    );
  }

  if (assessment && assessment.inScope === 0 && assessment.outcome === "insufficient_evidence") {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.knowbe4.noActiveHRRosterPeopleWereInScope")}
        description={t("providers.knowbe4.theLatestHRRosterContainedNoActiveNon")}
      />
    );
  }

  return null;
}
