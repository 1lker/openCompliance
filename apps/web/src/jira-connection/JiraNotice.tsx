import { MissingSettingsNotice } from "../connector-screen/ConnectorScreenNotice";
import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { PageFailure } from "../ui/layout";
import {
  JIRA_ACCESS_RULE_ID,
  JIRA_RULE_ID,
  type JiraAccessParameters,
  type JiraAssessment,
  type JiraConnection,
  type JiraParameters,
  type JiraRunFailure,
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

const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

export const PARAMETER_LABELS: Record<string, string> = {
  get project_keys() { return connectorText("providers.jira.jiraProjectKeys"); },
  get issue_types() { return connectorText("providers.jira.changeIssueTypes"); },
  get approved_statuses() { return connectorText("providers.jira.approvedStatuses"); },
  get implemented_statuses() { return connectorText("providers.jira.implementedStatuses"); },
  get lookback_days() { return connectorText("providers.common.auditPeriodInDays"); },
  get emergency_label() { return connectorText("providers.common.emergencyChangeLabel"); },
  get retrospective_approval_days() { return connectorText("providers.common.retrospectiveApprovalWindow"); },
  get projectKeys() { return connectorText("providers.jira.jiraProjectKeys"); },
  get issueTypes() { return connectorText("providers.jira.changeIssueTypes"); },
  get approvedStatuses() { return connectorText("providers.jira.approvedStatuses"); },
  get implementedStatuses() { return connectorText("providers.jira.implementedStatuses"); },
  get lookbackDays() { return connectorText("providers.common.auditPeriodInDays"); },
  get emergencyLabel() { return connectorText("providers.common.emergencyChangeLabel"); },
  get retrospectiveApprovalDays() { return connectorText("providers.common.retrospectiveApprovalWindow"); },
};

export const ACCESS_PARAMETER_LABELS: Record<string, string> = {
  get project_keys() { return connectorText("providers.jira.jiraAccessRequestProjectKeys"); },
  get issue_types() { return connectorText("providers.jira.accessRequestIssueTypes"); },
  get approved_statuses() { return connectorText("providers.jira.approvedStatuses"); },
  get granted_statuses() { return connectorText("providers.jira.accessGrantedStatuses"); },
  get lookback_days() { return connectorText("providers.common.auditPeriodInDays"); },
  get projectKeys() { return connectorText("providers.jira.jiraAccessRequestProjectKeys"); },
  get issueTypes() { return connectorText("providers.jira.accessRequestIssueTypes"); },
  get approvedStatuses() { return connectorText("providers.jira.approvedStatuses"); },
  get grantedStatuses() { return connectorText("providers.jira.accessGrantedStatuses"); },
  get lookbackDays() { return connectorText("providers.common.auditPeriodInDays"); },
};

function overlappingValues(first: readonly string[] | null, second: readonly string[] | null): string[] {
  if (!first || !second) return [];
  const secondSet = new Set(
    second.map((status) => status.trim().toLowerCase()).filter(Boolean),
  );
  const seen = new Set<string>();
  const overlapping: string[] = [];
  for (const raw of first) {
    const trimmed = raw.trim();
    const key = trimmed.toLowerCase();
    if (!key || seen.has(key) || !secondSet.has(key)) continue;
    seen.add(key);
    overlapping.push(trimmed);
  }
  return overlapping;
}

export function overlappingJiraStatuses(parameters: JiraParameters): string[] {
  return overlappingValues(parameters.approvedStatuses, parameters.implementedStatuses);
}

export function overlappingJiraAccessStatuses(parameters: JiraAccessParameters): string[] {
  return overlappingValues(parameters.approvedStatuses, parameters.grantedStatuses);
}

const FAILURES: Record<JiraRunFailure, { status: "error" | "warning"; title: string; description: string }> = {
  token_unreadable: {
    status: "error",
    get title() { return connectorText("providers.jira.jiraCloudCredentialsCouldNotBeRead"); },
    get description() { return connectorText("providers.jira.nothingWasReadFromJiraCloudAskThe"); },
  },
  token_refused: {
    status: "error",
    get title() { return connectorText("providers.jira.jiraCloudRefusedTheCredentials"); },
    get description() { return connectorText("providers.jira.nothingWasReadFromJiraCloudTheCredentials"); },
  },
  rate_limited: {
    status: "warning",
    get title() { return connectorText("providers.jira.jiraCloudRateLimitedRequests"); },
    get description() { return connectorText("providers.jira.theRunStoppedBecauseJiraCloudThrottledRequests"); },
  },
  unavailable: {
    status: "warning",
    get title() { return connectorText("providers.jira.jiraCloudCouldNotBeReached"); },
    get description() { return connectorText("providers.jira.nothingWasReadFromTheAtlassianCloudAPI"); },
  },
};

function missingParameterNames(names: readonly string[], labels: Record<string, string>): string {
  return listFormat().format(names.map((name) => labels[name] ?? name));
}

type CheckSettingsState = {
  hasUnset: boolean;
  hasOverlap: boolean;
  overlapOnly: boolean;
  overlapping: string[];
  missingParameters: readonly string[];
};

function settingsState(assessment: JiraAssessment | null, overlapping: string[]): CheckSettingsState | null {
  if (!assessment) return null;
  const hasUnset = assessment.missingParameters.length > 0
    || assessment.coverageReasons.includes("setting_not_set");
  const hasOverlap = assessment.coverageReasons.includes("overlapping_settings");
  if (!hasUnset && !hasOverlap) return null;
  const legacyOverlapOnly = !hasOverlap
    && assessment.coverageReasons.includes("setting_not_set")
    && assessment.missingParameters.length === 0
    && overlapping.length > 0;
  return {
    hasUnset,
    hasOverlap,
    overlapOnly: (hasOverlap && !hasUnset) || legacyOverlapOnly,
    overlapping,
    missingParameters: assessment.missingParameters,
  };
}

/** The connection check found the site unreadable while every test only waited for its settings. */
function siteUnanswered(connection: JiraConnection): boolean {
  const run = connection.latestRun;
  if (connection.health !== "degraded" || !run) return false;
  const assessments = [run.assessment, run.accessRequests?.assessment ?? null]
    .filter((item): item is JiraAssessment => item !== null);
  return assessments.every((item) => item.coverageReasons.every((reason) => reason === "setting_not_set"));
}

/**
 * The tests whose settings the page's one notice names (unset or overlapping), so the rows and regions below say it
 * no more. Follows the notice's own order: a failure, a disconnection, a refused scope, an incomplete read or a
 * site that did not answer is shown in its place, and then no test's settings are named.
 */
export function jiraSettingsNamed(connection: JiraConnection, dataFailure: DataFailure | null): ReadonlySet<string> {
  const none = new Set<string>();
  if (dataFailure || connection.disconnected) return none;
  const run = connection.latestRun;
  if (run?.failure) return none;
  if (connection.scopes.some((scope) => scope.granted === false)) return none;
  const changeAssessment = run?.assessment ?? null;
  const accessAssessment = run?.accessRequests?.assessment ?? null;
  const incomplete = [changeAssessment, accessAssessment].filter(
    (item): item is JiraAssessment => item !== null && item.coverage !== "complete",
  );
  const shownFirst: readonly string[] = ["rate_limit", "pagination_gap", "out_of_licence", "source_unavailable"];
  if (incomplete.some((item) => item.coverageReasons.some((reason) => shownFirst.includes(reason)))) return none;
  if (incomplete.length > 0 && connection.health === "revoked") return none;
  if (siteUnanswered(connection)) return none;
  const named = new Set<string>();
  if (settingsState(changeAssessment, overlappingJiraStatuses(connection.parameters))) named.add(JIRA_RULE_ID);
  if (settingsState(accessAssessment, overlappingJiraAccessStatuses(connection.accessRequestParameters))) {
    named.add(JIRA_ACCESS_RULE_ID);
  }
  return named;
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, refused scope, pagination or
 * rate-limit gaps, revoked credentials, missing operator settings, or degraded health.
 */
export default function JiraNotice({ connection, dataFailure }: {
  connection: JiraConnection;
  dataFailure: DataFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.jira.jiraCloudDataCouldNotBeRefreshedAnd")}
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
          title={t("providers.jira.jiraCloudDataAndTheTestsCatalogCould")}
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
          title={t("providers.jira.jiraCloudDataCouldNotBeRefreshed")}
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
          description={t("providers.jira.jiraCloudConnectionDetailsAreShownBelowBut")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={t("providers.jira.jiraCloudIsDisconnected2")}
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
        role="alert"
        title={t("providers.jira.jiraCloudRefusedARequiredReadScope")}
        description={t("providers.jira.grantToTheReadOnlyAtlassianTokenNo", { v0: listFormat().format(missingScopes) })}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title={t("providers.jira.jiraCloudCredentialsWereRefused")}
      description={t("providers.jira.askTheServerAdministratorToUpdateTheJira")}
    />
  );

  const changeAssessment = run?.assessment ?? null;
  const accessAssessment = run?.accessRequests?.assessment ?? null;
  const incompleteAssessments = [changeAssessment, accessAssessment].filter(
    (item): item is JiraAssessment => item !== null && item.coverage !== "complete",
  );
  if (incompleteAssessments.length > 0) {
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("rate_limit"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.jira.jiraCloudRateLimitedTicketCollection")}
          description={t("providers.jira.theRunStoppedBeforeEveryTicketChangelogAnd")}
        />
      );
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("pagination_gap"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.jira.theJiraCloudTicketListingEndedEarly")}
          description={t("providers.jira.aPaginationGapPreventedReadingEveryTicketOr")}
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("out_of_licence"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.jira.jiraServiceManagementApprovalRecordsAreUnavailableOn")}
          description={t("providers.jira.approvalRecordsRequireJiraServiceManagementJSMPremium")}
        />
      );
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("source_unavailable"))) {
      const missingApprovalRecord = incompleteAssessments.some((item) =>
        item.tickets.some((ticket) => ticket.standing === "approval_record_unavailable"),
      );
      return (
        <Banner
          status="warning"
          role="status"
          title={missingApprovalRecord
            ? t("providers.jira.jiraServiceManagementApprovalRecordsCouldNotBe")
            : t("providers.jira.jiraCloudTicketsCouldNotBeReadCompletely")}
          description={missingApprovalRecord
            ? t("providers.jira.oneOrMoreSampledJiraServiceManagementTickets")
            : t("providers.jira.jiraCloudDidNotReturnACompleteTicket")}
        />
      );
    }
  }

  // With no test ready to read, only the connection check spoke: a degraded result means the site
  // itself did not answer, which matters before any setting does.
  if (siteUnanswered(connection)) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.jira.jiraCloudSiteDidNotAnswer")}
        description={t("providers.jira.jiraCloudSiteDidNotAnswerDescription")}
      />
    );
  }

  const changeSettings = settingsState(changeAssessment, overlappingJiraStatuses(connection.parameters));
  const accessSettings = settingsState(
    accessAssessment,
    overlappingJiraAccessStatuses(connection.accessRequestParameters),
  );

  // Keep the specific overlap and legacy advice when the run cannot name every missing setting.
  const settings = [
    { state: changeSettings, ruleId: JIRA_RULE_ID, title: t("providers.jira.jiraCloudChangeApprovals"), labels: PARAMETER_LABELS },
    { state: accessSettings, ruleId: JIRA_ACCESS_RULE_ID, title: t("providers.jira.jiraCloudAccessRequestApprovals"), labels: ACCESS_PARAMETER_LABELS },
  ];
  if (settings.every(({ state }) => !state || (!state.hasOverlap && state.missingParameters.length > 0))) {
    const tests = settings.flatMap(({ state, ruleId, title, labels }) => state ? [{
      ruleId, title, missing: state.missingParameters.map((key) => labels[key] ?? key),
    }] : []);
    if (tests.length > 0) return <MissingSettingsNotice tests={tests} />;
  }

  if (changeSettings && accessSettings) {
    if (changeSettings.overlapOnly && accessSettings.overlapOnly) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.jira.approvedStatusesOverlapOnBothJiraCloudChecks")}
          description={(
            <>
              {t("providers.jira.makeApprovedStatusesDisjointFromImplementedStatusesOn")}{" "}
              <TextLink type="inherit" href={testRecordHref(JIRA_RULE_ID, "settings")}>{t("providers.common.changeApprovalSettings")}</TextLink>{" "}
              {t("providers.jira.andFromAccessGrantedStatusesOn")}{" "}
              <TextLink type="inherit" href={testRecordHref(JIRA_ACCESS_RULE_ID, "settings")}>{t("providers.common.accessRequestSettings")}</TextLink>{t("providers.common.thenRunAgain")}
            </>
          )}
        />
      );
    }
    const anyOverlap = changeSettings.hasOverlap || accessSettings.hasOverlap
      || changeSettings.overlapOnly || accessSettings.overlapOnly;
    return (
      <Banner
        status="warning"
        role="status"
        title={anyOverlap
          ? t("providers.jira.updateJiraCloudChangeAndAccessRequestTest")
          : t("providers.jira.setJiraCloudChangeAndAccessRequestTest")}
        description={(
          <>
            {t("providers.common.bothChecksRecordInsufficientEvidenceUntilAnOperator")}{" "}
            {anyOverlap
              ? t("providers.jira.configuresMissingSettingsAndMakesApprovedStatusesDisjoint")
              : t("providers.common.setsTheRequiredParameters")}{" "}
            {t("providers.common.on")} <TextLink type="inherit" href={testRecordHref(JIRA_RULE_ID, "settings")}>{t("providers.common.changeApprovalSettings")}</TextLink>{" "}
            {t("providers.common.and3")}{" "}
            <TextLink type="inherit" href={testRecordHref(JIRA_ACCESS_RULE_ID, "settings")}>{t("providers.common.accessRequestSettings")}</TextLink>{t("providers.common.thenRunsAgain")}
          </>
        )}
      />
    );
  }

  if (changeSettings) {
    if (changeSettings.overlapOnly) {
      return (
        <Banner
          status="warning"
          role="status"
          title={changeSettings.overlapping.length > 0
            ? t("providers.jira.approvedAndImplementedStatusesOverlap")
            : t("providers.jira.approvedAndImplementedStatusesOverlappedInTheLatest")}
          description={changeSettings.overlapping.length > 0 ? (
            <>
              {listFormat().format(changeSettings.overlapping)}{" "}
              {t("providers.jira.inBothApprovedAndImplementedStatusesMakeThem", { count: changeSettings.overlapping.length })}{" "}
              <TextLink type="inherit" href={testRecordHref(JIRA_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
            </>
          ) : (
            <>
              {t("providers.jira.approvedAndImplementedStatusesOverlappedDuringTheLatest")}{" "}
              <TextLink type="inherit" href={testRecordHref(JIRA_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
            </>
          )}
        />
      );
    }
    const labelText = changeSettings.missingParameters.length > 0
      ? missingParameterNames(changeSettings.missingParameters, PARAMETER_LABELS)
      : t("providers.common.testSettings3");
    const emergencyOnly = changeSettings.missingParameters.length > 0
      && changeSettings.missingParameters.every(
        (param) => param === "emergency_label" || param === "retrospective_approval_days",
      );
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.jira.setBeforeDecidingTicketApprovals", { v0: labelText })}
        description={emergencyOnly && !changeSettings.hasOverlap ? (
          <>
            {t("providers.common.setBothTheEmergencyChangeLabelAndRetrospective")}{" "}
            <TextLink type="inherit" href={testRecordHref(JIRA_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
          </>
        ) : (
          <>
            {t("providers.jira.configureTheJiraProjectsIssueTypesApprovedStatuses")}
            {changeSettings.hasOverlap ? t("providers.jira.andMakeApprovedAndImplementedStatusesDisjoint") : ""} {t("providers.common.on")}{" "}
            <TextLink type="inherit" href={testRecordHref(JIRA_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
          </>
        )}
      />
    );
  }

  if (accessSettings) {
    if (accessSettings.overlapOnly) {
      return (
        <Banner
          status="warning"
          role="status"
          title={accessSettings.overlapping.length > 0
            ? t("providers.jira.approvedAndAccessGrantedStatusesOverlap")
            : t("providers.jira.approvedAndAccessGrantedStatusesOverlappedInThe")}
          description={accessSettings.overlapping.length > 0 ? (
            <>
              {listFormat().format(accessSettings.overlapping)}{" "}
              {t("providers.jira.inBothApprovedAndAccessGrantedStatusesMake", { count: accessSettings.overlapping.length })}{" "}
              <TextLink type="inherit" href={testRecordHref(JIRA_ACCESS_RULE_ID, "settings")}>
                {t("providers.common.theAccessRequestTestAposSSettingsPage")}
              </TextLink>{t("providers.common.thenRunAgain")}
            </>
          ) : (
            <>
              {t("providers.jira.approvedAndAccessGrantedStatusesOverlappedDuringThe")}{" "}
              <TextLink type="inherit" href={testRecordHref(JIRA_ACCESS_RULE_ID, "settings")}>
                {t("providers.common.theAccessRequestTestAposSSettingsPage")}
              </TextLink>{t("providers.common.thenRunAgain")}
            </>
          )}
        />
      );
    }
    const labelText = accessSettings.missingParameters.length > 0
      ? missingParameterNames(accessSettings.missingParameters, ACCESS_PARAMETER_LABELS)
      : t("providers.common.accessRequestTestSettings");
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.common.setBeforeDecidingAccessRequestApprovals", { v0: labelText })}
        description={(
          <>
            {t("providers.jira.configureTheJiraAccessRequestProjectsIssueTypes")}
            {accessSettings.hasOverlap ? t("providers.jira.andMakeApprovedAndAccessGrantedStatusesDisjoint") : ""} {t("providers.common.on")}{" "}
            <TextLink type="inherit" href={testRecordHref(JIRA_ACCESS_RULE_ID, "settings")}>
              {t("providers.common.theAccessRequestTestAposSSettingsPage")}
            </TextLink>{t("providers.common.thenRunAgain")}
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
        title={t("providers.jira.jiraCloudNeedsAttention")}
        description={t("providers.common.theLatestAttemptDidNotCompleteCleanlyRun2")}
      />
    );
  }

  return null;
}
