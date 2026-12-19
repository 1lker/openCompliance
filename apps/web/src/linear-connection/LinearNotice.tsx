import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { reasonText } from "../test-catalog/display";
import { testRecordHref } from "../test-catalog/route";
import type { CoverageReason } from "../test-catalog/transport";
import { DateText } from "../ui/DateText";
import { PageFailure } from "../ui/layout";
import {
  LINEAR_ACCESS_RULE_ID,
  LINEAR_RULE_ID,
  type LinearAccessParameters,
  type LinearAssessment,
  type LinearAuthMode,
  type LinearConnection,
  type LinearParameters,
  type LinearRunFailure,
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
  get team_keys() { return connectorText("providers.linear.linearTeamKeys"); },
  get ticket_labels() { return connectorText("providers.linear.changeIssueLabels"); },
  get approved_states() { return connectorText("providers.linear.approvedWorkflowStates"); },
  get implemented_states() { return connectorText("providers.linear.implementedWorkflowStates"); },
  get lookback_days() { return connectorText("providers.common.auditPeriodInDays"); },
  get emergency_label() { return connectorText("providers.common.emergencyChangeLabel"); },
  get retrospective_approval_days() { return connectorText("providers.common.retrospectiveApprovalWindow"); },
  get teamKeys() { return connectorText("providers.linear.linearTeamKeys"); },
  get ticketLabels() { return connectorText("providers.linear.changeIssueLabels"); },
  get approvedStates() { return connectorText("providers.linear.approvedWorkflowStates"); },
  get implementedStates() { return connectorText("providers.linear.implementedWorkflowStates"); },
  get lookbackDays() { return connectorText("providers.common.auditPeriodInDays"); },
  get emergencyLabel() { return connectorText("providers.common.emergencyChangeLabel"); },
  get retrospectiveApprovalDays() { return connectorText("providers.common.retrospectiveApprovalWindow"); },
};

export const ACCESS_PARAMETER_LABELS: Record<string, string> = {
  get team_keys() { return connectorText("providers.linear.linearAccessRequestTeamKeys"); },
  get ticket_labels() { return connectorText("providers.linear.accessRequestIssueLabels"); },
  get approved_states() { return connectorText("providers.linear.approvedWorkflowStates"); },
  get granted_states() { return connectorText("providers.linear.accessGrantedWorkflowStates"); },
  get lookback_days() { return connectorText("providers.common.auditPeriodInDays"); },
  get teamKeys() { return connectorText("providers.linear.linearAccessRequestTeamKeys"); },
  get ticketLabels() { return connectorText("providers.linear.accessRequestIssueLabels"); },
  get approvedStates() { return connectorText("providers.linear.approvedWorkflowStates"); },
  get grantedStates() { return connectorText("providers.linear.accessGrantedWorkflowStates"); },
  get lookbackDays() { return connectorText("providers.common.auditPeriodInDays"); },
};

function overlappingValues(first: readonly string[] | null, second: readonly string[] | null): string[] {
  if (!first || !second) return [];
  const secondSet = new Set(
    second.map((state) => state.trim().toLowerCase()).filter(Boolean),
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

export function overlappingLinearStates(parameters: LinearParameters): string[] {
  return overlappingValues(parameters.approvedStates, parameters.implementedStates);
}

export function overlappingLinearAccessStates(parameters: LinearAccessParameters): string[] {
  return overlappingValues(parameters.approvedStates, parameters.grantedStates);
}

function failureNotice(
  failure: LinearRunFailure,
  authMode: LinearAuthMode | null,
): { status: "error" | "warning"; title: string; description: string } {
  switch (failure) {
    case "token_unreadable":
      if (authMode === "oauth_app") {
        return {
          status: "error",
          title: connectorText("providers.linear.linearOAuthAppCredentialsCouldNotBeRead"),
          description: connectorText("providers.linear.nothingWasReadFromLinearAskTheServer"),
        };
      }
      return {
        status: "error",
        title: connectorText("providers.linear.linearCredentialsCouldNotBeRead"),
        description: connectorText("providers.linear.nothingWasReadFromLinearAskTheServer2"),
      };
    case "token_refused":
      if (authMode === "oauth_app") {
        return {
          status: "error",
          title: connectorText("providers.linear.linearRefusedTheOAuthAppCredentials"),
          description: connectorText("providers.linear.nothingWasReadFromLinearConfirmClientCredentials"),
        };
      }
      return {
        status: "error",
        title: connectorText("providers.linear.linearRefusedTheOAuthToken"),
        description: connectorText("providers.linear.nothingWasReadFromLinearTheTokenMay"),
      };
    case "rate_limited":
      return {
        status: "warning",
        title: connectorText("providers.linear.linearRateLimitedRequests"),
        description: authMode === "oauth_app"
          ? connectorText("providers.linear.theRunStoppedBecauseLinearThrottledOAuthToken")
          : connectorText("providers.linear.theRunStoppedBecauseLinearThrottledGraphQLRequests"),
      };
    case "unavailable":
      return {
        status: "warning",
        title: connectorText("providers.linear.linearCouldNotBeReached"),
        description: authMode === "oauth_app"
          ? connectorText("providers.linear.nothingWasReadFromLinearSOAuthToken")
          : connectorText("providers.linear.nothingWasReadFromTheLinearGraphQLEndpoint"),
      };
  }
}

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

function settingsState(assessment: LinearAssessment | null, overlapping: string[]): CheckSettingsState | null {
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

/**
 * The tests whose settings the page's one notice names (unset or overlapping), so the rows and regions below say it
 * no more. Follows the notice's own order: a failure, a disconnection, a refused scope or an incomplete read is
 * shown in its place, and then no test's settings are named.
 */
export function linearSettingsNamed(connection: LinearConnection, dataFailure: DataFailure | null): ReadonlySet<string> {
  const none = new Set<string>();
  if (dataFailure || connection.disconnected) return none;
  const run = connection.latestRun;
  if (run?.failure) return none;
  if (connection.scopes.some((scope) => scope.granted === false)) return none;
  const changeAssessment = run?.assessment ?? null;
  const accessAssessment = run?.accessRequests?.assessment ?? null;
  const incomplete = [changeAssessment, accessAssessment].filter(
    (item): item is LinearAssessment => item !== null && item.coverage !== "complete",
  );
  const shownFirst: readonly CoverageReason[] = ["rate_limit", "pagination_gap", "missing_permission", "source_unavailable"];
  if (incomplete.some((item) => item.coverageReasons.some((reason) => shownFirst.includes(reason)))) return none;
  if (incomplete.length > 0 && connection.health === "revoked") return none;
  const named = new Set<string>();
  if (settingsState(changeAssessment, overlappingLinearStates(connection.parameters))) named.add(LINEAR_RULE_ID);
  if (settingsState(accessAssessment, overlappingLinearAccessStates(connection.accessRequestParameters))) {
    named.add(LINEAR_ACCESS_RULE_ID);
  }
  return named;
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, refused scope or private team access,
 * pagination or rate-limit gaps, revoked credentials, missing operator settings, or degraded health.
 */
export default function LinearNotice({ connection, dataFailure }: {
  connection: LinearConnection;
  dataFailure: DataFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.linear.linearDataCouldNotBeRefreshedAndThe")}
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
          title={t("providers.linear.linearDataAndTheTestsCatalogCouldNot")}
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
          title={t("providers.linear.linearDataCouldNotBeRefreshed")}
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
          description={t("providers.linear.linearConnectionDetailsAreShownBelowButTest")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={t("providers.linear.linearIsDisconnected2")}
        description={t("providers.common.scheduledAndManualRunsAreStoppedEveryEarlier2")}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const failure = failureNotice(run.failure, connection.authMode);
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
        title={t("providers.linear.linearRefusedRequiredReadAccess")}
        description={connection.authMode === "oauth_app"
          ? t("providers.linear.confirmTheLinearOAuthAppCarriesNoWrite", { v0: listFormat().format(missingScopes) })
          : t("providers.linear.confirmTheOAuthTokenCarriesNoWriteScope", { v0: listFormat().format(missingScopes) })}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title={t("providers.linear.linearCredentialsWereRefused")}
      description={connection.authMode === "oauth_app"
        ? t("providers.linear.askTheServerAdministratorToUpdateTheLinear")
        : t("providers.linear.askTheServerAdministratorToUpdateTheLinear2")}
    />
  );

  const changeAssessment = run?.assessment ?? null;
  const accessAssessment = run?.accessRequests?.assessment ?? null;
  const incompleteAssessments = [changeAssessment, accessAssessment].filter(
    (item): item is LinearAssessment => item !== null && item.coverage !== "complete",
  );
  if (incompleteAssessments.length > 0) {
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("rate_limit"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.linear.linearRateLimitedIssueCollection")}
          description={t("providers.linear.theRunStoppedBeforeEveryTeamIssueAnd")}
        />
      );
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("pagination_gap"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.linear.theLinearIssueListingEndedEarly")}
          description={t("providers.linear.aPaginationGapPreventedReadingEveryTeamIssue")}
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("missing_permission"))) {
      return (
        <Banner
          status="warning"
          role="alert"
          title={t("providers.linear.linearCouldNotReadOneOrMoreConfigured")}
          description={connection.authMode === "oauth_app"
            ? t("providers.linear.confirmTheLinearOAuthAppHasTheRead")
            : t("providers.linear.confirmTheOAuthTokenHasTheReadScope")}
        />
      );
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("source_unavailable"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.linear.linearIssuesCouldNotBeReadCompletely")}
          description={t("providers.linear.linearDidNotReturnACompleteIssueOr")}
        />
      );
    }
  }

  const changeSettings = settingsState(changeAssessment, overlappingLinearStates(connection.parameters));
  const accessSettings = settingsState(
    accessAssessment,
    overlappingLinearAccessStates(connection.accessRequestParameters),
  );

  if (changeSettings && accessSettings) {
    if (changeSettings.overlapOnly && accessSettings.overlapOnly) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.linear.approvedWorkflowStatesOverlapOnBothLinearChecks")}
          description={(
            <>
              {t("providers.linear.makeApprovedWorkflowStatesDisjointFromImplementedWorkflow")}{" "}
              <TextLink href={testRecordHref(LINEAR_RULE_ID, "settings")}>{t("providers.common.changeApprovalSettings")}</TextLink>{" "}
              {t("providers.linear.andFromAccessGrantedWorkflowStatesOn")}{" "}
              <TextLink href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")}>{t("providers.common.accessRequestSettings")}</TextLink>{t("providers.common.thenRunAgain")}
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
          ? t("providers.linear.updateLinearChangeAndAccessRequestTestSettings")
          : t("providers.linear.setLinearChangeAndAccessRequestTestSettings")}
        description={(
          <>
            {t("providers.common.bothChecksRecordInsufficientEvidenceUntilAnOperator")}{" "}
            {anyOverlap
              ? t("providers.linear.configuresMissingSettingsAndMakesApprovedWorkflowStates")
              : t("providers.common.setsTheRequiredParameters")}{" "}
            {t("providers.common.on")} <TextLink href={testRecordHref(LINEAR_RULE_ID, "settings")}>{t("providers.common.changeApprovalSettings")}</TextLink>{" "}
            {t("providers.common.and3")}{" "}
            <TextLink href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")}>{t("providers.common.accessRequestSettings")}</TextLink>{t("providers.common.thenRunsAgain")}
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
            ? t("providers.linear.approvedAndImplementedWorkflowStatesOverlap")
            : t("providers.linear.approvedAndImplementedWorkflowStatesOverlappedInThe")}
          description={changeSettings.overlapping.length > 0 ? (
            <>
              {listFormat().format(changeSettings.overlapping)}{" "}
              {t("providers.linear.inBothApprovedAndImplementedWorkflowStatesMake", { count: changeSettings.overlapping.length })}{" "}
              <TextLink href={testRecordHref(LINEAR_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
            </>
          ) : (
            <>
              {t("providers.linear.approvedAndImplementedWorkflowStatesOverlappedDuringThe")}{" "}
              <TextLink href={testRecordHref(LINEAR_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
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
        title={t("providers.linear.setBeforeDecidingIssueApprovals", { v0: labelText })}
        description={emergencyOnly && !changeSettings.hasOverlap ? (
          <>
            {t("providers.common.setBothTheEmergencyChangeLabelAndRetrospective")}{" "}
            <TextLink href={testRecordHref(LINEAR_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
          </>
        ) : (
          <>
            {t("providers.linear.configureTheLinearTeamsIssueLabelsApprovedWorkflow")}{changeSettings.hasOverlap ? t("providers.linear.andMakeApprovedAndImplementedWorkflowStatesDisjoint") : ""} {t("providers.common.on")}{" "}
            <TextLink href={testRecordHref(LINEAR_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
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
            ? t("providers.linear.approvedAndAccessGrantedWorkflowStatesOverlap")
            : t("providers.linear.approvedAndAccessGrantedWorkflowStatesOverlappedIn")}
          description={accessSettings.overlapping.length > 0 ? (
            <>
              {listFormat().format(accessSettings.overlapping)}{" "}
              {t("providers.linear.inBothApprovedAndAccessGrantedWorkflowStates", { count: accessSettings.overlapping.length })}{" "}
              <TextLink href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")}>
                {t("providers.common.theAccessRequestTestAposSSettingsPage")}
              </TextLink>{t("providers.common.thenRunAgain")}
            </>
          ) : (
            <>
              {t("providers.linear.approvedAndAccessGrantedWorkflowStatesOverlappedDuring")}{" "}
              <TextLink href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")}>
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
            {t("providers.linear.configureTheLinearAccessRequestTeamsIssueLabels")}
            {accessSettings.hasOverlap ? t("providers.linear.andMakeApprovedAndAccessGrantedWorkflowStates") : ""} {t("providers.common.on")}{" "}
            <TextLink href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")}>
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
        title={t("providers.linear.linearNeedsAttention")}
        description={connection.healthReason
          ? `${reasonText([connection.healthReason])}. ${t("providers.common.theLatestAttemptDidNotCompleteCleanlyRun2")}`
          : t("providers.common.theLatestAttemptDidNotCompleteCleanlyRun2")}
      />
    );
  }

  return null;
}
