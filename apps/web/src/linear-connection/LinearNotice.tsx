import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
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
import { sourceNotRead } from "../connectors/connectionState";
import { SettingsNoticeBody, type AffectedTest } from "../connectors/SettingsNoticeBody";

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

function isEmergencyOnly({ missingParameters, hasOverlap }: CheckSettingsState): boolean {
  return !hasOverlap && missingParameters.length > 0
    && missingParameters.every((name) => name === "emergency_label" || name === "retrospective_approval_days");
}

/** What one or both tests' settings need; the links under it lead to the settings themselves. */
function settingsTitle(change: CheckSettingsState | null, accessRequests: CheckSettingsState | null): string {
  if (change && accessRequests) {
    if (change.overlapOnly && accessRequests.overlapOnly) return connectorText("providers.linear.approvedWorkflowStatesOverlapOnBothLinearChecks");
    return change.hasOverlap || accessRequests.hasOverlap || change.overlapOnly || accessRequests.overlapOnly
      ? connectorText("providers.linear.updateLinearChangeAndAccessRequestTestSettings")
      : connectorText("providers.linear.setLinearChangeAndAccessRequestTestSettings");
  }
  if (change) {
    if (change.overlapOnly) {
      return change.overlapping.length > 0
        ? connectorText("providers.linear.approvedAndImplementedWorkflowStatesOverlap")
        : connectorText("providers.linear.approvedAndImplementedWorkflowStatesOverlappedInThe");
    }
    return connectorText("providers.linear.setBeforeDecidingIssueApprovals", {
      v0: change.missingParameters.length > 0
        ? missingParameterNames(change.missingParameters, PARAMETER_LABELS)
        : connectorText("providers.common.testSettings3"),
    });
  }
  if (!accessRequests) return "";
  if (accessRequests.overlapOnly) {
    return accessRequests.overlapping.length > 0
      ? connectorText("providers.linear.approvedAndAccessGrantedWorkflowStatesOverlap")
      : connectorText("providers.linear.approvedAndAccessGrantedWorkflowStatesOverlappedIn");
  }
  return connectorText("providers.common.setBeforeDecidingAccessRequestApprovals", {
    v0: accessRequests.missingParameters.length > 0
      ? missingParameterNames(accessRequests.missingParameters, ACCESS_PARAMETER_LABELS)
      : connectorText("providers.common.accessRequestTestSettings"),
  });
}

function accessAdvice(authMode: LinearAuthMode | null, scopes: readonly string[]): string {
  const v0 = listFormat().format(scopes);
  return authMode === "oauth_app"
    ? connectorText("providers.linear.confirmTheLinearOAuthAppHasTheRead", { v0 })
    : connectorText("providers.linear.confirmTheOAuthTokenHasTheReadScope", { v0 });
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
  const shownFirst: readonly CoverageReason[] = ["rate_limit", "pagination_gap", "missing_permission", "source_unavailable", "credential_refused"];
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

  // The page's opening sentence says that nothing is read any more.
  if (connection.disconnected) return null;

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
        description={accessAdvice(connection.authMode, missingScopes)}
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
          description={t("providers.common.notEverythingWasReadRunAgainLater")}
        />
      );
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("pagination_gap"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.linear.theLinearIssueListingEndedEarly")}
          description={t("providers.common.notEverythingWasReadRunAgain")}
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
          description={accessAdvice(connection.authMode, ["read"])}
        />
      );
    }
    if (incompleteAssessments.some((item) => sourceNotRead(item.coverageReasons))) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.linear.linearIssuesCouldNotBeReadCompletely")}
          description={t("providers.common.notEverythingWasReadRunAgain")}
        />
      );
    }
  }

  const changeSettings = settingsState(changeAssessment, overlappingLinearStates(connection.parameters));
  const accessSettings = settingsState(
    accessAssessment,
    overlappingLinearAccessStates(connection.accessRequestParameters),
  );
  if (changeSettings || accessSettings) {
    const tests: AffectedTest[] = [];
    if (changeSettings) {
      tests.push({
        ruleId: LINEAR_RULE_ID,
        title: t("providers.linear.linearChangeApprovals"),
        missing: changeSettings.missingParameters,
        overlapping: changeSettings.overlapping,
      });
    }
    if (accessSettings) {
      tests.push({
        ruleId: LINEAR_ACCESS_RULE_ID,
        title: t("providers.linear.linearAccessRequestApprovals"),
        missing: accessSettings.missingParameters,
        overlapping: accessSettings.overlapping,
      });
    }
    return (
      <Banner
        status="warning"
        role="status"
        title={settingsTitle(changeSettings, accessSettings)}
        description={(
          <SettingsNoticeBody tests={tests}>
            {!accessSettings && changeSettings && isEmergencyOnly(changeSettings)
              ? t("providers.common.setBothTheEmergencyChangeLabelAndRetrospective")
              : null}
          </SettingsNoticeBody>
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
        description={t("providers.common.theLatestAttemptDidNotCompleteCleanlyRun2")}
      />
    );
  }

  return null;
}
