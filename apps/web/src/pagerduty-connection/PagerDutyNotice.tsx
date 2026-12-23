import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { PageFailure, SettingCode } from "../ui/layout";
import type { PagerdutyAuthMode, PagerdutyConnection, PagerdutyRunFailure } from "./transport";
import { sourceNotRead } from "../connectors/connectionState";

export type RefreshFailure = {
  loadedAt: string | null;
  retry: () => void;
};

const API_KEY_FILE_SETTING = "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE";
const OAUTH_SECRET_FILE_SETTING = "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE";
const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

function secretSettingFor(authMode: PagerdutyAuthMode | null): string {
  return authMode === "oauth_app" ? OAUTH_SECRET_FILE_SETTING : API_KEY_FILE_SETTING;
}

function failureNotice(
  failure: PagerdutyRunFailure,
  authMode: PagerdutyAuthMode | null,
): { status: "error" | "warning"; title: string; description: ReactNode } {
  const setting = secretSettingFor(authMode);
  switch (failure) {
    case "secret_unreadable":
      return {
        status: "error",
        title: connectorText("providers.pagerduty.thePagerDutyCredentialFileCouldNotBeRead"),
        description: (
          <>
            {connectorText("providers.pagerduty.nothingWasReadFromPagerDutyCheckThat")} <SettingCode value={setting} /> {connectorText("providers.pagerduty.namesAReadableServerSecretFileHoldingThe")} {authMode === "oauth_app" ? connectorText("providers.pagerduty.oauthClientSecret") : connectorText("providers.pagerduty.readOnlyAPIKey")}{connectorText("providers.common.thenRunAgain")}
          </>
        ),
      };
    case "token_refused":
      return {
        status: "error",
        title: connectorText("providers.pagerduty.pagerdutyRefusedTheCredentials"),
        description: (
          <>
            {connectorText("providers.pagerduty.nothingWasReadFromPagerDutyTheCredentialMay")} <SettingCode value={setting} /> {connectorText("providers.common.andRunAgain")}
          </>
        ),
      };
    case "rate_limited":
      return {
        status: "warning",
        title: connectorText("providers.pagerduty.pagerdutyRateLimitedTokenIssuance"),
        description: connectorText("providers.pagerduty.nothingWasReadBecausePagerDutyThrottledRequestsBeyond"),
      };
    case "token_unavailable":
      return {
        status: "warning",
        title: connectorText("providers.pagerduty.pagerdutyCouldNotBeReached"),
        description: connectorText("providers.pagerduty.nothingWasReadFromPagerDutyCheckNetworkReachability"),
      };
  }
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh failure, disconnected state, credential/token failure, revoked credentials, missing scopes,
 * rate-limit/pagination/availability gaps, plan-gated features ("not on this plan"), or degraded health.
 */
export default function PagerDutyNotice({ connection, refreshFailure }: {
  connection: PagerdutyConnection;
  refreshFailure: RefreshFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.pagerduty.pagerdutyDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt ?? undefined}
        description={refreshFailure.loadedAt ? undefined : t("providers.common.tryAgain")}
        onRetry={refreshFailure.retry}
      />
    );
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={t("providers.pagerduty.pagerdutyIsDisconnected2")}
        description={t("providers.pagerduty.scheduledAndManualRunsAreStoppedEveryEarlier2")}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = failureNotice(run.failure, connection.authMode);
    return (
      <Banner
        status={notice.status}
        role={notice.status === "error" ? "alert" : "status"}
        title={notice.title}
        description={notice.description}
      />
    );
  }

  if (connection.health === "revoked") {
    const setting = secretSettingFor(connection.authMode);
    return (
      <Banner
        status="error"
        role="alert"
        title={t("providers.pagerduty.pagerdutyCredentialsWereRefused")}
        description={(
          <>
            {t("providers.pagerduty.replaceTheCredentialIn")} <SettingCode value={setting} /> {t("providers.common.onTheServerThenRunAgain")}
          </>
        )}
      />
    );
  }

  const missingScopes = connection.scopes
    .filter((scope) => scope.state === "missing")
    .map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={t("providers.pagerduty.pagerdutyRefusedAReadScope")}
        description={t("providers.pagerduty.grantReadOnlyNoWriteScopeIsNeeded", { v0: listFormat().format(missingScopes) })}
      />
    );
  }

  if (run) {
    const allReasons = new Set([
      ...run.serviceCoverage.coverageReasons,
      ...run.incidentTimings.coverageReasons,
      ...run.postIncidentReviews.coverageReasons,
      ...run.auditTrail.coverageReasons,
    ]);

    if (allReasons.has("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.pagerduty.pagerdutyRateLimitedTheLatestRun")}
          description={t("providers.pagerduty.oneOrMorePagerDutyListingsStoppedAfterHitting")}
        />
      );
    }

    if (allReasons.has("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.pagerduty.aPagerDutyListingEndedBeforeAllPagesWere")}
          description={t("providers.pagerduty.incompletePaginationRecordedInsufficientEvidenceRatherThanPassing")}
        />
      );
    }

    if (sourceNotRead([...allReasons])) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.pagerduty.pagerdutyCouldNotBeReadCompletely")}
          description={t("providers.pagerduty.oneOrMorePagerDutyEndpointsReturnedAnError")}
        />
      );
    }

    const planGatedFeatures: string[] = [];
    if (run.postIncidentReviews.planGated) planGatedFeatures.push(t("providers.pagerduty.postIncidentReviews"));
    if (run.auditTrail.planGated) planGatedFeatures.push(t("providers.pagerduty.auditTrail2"));
    if (planGatedFeatures.length > 0) {
      const joined = listFormat().format(planGatedFeatures);
      const count = planGatedFeatures.length;
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.pagerduty.notOnThisPlan2", { features: joined, count })}
          description={t("providers.pagerduty.notOnThisPagerDutyPlanSoInsufficientEvidence", { features: joined, count })}
        />
      );
    }
  }

  if (connection.health === "degraded") {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.pagerduty.pagerdutyNeedsAttention")}
        description={t("providers.pagerduty.theLatestAttemptDidNotCompleteCleanlyRun2")}
      />
    );
  }

  return null;
}
