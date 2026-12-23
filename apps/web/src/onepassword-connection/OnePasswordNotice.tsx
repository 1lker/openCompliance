import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { PageFailure, SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  ONEPASSWORD_MFA_RULE_ID,
  ONEPASSWORD_RULE_ID,
  type OnepasswordConnection,
  type OnepasswordFailure,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { sourceNotRead } from "../connectors/connectionState";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const SECRET_FILE_SETTING = "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE";
const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

export const PARAMETER_LABELS: Record<string, string> = {
  get leaverGraceDays() { return connectorText("providers.onepassword.leaverGracePeriod"); },
  get approvedUnmatchedAccounts() { return connectorText("providers.onepassword.approvedUnmatchedAccounts"); },
  get ssoEnforced() { return connectorText("providers.onepassword.unlockWithSSOEnforced"); },
};

const FAILURES: Record<OnepasswordFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  secret_unreadable: {
    status: "error",
    get title() { return connectorText("providers.onepassword.the1PasswordClientSecretFileCouldNotBe"); },
    description: (
      <>
        {connectorText("providers.onepassword.nothingWasReadFrom1PasswordCheckThat")} <SettingCode value={SECRET_FILE_SETTING} /> {connectorText("providers.onepassword.namesAReadableFileOnTheServerHolding2")}
      </>
    ),
  },
  token_refused: {
    status: "error",
    get title() { return connectorText("providers.onepassword.1passwordRefusedTheOAuthClientCredentials"); },
    description: (
      <>
        {connectorText("providers.onepassword.nothingWasReadFrom1PasswordTheOAuthClient")} <SettingCode value={SECRET_FILE_SETTING} /> {connectorText("providers.common.andRunAgain")}
      </>
    ),
  },
  rate_limited: {
    status: "warning",
    get title() { return connectorText("providers.onepassword.1passwordRateLimitedTheLatestRun"); },
    get description() { return connectorText("providers.onepassword.nothingWasReadBecause1PasswordTemporarilyLimitedSign"); },
  },
  token_unavailable: {
    status: "warning",
    get title() { return connectorText("providers.onepassword.1passwordCouldNotBeReached"); },
    get description() { return connectorText("providers.onepassword.nothingWasReadFrom1PasswordCheckThatThis"); },
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat().format(names.map((name) => PARAMETER_LABELS[name] ?? name));
}

/** Whether the latest run read 1Password cleanly, but the workspace lacked a complete HR people roster. */
export function isMissingOrIncompleteRoster(connection: OnepasswordConnection): boolean {
  const run = connection.latestRun;
  if (!run || run.failure !== null) return false;
  return (
    connection.health === "verified"
    && !run.assessment.scimUnsupported
    && run.assessment.coverage !== "complete"
    && (!run.assessment.rosterSource || !run.assessment.rosterComplete)
  );
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, revoked credentials,
 * SCIM unsupported, refused scope, pagination or throttling gaps, missing/incomplete HR people
 * roster, incomplete 1Password listing, missing leaver grace period, or degraded health.
 */
export default function OnePasswordNotice({ connection, dataFailure }: {
  connection: OnepasswordConnection;
  dataFailure: DataFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.onepassword.1passwordDataCouldNotBeRefreshedAndThe")}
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
          title={t("providers.onepassword.1passwordDataAndTheTestsCatalogCouldNot")}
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
          title={t("providers.onepassword.1passwordDataCouldNotBeRefreshed")}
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
          description={t("providers.onepassword.1passwordConnectionDetailsAreShownBelowButTest")}
          onRetry={dataFailure.retry}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title={t("providers.onepassword.1passwordIsDisconnected2")}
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

  if (connection.health === "revoked") {
    return (
      <Banner
        status="error"
        role="alert"
        title={t("providers.onepassword.1passwordCredentialsWereRefused")}
        description={(
          <>
            {t("providers.onepassword.replaceTheOAuthClientSecretIn")} <SettingCode value={SECRET_FILE_SETTING} /> {t("providers.common.onTheServerThenRunAgain")}
          </>
        )}
      />
    );
  }

  const assessment = run?.assessment;
  if (assessment?.scimUnsupported) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={t("providers.onepassword.automatedAccountProvisioningSCIMIsActiveOnThis")}
        description={t("providers.onepassword.1passwordCannotListAccountsWhenAutomatedProvisioningFrom")}
      />
    );
  }

  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={t("providers.onepassword.1passwordRefusedARequiredReadScope")}
        description={t("providers.onepassword.grantToThe1PasswordOAuthAppNoWrite", { v0: listFormat().format(missingScopes) })}
      />
    );
  }

  if (assessment && assessment.coverage !== "complete") {
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.onepassword.1passwordRateLimitedTheLatestRun")}
          description={t("providers.onepassword.theRunStoppedBeforeEveryUserAndAudit")}
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.onepassword.the1PasswordListingEndedEarly")}
          description={t("providers.onepassword.notEveryPageOf1PasswordAccountsOrAudit")}
        />
      );
    }
    if (isMissingOrIncompleteRoster(connection)) {
      if (!assessment.rosterSource) {
        return (
          <Banner
            status="warning"
            role="status"
            title={t("providers.onepassword.noHRPeopleRosterIsRecordedYet")}
            description={(
              <>
                {t("providers.onepassword.1passwordComparesVaultAccountsAgainstTheWorkspaceApos")}{" "}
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
          title={t("providers.onepassword.theLatestHRPeopleRosterFromIsIncomplete", { v0: assessment.rosterSource })}
          description={(
            <>
              {t("providers.onepassword.workforceEnrollmentAndLeaverSuspensionStayUndecidedUntil")} <TextLink href={views.connectors.href}>{t("providers.common.connectors")}</TextLink> {t("providers.common.andRunAgainOnceTheRosterCompletes")}
            </>
          )}
        />
      );
    }
    if (sourceNotRead(assessment.coverageReasons)) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.onepassword.1passwordDataCouldNotBeReadCompletely")}
          description={t("providers.onepassword.1passwordDidNotReturnACompleteUserListing")}
        />
      );
    }
  }

  if (assessment && assessment.missingParameters.length > 0) {
    const missing = missingParameterNames(assessment.missingParameters);
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.onepassword.setBeforeDecidingWorkforceEnrollmentAndLeavers", { v0: missing })}
        description={(
          <>
            {t("providers.onepassword.configure")} {missing} {t("providers.common.on")}{" "}
            <TextLink href={testRecordHref(ONEPASSWORD_RULE_ID, "settings")}>{t("providers.common.theTestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
          </>
        )}
      />
    );
  }

  const mfaAssessment = run?.mfaAssessment;
  if (mfaAssessment && mfaAssessment.missingParameters.length > 0) {
    const missing = missingParameterNames(mfaAssessment.missingParameters);
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.onepassword.setBeforeDecidingMFADisableEvents", { v0: missing })}
        description={(
          <>
            {t("providers.onepassword.confirmWhetherThisAccountEnforcesUnlockWithSSO")}{" "}
            <TextLink href={testRecordHref(ONEPASSWORD_MFA_RULE_ID, "settings")}>{t("providers.onepassword.theMFATestAposSSettingsPage")}</TextLink>{t("providers.common.thenRunAgain")}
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
        title={t("providers.onepassword.1passwordNeedsAttention")}
        description={t("providers.common.theLatestAttemptDidNotCompleteCleanlyRun2")}
      />
    );
  }

  return null;
}
