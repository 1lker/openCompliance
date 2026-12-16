import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { PageFailure, SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  ANTIMALWARE_RULE_ID,
  FILEVAULT_RULE_ID,
  type JamfProConnection,
  type JamfProRun,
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

const SECRET_FILE_SETTING = "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE";

const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

/** Why a run read nothing when the server did not record a more specific health reason. */
const FAILURES: Record<NonNullable<JamfProRun["failure"]>, { title: string; description: ReactNode }> = {
  secret_unreadable: {
    get title() { return connectorText("providers.jamfPro.theClientSecretCouldNotBeRead"); },
    description: (
      <>
        {connectorText("providers.common.nothingWasReadCheckThat")} <SettingCode value={SECRET_FILE_SETTING} /> {connectorText("providers.jamfPro.namesAReadableFileThatHoldsTheAPI")}
      </>
    ),
  },
  credentials_refused: {
    get title() { return connectorText("providers.jamfPro.jamfProRefusedTheAPIClientCredentials"); },
    description: (
      <>
        {connectorText("providers.jamfPro.nothingWasReadTheAPIClientMayHave")} <SettingCode value={SECRET_FILE_SETTING} />{connectorText("providers.common.thenRunAgain")}
      </>
    ),
  },
  unavailable: {
    get title() { return connectorText("providers.jamfPro.jamfProCouldNotBeReached"); },
    get description() { return connectorText("providers.jamfPro.nothingWasReadConfirmTheServerURLIs"); },
  },
};

/** The research names of the checks' parameters, as each test Settings page titles them. */
export const PARAMETER_NAMES: Record<string, string> = {
  get maxDaysSinceInventoryReport() { return connectorText("providers.jamfPro.inventoryReportAgeWindow"); },
  get approvedAntimalwareApplications() { return connectorText("providers.jamfPro.approvedAntiMalwareApplications"); },
  get excludedComputerGroupIds() { return connectorText("providers.jamfPro.excludedComputerGroups"); },
};

function missingParametersDescription(filevaultMissing: readonly string[], antimalwareMissing: readonly string[]): ReactNode {
  const needsFilevault = filevaultMissing.length > 0;
  const needsAntimalware = antimalwareMissing.length > 0;
  if (needsFilevault && needsAntimalware) {
    return (
      <>
        {connectorText("providers.jamfPro.computersStayUndecidedAndBothChecksRecordInsufficient")} <TextLink href={testHref(FILEVAULT_RULE_ID)}>{connectorText("providers.common.filevaultSettings")}</TextLink> {connectorText("providers.common.and3")}{" "}
        <TextLink href={testHref(ANTIMALWARE_RULE_ID)}>{connectorText("providers.jamfPro.antiMalwareSettings")}</TextLink>.
      </>
    );
  }
  if (needsFilevault) {
    return (
      <>
        {connectorText("providers.jamfPro.computersStayUndecidedAndTheFileVaultCheckRecords")} <TextLink href={testHref(FILEVAULT_RULE_ID)}>{connectorText("providers.jamfPro.theFileVaultTestAposSSettingsPage")}</TextLink>.
      </>
    );
  }
  return (
    <>
      {connectorText("providers.jamfPro.computersStayUndecidedAndTheAntiMalwareCheck")} <TextLink href={testHref(ANTIMALWARE_RULE_ID)}>{connectorText("providers.jamfPro.theAntiMalwareTestAposSSettingsPage")}</TextLink>.
    </>
  );
}

/**
 * The one notice the page shows, the most pressing first: a refresh or catalog load that failed,
 * a disconnected connection, a run failure (always surfacing non-null `healthReason` so Jamf Pro
 * < 11.30.0 diagnostics are never masked), a refused privilege, a degraded/revoked health reason,
 * then any unset required parameter.
 */
export default function JamfProNotice({ connection, dataFailure }: {
  connection: JamfProConnection;
  dataFailure: DataFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.jamfPro.jamfProDataCouldNotBeRefreshedAnd")}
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
          title={t("providers.jamfPro.jamfProDataAndTheTestsCatalogCould")}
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
          title={t("providers.jamfPro.jamfProDataCouldNotBeRefreshed")}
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
          description={t("providers.jamfPro.checkLinksAndCatalogResultsForJamfPro")}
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
        title={t("providers.jamfPro.jamfProIsDisconnected2")}
        description={(
          <>
            {t("providers.jamfPro.scheduledRunsAreStoppedAndEarlierResultsStay3")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunTheChecksAgain")}
          </>
        )}
      />
    );
  }

  const run = connection.latestRun;
  const diagnostic = connection.healthReason?.trim() || null;

  if (run?.failure) {
    const fallback = FAILURES[run.failure];
    const title = run.failure === "unavailable" && diagnostic ? t("providers.jamfPro.jamfProCouldNotBeRead") : fallback.title;
    const description: ReactNode = diagnostic
      ? run.failure === "secret_unreadable" && !diagnostic.includes(SECRET_FILE_SETTING)
        ? <>{diagnostic} {t("providers.common.check")} <SettingCode value={SECRET_FILE_SETTING} /> {t("providers.common.andRunAgain")}</>
        : diagnostic
      : fallback.description;
    return <Banner status="error" role="alert" title={title} description={description} />;
  }

  const missingPrivileges = connection.privileges
    .filter((item) => item.granted === false)
    .map((item) => item.privilege);
  if (missingPrivileges.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.jamfPro.jamfProDidNotGrant", { v0: missingPrivileges.join(", ") })}
        description={
          diagnostic
            ?? t("providers.jamfPro.bothChecksRecordInsufficientEvidenceUntilAJamf")
        }
      />
    );
  }

  if (diagnostic) {
    return (
      <Banner
        status="warning"
        role="status"
        title={connection.health === "revoked" ? t("providers.jamfPro.jamfProCredentialsWereRefused") : t("providers.jamfPro.jamfProNeedsAttention")}
        description={diagnostic}
      />
    );
  }

  const filevaultMissing = run?.filevault.missingParameters ?? [];
  const antimalwareMissing = run?.antimalware.missingParameters ?? [];
  const missingNames = [...new Set([...filevaultMissing, ...antimalwareMissing])]
    .map((name) => PARAMETER_NAMES[name] ?? name);
  if (missingNames.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.common.notSet2", { v0: listFormat().format(missingNames) })}
        description={missingParametersDescription(filevaultMissing, antimalwareMissing)}
      />
    );
  }

  return null;
}
