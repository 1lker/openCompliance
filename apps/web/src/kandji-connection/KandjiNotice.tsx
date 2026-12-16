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
  FILEVAULT_RULE_ID,
  type KandjiConnection,
  type KandjiRunFailure,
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

const TOKEN_FILE_SETTING = "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE";

const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

/** Why a run read nothing when the server did not record a more specific health reason. */
const FAILURES: Record<KandjiRunFailure, { title: string; description: ReactNode }> = {
  secret_unreadable: {
    get title() { return connectorText("providers.kandji.theAPITokenFileCouldNotBeRead"); },
    description: (
      <>
        {connectorText("providers.common.nothingWasReadCheckThat")} <SettingCode value={TOKEN_FILE_SETTING} /> {connectorText("providers.kandji.namesAReadableRegularFile64KiBMax")}
      </>
    ),
  },
  token_refused: {
    get title() { return connectorText("providers.kandji.kandjiIruRefusedTheAPIToken"); },
    description: (
      <>
        {connectorText("providers.kandji.nothingWasReadTheBearerAPITokenMay")} <SettingCode value={TOKEN_FILE_SETTING} />{connectorText("providers.common.thenRunAgain")}
      </>
    ),
  },
  unavailable: {
    get title() { return connectorText("providers.kandji.kandjiIruCouldNotBeReached"); },
    get description() { return connectorText("providers.kandji.nothingWasReadConfirmTheTenantAPIOrigin"); },
  },
};

/** Parameter labels matching `apps/api/crates/kandji/src/kandji/rules.rs`. */
export const PARAMETER_NAMES: Record<string, string> = {
  get maxDaysSinceLastCheckin() { return connectorText("providers.common.checkInAgeWindow"); },
  get excludedBlueprintIds() { return connectorText("providers.kandji.excludedBlueprints"); },
};

/**
 * The one notice the page shows, the most pressing first: a refresh or catalog load failure,
 * a disconnected connection, a run failure, a refused permission, a degraded/revoked diagnostic
 * (rate limit, pagination gap, unavailable), then any unset required parameter.
 */
export default function KandjiNotice({ connection, dataFailure }: {
  connection: KandjiConnection;
  dataFailure: DataFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.kandji.kandjiIruDataCouldNotBeRefreshedAnd")}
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
          title={t("providers.kandji.kandjiIruDataAndTheTestsCatalogCould")}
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
          title={t("providers.kandji.kandjiIruDataCouldNotBeRefreshed")}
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
          description={t("providers.kandji.checkLinksAndCatalogResultsForKandjiIru")}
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
        title={t("providers.kandji.kandjiIruIsDisconnected2")}
        description={(
          <>
            {t("providers.kandji.scheduledRunsAreStoppedAndEarlierResultsStay4")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunTheCheckAgain")}
          </>
        )}
      />
    );
  }

  const run = connection.latestRun;
  const diagnostic = connection.healthReason?.trim() || null;

  if (run?.failure) {
    const fallback = FAILURES[run.failure];
    const title = run.failure === "unavailable" && diagnostic ? t("providers.kandji.kandjiIruCouldNotBeRead") : fallback.title;
    const description: ReactNode = diagnostic
      ? run.failure === "secret_unreadable" && !diagnostic.includes(TOKEN_FILE_SETTING)
        ? <>{diagnostic} {t("providers.common.check")} <SettingCode value={TOKEN_FILE_SETTING} /> {t("providers.common.andRunAgain")}</>
        : diagnostic
      : fallback.description;
    return <Banner status="error" role="alert" title={title} description={description} />;
  }

  const missingPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.kandji.kandjiIruDidNotGrant", { v0: missingPermissions.join(", ") })}
        description={
          diagnostic
            ?? t("providers.kandji.theFileVaultCheckRecordsInsufficientEvidenceUntilThe")
        }
      />
    );
  }

  if (diagnostic) {
    return (
      <Banner
        status="warning"
        role="status"
        title={connection.health === "revoked" ? t("providers.kandji.kandjiIruAPITokenWasRefused") : t("providers.kandji.kandjiIruNeedsAttention")}
        description={diagnostic}
      />
    );
  }

  const missingParameters = run?.filevault.missingParameters ?? [];
  const missingNames = missingParameters.map((name) => PARAMETER_NAMES[name] ?? name);
  if (missingNames.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.common.notSet2", { v0: listFormat().format(missingNames) })}
        description={(
          <>
            {t("providers.kandji.managedMacsStayUndecidedAndTheFileVaultCheck")}{" "}
            <TextLink href={testRecordHref(FILEVAULT_RULE_ID, "settings")}>{t("providers.common.filevaultSettings")}</TextLink>.
          </>
        )}
      />
    );
  }

  return null;
}
