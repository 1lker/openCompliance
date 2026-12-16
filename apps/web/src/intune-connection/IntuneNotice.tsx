import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import { Fragment, type ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { MachineText, PageFailure, SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  ANTIMALWARE_POLICY_RULE_ID,
  DEFENDER_PROTECTION_RULE_ID,
  DEFENDER_TAMPER_RULE_ID,
  DISK_ENCRYPTION_RULE_ID,
  parameterLabel,
  type DataFailure,
} from "./intuneMeta";
import type { IntuneConnection, IntuneCredentialSource, IntuneRunFailure } from "./transport";
import { TextLink } from "../ui/layout/TextLink";

const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

function failureNotice(
  failure: IntuneRunFailure,
  credentialSource: IntuneCredentialSource | null,
): { title: string; description: ReactNode } {
  switch (failure) {
    case "unreadable":
      return {
        title: connectorText("providers.intune.theMicrosoftIntuneCredentialFileCouldNotBe"),
        description: credentialSource === "client_secret" ? (
          <>
            {connectorText("providers.intune.nothingWasReadFromMicrosoftGraphCheckThat")}{" "}
            <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE" /> {connectorText("providers.intune.namesAReadableFileHoldingTheAppSecret")}
          </>
        ) : credentialSource === "client_certificate" ? (
          <>
            {connectorText("providers.intune.nothingWasReadFromMicrosoftGraphCheckThat")}{" "}
            <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE" /> {connectorText("providers.intune.namesAReadablePEMFileThenRunAgain")}
          </>
        ) : (
          <>
            {connectorText("providers.intune.nothingWasReadFromMicrosoftGraphCheckThat")}{" "}
            <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE" /> {connectorText("providers.common.or")}{" "}
            <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE" /> {connectorText("providers.intune.namesAReadableCredentialFileThenRunAgain")}
          </>
        ),
      };
    case "not_rsa_key":
      return {
        title: connectorText("providers.common.theCertificateSPrivateKeyIsNotAn"),
        description: (
          <>
            {connectorText("providers.intune.nothingWasReadFromMicrosoftGraphMicrosoftApos")} <SettingCode value="OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE" /> {connectorText("providers.common.withAnRSACertificateAndKeyThenRun")}
          </>
        ),
      };
    case "refused":
      return {
        title: connectorText("providers.intune.microsoftEntraIDRefusedTheIntuneAppCredential"),
        description: connectorText("providers.intune.nothingWasReadFromMicrosoftGraphTheClient"),
      };
    case "unavailable":
      return {
        title: connectorText("providers.intune.microsoftGraphCouldNotBeReached"),
        description: connectorText("providers.intune.nothingWasReadFromMicrosoftGraphRunAgain"),
      };
  }
}

function joinNodes(nodes: readonly ReactNode[]): ReactNode {
  return nodes.map((node, index) => (
    <Fragment key={index}>
      {index > 0 && (index === nodes.length - 1 ? (nodes.length > 2 ? connectorText("providers.common.and") : connectorText("providers.common.and2")) : ", ")}
      {node}
    </Fragment>
  ));
}

/**
 * The single prioritized notice shown above the connection facts strip:
 * refresh/catalog failures, disconnected state, run authentication failure, missing permissions,
 * missing operator parameters, missing compliance policy IDs, or partial read.
 */
export default function IntuneNotice({ connection, dataFailure }: {
  connection: IntuneConnection;
  dataFailure: DataFailure | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("providers.intune.microsoftIntuneDataCouldNotBeRefreshedAnd")}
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
          title={t("providers.intune.microsoftIntuneDataAndTheTestsCatalogCould")}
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
          title={t("providers.intune.microsoftIntuneDataCouldNotBeRefreshed")}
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
          description={t("providers.intune.checkLinksAndCatalogStatusForMicrosoftIntune")}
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
        title={t("providers.intune.microsoftIntuneIsDisconnected2")}
        description={(
          <>
            {t("providers.intune.scheduledRunsAreStoppedAndEarlierResultsStay2")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunChecksAgain")}
          </>
        )}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = failureNotice(run.failure, connection.credentialSource);
    return <Banner status="error" role="alert" title={notice.title} description={notice.description} />;
  }

  const missingPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.common.microsoftGraphRefused", { v0: listFormat().format(missingPermissions) })}
        description={t("providers.intune.microsoftReturnsTheSameRefusalForAMissing")}
      />
    );
  }

  if (run) {
    const missingByRule = [
      {
        ruleId: DISK_ENCRYPTION_RULE_ID,
        label: t("providers.intune.diskEncryptionSettings"),
        params: run.diskEncryption.missingParameters,
      },
      {
        ruleId: ANTIMALWARE_POLICY_RULE_ID,
        label: t("providers.intune.antiMalwarePolicySettings"),
        params: run.antimalwarePolicy.missingParameters,
      },
      {
        ruleId: DEFENDER_PROTECTION_RULE_ID,
        label: t("providers.intune.defenderProtectionStateSettings"),
        params: run.defenderProtectionState.missingParameters,
      },
      ...(run.defenderTamperProtection ? [{
        ruleId: DEFENDER_TAMPER_RULE_ID,
        label: t("providers.intune.defenderTamperProtectionSettings"),
        params: run.defenderTamperProtection.missingParameters,
      }] : []),
    ].filter((item) => item.params.length > 0);

    if (missingByRule.length > 0) {
      const uniqueNames = [...new Set(missingByRule.flatMap((item) => item.params.map(parameterLabel)))];
      const links = missingByRule.map((item) => (
        <TextLink key={item.ruleId} href={testRecordHref(item.ruleId, "settings")}>{item.label}</TextLink>
      ));
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.common.notSet2", { v0: listFormat().format(uniqueNames) })}
          description={(
            <>
              {t("providers.intune.devicesStayUndecidedAndAffectedChecksStayInsufficient")} {joinNodes(links)}.
            </>
          )}
        />
      );
    }

    const { missingPolicyIds } = run.antimalwarePolicy;
    if (missingPolicyIds.length > 0) {
      const policyCodes = missingPolicyIds.map((id) => (
        <MachineText key={id} as="span"><BreakAtSeparators value={id} /></MachineText>
      ));
      return (
        <Banner
          status="warning"
          role="status"
          title={missingPolicyIds.length === 1
            ? t("providers.intune.aSelectedAntiMalwareCompliancePolicyWasNot")
            : t("providers.intune.selectedAntiMalwareCompliancePoliciesWereNotFound")}
          description={(
            <>
              {t("providers.intune.microsoftGraphDidNotReturn")} {joinNodes(policyCodes)}{t("providers.intune.updateTheSelectionIn")}{" "}
              <TextLink href={testRecordHref(ANTIMALWARE_POLICY_RULE_ID, "settings")}>{t("providers.intune.antiMalwarePolicySettings")}</TextLink>.
            </>
          )}
        />
      );
    }

    if (!run.complete) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.intune.theLatestRunDidNotReadMicrosoftIntune")}
          description={t("providers.intune.oneOrMoreMicrosoftGraphListingsStoppedEarly")}
        />
      );
    }
  }

  return null;
}
