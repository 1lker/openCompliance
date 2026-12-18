import { grantLabel } from "./grants";
import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { providerDisplay } from "../connectors/providerDisplay";
import { testRecordHref } from "../test-catalog/route";
import { PageFailure, SettingCode } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { views } from "../workspace-nav";
import type { BaseConnection, ConnectorScreenDefinition } from "./definition";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

/** The first test whose run reports a required setting not set: the one the notice names. */
function firstMissingSettingsRule<C extends BaseConnection>(definition: ConnectorScreenDefinition<C>, connection: C): string | null {
  const run = connection.latestRun;
  if (!run) return null;
  return definition.tests.find((test) => (
    definition.runResult(run as NonNullable<C["latestRun"]>, test.ruleId)?.missingParameters ?? []
  ).length > 0)?.ruleId ?? null;
}

/** Whether a notice above the missing-settings one (a failure, a disconnection, a refusal) takes the page's notice. */
function hasNoticeAboveMissingSettings<C extends BaseConnection>(
  definition: ConnectorScreenDefinition<C>, connection: C, dataFailure: DataFailure | null,
): boolean {
  return Boolean(
    (dataFailure && (dataFailure.connectionRefetchFailed || dataFailure.testsRefetchFailed || dataFailure.testsLoadFailed))
    || connection.disconnected
    || connection.latestRun?.failure
    || definition.access.grants(connection).some((item) => item.granted === false)
    || connection.healthReason?.trim()
    || (connection.health === "revoked" && definition.revoked),
  );
}

/** Whether something more pressing than the definition's standing caution takes the page's one notice. */
export function hasPressingNotice<C extends BaseConnection>(
  definition: ConnectorScreenDefinition<C>, connection: C, dataFailure: DataFailure | null,
): boolean {
  return hasNoticeAboveMissingSettings(definition, connection, dataFailure)
    || firstMissingSettingsRule(definition, connection) !== null;
}

/**
 * The test whose unset settings the page's notice names, so that test's row need not say them again; `null` when the
 * notice says something else. The notice names one test's settings, so every other test's row still names its own.
 */
export function missingSettingsNamedFor<C extends BaseConnection>(
  definition: ConnectorScreenDefinition<C>, connection: C, dataFailure: DataFailure | null,
): string | null {
  return hasNoticeAboveMissingSettings(definition, connection, dataFailure) ? null : firstMissingSettingsRule(definition, connection);
}

/**
 * The one notice a connection page shows, the most pressing first: a refresh or catalogue load failure, a
 * disconnected connection, a run that read nothing, a revoked credential the connector has its own words for, a
 * refused permission, a degraded or revoked credential the server explained, a required test parameter that is not
 * set, then the connector's own standing caution.
 */
export default function ConnectorScreenNotice<C extends BaseConnection>({ definition, connection, dataFailure }: {
  definition: ConnectorScreenDefinition<C>;
  connection: C;
  dataFailure: DataFailure | null;
}) {
  const { t, i18n } = useTranslation("workspace-admin");
  const listFormat = new Intl.ListFormat(i18n.language, { type: "conjunction" });
  const label = providerDisplay[definition.provider].label;

  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <PageFailure
          kind="refresh"
          title={t("connections.refreshFailed", { label })}
          loadedAt={loadedAt ?? undefined}
          description={loadedAt ? undefined : t("connections.retry")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title={t("connections.refreshTests")}
          loadedAt={dataFailure.testsLoadedAt ?? undefined}
          description={dataFailure.testsLoadedAt ? undefined : t("connections.retry")}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title={t("connections.loadTests")}
          description={t("connections.testHint", { label })}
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
        title={t("connections.disconnected", { label })}
        description={(
          <Trans ns="workspace-admin" i18nKey="connections.reconnectHint" values={{ label }}
            components={{ linkTo: <TextLink href={views.connectors.href}>{t("connections.connectorLink")}</TextLink> }} />
        )}
      />
    );
  }

  const run = connection.latestRun;
  const diagnostic = connection.healthReason?.trim() || null;

  if (run?.failure) {
    const fallback = definition.failures[run.failure];
    const unreadableSecret = run.failure === "secret_unreadable" || run.failure === "key_unreadable";
    const description: ReactNode = diagnostic
      ? unreadableSecret && !diagnostic.includes(definition.secretSetting)
        ? <Trans ns="workspace-admin" i18nKey="connections.secretRetry" values={{ diagnostic }}
            components={{ setting: <SettingCode value={definition.secretSetting} /> }} />
        : diagnostic
      : fallback?.description ?? t("connections.nothing");
    return (
      <Banner
        status="error"
        role="alert"
        title={fallback?.title ?? t("connections.readFailed", { label })}
        description={description}
      />
    );
  }

  if (!diagnostic && connection.health === "revoked" && definition.revoked) {
    return <Banner status="error" role="alert" title={definition.revoked.title} description={definition.revoked.description} />;
  }

  const refused = definition.access.grants(connection).filter((item) => item.granted === false).map((item) => grantLabel(item.permission));
  if (refused.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("connections.denied", { label, permissions: listFormat.format(refused) })}
        description={diagnostic ?? definition.access.refusedAdvice}
      />
    );
  }

  if (diagnostic) {
    return (
      <Banner
        status="warning"
        role="status"
        title={connection.health === "revoked" ? t("connections.refused", { label }) : t("connections.attention", { label })}
        description={diagnostic}
      />
    );
  }

  if (run) {
    for (const test of definition.tests) {
      const missing = definition.runResult(run as NonNullable<C["latestRun"]>, test.ruleId)?.missingParameters ?? [];
      if (missing.length === 0) continue;
      const names = missing.map((name) => definition.parameterNames[name] ?? name);
      return (
        <Banner
          status="warning"
          role="status"
          title={t("connections.missingSettings", { names: listFormat.format(names) })}
          description={(
            <Trans ns="workspace-admin" i18nKey="connections.setMissing" count={names.length}
              values={{ advice: definition.unsetParameterAdvice }}
              components={{ linkTo: <TextLink href={testRecordHref(test.ruleId, "settings")}>
                {t("connections.settingsLink")}
              </TextLink> }} />
          )}
        />
      );
    }
  }

  const advisory = definition.advisory?.(connection);
  if (advisory) return <Banner status="warning" role="status" title={advisory.title} description={advisory.description} />;

  return null;
}
