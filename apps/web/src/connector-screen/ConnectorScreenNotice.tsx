import { grantLabel } from "./grants";
import { Trans, useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { providerDisplay } from "../connectors/providerDisplay";
import { testRecordHref } from "../test-catalog/route";
import { PageFailure, SettingCode, TightStack } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";
import { views } from "../workspace-nav";
import { translate } from "../i18n/workspaceAdmin";
import type { BaseConnection, ConnectorScreenDefinition } from "./definition";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

/** Every test whose latest run reports a required setting not set, in the page's order, with those settings' keys. */
function missingSettingsTests<C extends BaseConnection>(
  definition: ConnectorScreenDefinition<C>, connection: C,
): { ruleId: string; title: string; missing: readonly string[] }[] {
  const run = connection.latestRun;
  if (!run) return [];
  return definition.tests.flatMap((test) => {
    const missing = definition.runResult(run as NonNullable<C["latestRun"]>, test.ruleId)?.missingParameters ?? [];
    return missing.length > 0 ? [{ ruleId: test.ruleId, title: translate(test.titleKey), missing }] : [];
  });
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
    || missingSettingsTests(definition, connection).length > 0;
}

/**
 * The tests whose unset settings the page's notice names, so their rows need not say them again; empty when the
 * notice says something else. The notice names every test's unset settings at once.
 */
export function missingSettingsNamedFor<C extends BaseConnection>(
  definition: ConnectorScreenDefinition<C>, connection: C, dataFailure: DataFailure | null,
): ReadonlySet<string> {
  return hasNoticeAboveMissingSettings(definition, connection, dataFailure)
    ? new Set()
    : new Set(missingSettingsTests(definition, connection).map(({ ruleId }) => ruleId));
}

/**
 * Whether the page's notice explains why the latest run could not read its source (a refused permission or the
 * server's own diagnostic), so the test rows and regions need not repeat a vaguer reason for it.
 */
export function sourceGapNamed<C extends BaseConnection>(
  definition: ConnectorScreenDefinition<C>, connection: C, dataFailure: DataFailure | null,
): boolean {
  const pressingFailure = dataFailure
    && (dataFailure.connectionRefetchFailed || dataFailure.testsRefetchFailed || dataFailure.testsLoadFailed);
  return !pressingFailure && !connection.disconnected && !connection.latestRun?.failure
    && (definition.access.grants(connection).some((item) => item.granted === false)
      || Boolean(connection.healthReason?.trim()));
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
            components={{ linkTo: <TextLink type="inherit" href={views.connectors.href}>{t("connections.connectorLink")}</TextLink> }} />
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

  const unset = missingSettingsTests(definition, connection);
  if (unset.length > 0) {
    return (
      <MissingSettingsNotice
        tests={unset.map((test) => ({
          ...test,
          missing: test.missing.map((key) => definition.parameterNames[key] ?? key),
        }))}
        advice={unset.length === 1 ? definition.unsetParameterAdvice : undefined}
      />
    );
  }

  const advisory = definition.advisory?.(connection);
  if (advisory) return <Banner status="warning" role="status" title={advisory.title} description={advisory.description} />;

  return null;
}

/** Count settings per test, since even identical names open separate settings pages. */
export function MissingSettingsNotice({ tests, advice }: {
  tests: readonly { ruleId: string; title: string; missing: readonly string[] }[];
  advice?: string;
}) {
  const { t, i18n } = useTranslation("workspace-admin");
  const count = tests.reduce((sum, test) => sum + test.missing.length, 0);
  const list = new Intl.ListFormat(i18n.language, { type: "conjunction" });
  return (
    <Banner
      status="warning"
      role="status"
      title={t("connections.setMissingTests", { count })}
      description={(
        <TightStack as="span">
          {tests.map(({ ruleId, title, missing }) => (
            <Text key={ruleId} type="inherit">
              <Trans ns="workspace-admin" i18nKey="connections.settingOnTest"
                values={{ names: list.format(missing) }}
                components={{ linkTo: <TextLink type="inherit" href={testRecordHref(ruleId, "settings")}>{title}</TextLink> }} />
            </Text>
          ))}
          {advice && <Text type="inherit">{advice}</Text>}
        </TightStack>
      )}
    />
  );
}
