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

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

/**
 * The one notice a connection page shows, the most pressing first: a refresh or catalogue load failure, a
 * disconnected connection, a run that read nothing, a refused permission, a degraded or revoked credential, then a
 * required test parameter that is not set.
 */
export default function ConnectorScreenNotice<C extends BaseConnection>({ definition, connection, dataFailure }: {
  definition: ConnectorScreenDefinition<C>;
  connection: C;
  dataFailure: DataFailure | null;
}) {
  const label = providerDisplay[definition.provider].label;

  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <PageFailure
          kind="refresh"
          title={`${label} data could not be refreshed`}
          loadedAt={loadedAt ?? undefined}
          description={loadedAt ? undefined : "Try again."}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <PageFailure
          kind="refresh"
          title="The tests catalog could not be refreshed"
          loadedAt={dataFailure.testsLoadedAt ?? undefined}
          description={dataFailure.testsLoadedAt ? undefined : "Try again."}
          onRetry={dataFailure.retry}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <PageFailure
          kind="load"
          title="The tests catalog could not be loaded"
          description={`Check links and catalog results for ${label} tests could not be loaded. Try again.`}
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
        title={`${label} is disconnected`}
        description={(
          <>
            Scheduled runs are stopped and earlier results stay. Reconnect {label} here or on{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> to run its tests again.
          </>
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
        ? <>{diagnostic} Check <SettingCode value={definition.secretSetting} /> and run again.</>
        : diagnostic
      : fallback?.description ?? "Nothing was read. Run again.";
    return (
      <Banner
        status="error"
        role="alert"
        title={fallback?.title ?? `${label} could not be read`}
        description={description}
      />
    );
  }

  const refused = definition.access.grants(connection).filter((item) => item.granted === false).map((item) => item.permission);
  if (refused.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`${label} did not grant ${listFormat.format(refused)}`}
        description={diagnostic ?? definition.access.refusedAdvice}
      />
    );
  }

  if (diagnostic) {
    return (
      <Banner
        status="warning"
        role="status"
        title={connection.health === "revoked" ? `${label} refused the credential` : `${label} needs attention`}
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
          title={`${listFormat.format(names)} not set`}
          description={(
            <>
              {definition.unsetParameterAdvice} Set {names.length === 1 ? "it" : "them"} in the{" "}
              <TextLink href={testRecordHref(test.ruleId, "settings")}>test's settings</TextLink>.
            </>
          )}
        />
      );
    }
  }

  return null;
}
