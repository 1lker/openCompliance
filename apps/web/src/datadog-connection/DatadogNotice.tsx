import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import {
  DATADOG_RULE_ID,
  type DatadogConnection,
  type DatadogRunFailure,
} from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const API_KEY_FILE_SETTING = "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE";
const APP_KEY_FILE_SETTING = "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

const REQUIRED_RETENTION_LABEL = "Required log retention period";

export const PARAMETER_LABELS: Record<string, string> = {
  minLogRetentionDays: REQUIRED_RETENTION_LABEL,
  min_log_retention_days: REQUIRED_RETENTION_LABEL,
};

const FAILURES: Record<DatadogRunFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  secret_unreadable: {
    status: "error",
    title: "A Datadog key file could not be read",
    description: (
      <>
        Nothing was read from Datadog. Check that <SettingCode value={API_KEY_FILE_SETTING} /> and{" "}
        <SettingCode value={APP_KEY_FILE_SETTING} /> name readable files on the server holding your API and application
        keys, then run again.
      </>
    ),
  },
  credentials_refused: {
    status: "error",
    title: "Datadog refused the API or application key",
    description: (
      <>
        Nothing was read from Datadog. One or both keys may have been rotated or revoked: replace the server key files
        at <SettingCode value={API_KEY_FILE_SETTING} /> and <SettingCode value={APP_KEY_FILE_SETTING} />, then run
        again.
      </>
    ),
  },
  rate_limited: {
    status: "warning",
    title: "Datadog rate-limited API requests",
    description: "Nothing was read because Datadog throttled requests beyond the retry budget. Run again later.",
  },
  source_unavailable: {
    status: "warning",
    title: "Datadog could not be reached",
    description: "Nothing was read from the Datadog API. Check network reachability to your Datadog site and run again.",
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat.format(names.map((name) => PARAMETER_LABELS[name] ?? name));
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, key/connection failure, refused permission,
 * revoked credentials, out-of-licence product, rate-limit or pagination gaps, unavailable source,
 * unset required retention setting, or degraded health.
 */
export default function DatadogNotice({ connection, dataFailure }: {
  connection: DatadogConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="Datadog data could not be refreshed and the tests catalog could not be loaded"
          description={dataFailure.connectionLoadedAt
            ? <>Showing connection results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed && dataFailure.testsRefetchFailed) {
      const loadedAt = dataFailure.connectionLoadedAt ?? dataFailure.testsLoadedAt;
      return (
        <Banner
          status="warning"
          role="status"
          title="Datadog data and the tests catalog could not be refreshed"
          description={loadedAt ? <>Showing results loaded at <DateText value={loadedAt} withTime />.</> : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.connectionRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Datadog data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.testsRefetchFailed) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The tests catalog could not be refreshed"
          description={dataFailure.testsLoadedAt
            ? <>Showing test results loaded at <DateText value={dataFailure.testsLoadedAt} withTime />.</>
            : "Try again."}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
    if (dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="The tests catalog could not be loaded"
          description="Datadog connection details are shown below, but test catalog links could not be read. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="Datadog is disconnected"
        description="Scheduled and manual runs are stopped. Every earlier run, check and receipt stays readable and exportable. Reconnect from this page's action menu or Connectors when ready."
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

  const assessment = run?.assessment;
  const refusedFromPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);
  const missingPermissions = refusedFromPermissions.length > 0
    ? refusedFromPermissions
    : (assessment?.missingPermissions ?? []);

  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title="Datadog refused a required read permission"
        description={`Grant ${listFormat.format(missingPermissions)} to the Datadog service account role and application key (no write or raw log-data permission is needed), then run again.`}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title="Datadog credentials were refused"
      description={(
        <>
          Replace the API or application key in <SettingCode value={API_KEY_FILE_SETTING} /> and{" "}
          <SettingCode value={APP_KEY_FILE_SETTING} /> on the server, then run again.
        </>
      )}
    />
  );

  if (connection.health === "revoked") {
    return revokedBanner;
  }

  if (assessment && assessment.coverage !== "complete") {
    if (assessment.coverageReasons.includes("out_of_licence")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="A Datadog product is not enabled on this organization"
          description="Datadog reported that Log Management indexes or archives are not enabled on this organization, so the check recorded insufficient evidence."
        />
      );
    }
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Datadog rate-limited the latest run"
          description="The run stopped before every log configuration, security rule, or monitor could be read and recorded insufficient evidence. Run again later."
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="A Datadog listing ended early"
          description="A pagination error prevented reading the full list of security detection rules or monitors, so the check recorded insufficient evidence. Run again."
        />
      );
    }
    if (assessment.coverageReasons.includes("source_unavailable")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Datadog data could not be read completely"
          description="One or more Datadog endpoints were unavailable or an archive reported an unknown delivery state, so the check recorded insufficient evidence. Run again."
        />
      );
    }
  }

  if (assessment && (assessment.missingParameters.length > 0 || assessment.coverageReasons.includes("setting_not_set"))) {
    const names = assessment.missingParameters.length > 0
      ? missingParameterNames(assessment.missingParameters)
      : REQUIRED_RETENTION_LABEL;
    return (
      <Banner
        status="warning"
        role="status"
        title={`Set ${names} to evaluate log retention`}
        description={(
          <>
            Open Compliance sets no default log retention period. Configure this setting on{" "}
            <Link href={testHref(DATADOG_RULE_ID)} hasUnderline>the test&apos;s Settings page</Link>, then run again.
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
        title="Datadog needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest check for details."
      />
    );
  }

  return null;
}
