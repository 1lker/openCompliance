import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  SENSOR_COVERAGE_RULE_ID,
  type CrowdstrikeFalconConnection,
  type CrowdstrikeFalconRunFailure,
  type CrowdstrikeFalconScope,
} from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const SECRET_FILE_SETTING = "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

export const PARAMETER_LABELS: Record<string, string> = {
  maxDaysSinceLastSeen: "Last-seen window",
  maxComputersWithoutSerial: "Computers without a serial number allowed",
  excludedSerialNumbers: "Excluded serial numbers",
};

const FAILURES: Record<CrowdstrikeFalconRunFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  secret_unreadable: {
    status: "error",
    title: "The CrowdStrike Falcon client secret file could not be read",
    description: (
      <>
        Nothing was read from CrowdStrike Falcon. Check that <SettingCode value={SECRET_FILE_SETTING} /> names a
        readable file on the server holding the API client secret, then run again.
      </>
    ),
  },
  token_refused: {
    status: "error",
    title: "CrowdStrike Falcon refused the API client credentials",
    description: (
      <>
        Nothing was read from CrowdStrike Falcon. The API client secret may have been rotated or revoked: replace the
        server secret file at <SettingCode value={SECRET_FILE_SETTING} /> and run again.
      </>
    ),
  },
  rate_limited: {
    status: "warning",
    title: "CrowdStrike Falcon rate-limited token issuance",
    description: "Nothing was read because CrowdStrike Falcon throttled requests beyond the retry budget. Run again later.",
  },
  token_unavailable: {
    status: "warning",
    title: "CrowdStrike Falcon could not be reached",
    description: "Nothing was read from the Falcon token endpoint. Check network reachability to your Falcon cloud and run again.",
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat.format(names.map((name) => PARAMETER_LABELS[name] ?? name));
}

export const HOSTS_READ_SCOPE = "Hosts: READ";

/** Returns the `Hosts: READ` scope entry for this connection, if present. */
export function hostsScope(connection: CrowdstrikeFalconConnection): CrowdstrikeFalconScope | undefined {
  return connection.scopes.find((scope) => scope.scope === HOSTS_READ_SCOPE);
}

/** Whether CrowdStrike Falcon refused the `Hosts: READ` host-listing scope. */
export function isHostsScopeDenied(connection: CrowdstrikeFalconConnection): boolean {
  return hostsScope(connection)?.granted === false;
}

/** Whether the latest run read Falcon hosts cleanly, but the workspace lacked a complete device roster. */
export function isMissingOrIncompleteRoster(connection: CrowdstrikeFalconConnection): boolean {
  const run = connection.latestRun;
  if (!run || run.failure !== null || connection.health === "revoked") return false;
  const hostScope = hostsScope(connection);
  const hostsReadCleanly = hostScope ? hostScope.granted === true : connection.health === "verified";
  if (!hostsReadCleanly) return false;
  const { coverage, coverageReasons, rosterSource, rosterComplete } = run.assessment;
  if (coverage === "complete") return false;
  if (
    coverageReasons.includes("missing_permission")
    || coverageReasons.includes("rate_limit")
    || coverageReasons.includes("pagination_gap")
  ) {
    return false;
  }
  return !rosterSource || !rosterComplete;
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, refused scope, host pagination or
 * throttling gaps, revoked credentials, missing/incomplete device roster, incomplete host listing,
 * missing operator settings, or degraded health.
 */
export default function CrowdStrikeFalconNotice({ connection, dataFailure }: {
  connection: CrowdstrikeFalconConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="CrowdStrike Falcon data could not be refreshed and the tests catalog could not be loaded"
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
          title="CrowdStrike Falcon data and the tests catalog could not be refreshed"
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
          title="CrowdStrike Falcon data could not be refreshed"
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
          description="CrowdStrike Falcon connection details are shown below, but test catalog links could not be read. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="CrowdStrike Falcon is disconnected"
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

  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={missingScopes.length === 1
          ? "CrowdStrike Falcon refused a required read scope"
          : "CrowdStrike Falcon refused required read scopes"}
        description={`Grant ${listFormat.format(missingScopes)} to the Falcon API client (no write scope is needed), then run again.`}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title="CrowdStrike Falcon credentials were refused"
      description={(
        <>
          Replace the API client secret in <SettingCode value={SECRET_FILE_SETTING} /> on the server, then run again.
        </>
      )}
    />
  );

  const assessment = run?.assessment;
  if (assessment && assessment.coverage !== "complete") {
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="CrowdStrike Falcon rate-limited the host listing"
          description="The run stopped before every host could be listed and recorded insufficient evidence. Run again later."
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The CrowdStrike Falcon host listing ended early"
          description="A pagination error prevented reading the complete host list, so the check recorded insufficient evidence. Run again to verify the full fleet."
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (isMissingOrIncompleteRoster(connection)) {
      if (!assessment.rosterSource) {
        return (
          <Banner
            status="warning"
            role="status"
            title="No device roster is recorded yet"
            description={(
              <>
                CrowdStrike Falcon compares hosts against the workspace&apos;s shared device roster. Connect and run a
                device connector such as Rippling, Microsoft Intune, or Jamf Pro on{" "}
                <Link href={views.connectors.href} hasUnderline>Connectors</Link>, then run again.
              </>
            )}
          />
        );
      }
      return (
        <Banner
          status="warning"
          role="status"
          title={`The latest device roster from ${assessment.rosterSource} is incomplete`}
          description={(
            <>
              Sensor coverage stays undecided until a complete managed computer roster is recorded. Check{" "}
              <Link href={views.connectors.href} hasUnderline>Connectors</Link> and run again once the roster completes.
            </>
          )}
        />
      );
    }
    if (assessment.coverageReasons.includes("source_unavailable")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="CrowdStrike Falcon hosts could not be read completely"
          description="CrowdStrike Falcon did not return a complete host listing in the latest run, so the check recorded insufficient evidence. Run again."
        />
      );
    }
  }

  if (assessment && assessment.missingParameters.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`Set ${missingParameterNames(assessment.missingParameters)} before deciding coverage`}
        description={(
          <>
            CrowdStrike states no default thresholds. Configure these parameters on{" "}
            <Link href={testHref(SENSOR_COVERAGE_RULE_ID)} hasUnderline>the test&apos;s Settings page</Link>, then run
            again.
          </>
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
        title="CrowdStrike Falcon needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest check for details."
      />
    );
  }

  return null;
}
