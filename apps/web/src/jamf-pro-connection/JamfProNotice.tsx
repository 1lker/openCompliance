import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  ANTIMALWARE_RULE_ID,
  FILEVAULT_RULE_ID,
  type JamfProConnection,
  type JamfProRun,
} from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const SECRET_FILE_SETTING = "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE";

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

/** Why a run read nothing when the server did not record a more specific health reason. */
const FAILURES: Record<NonNullable<JamfProRun["failure"]>, { title: string; description: ReactNode }> = {
  secret_unreadable: {
    title: "The client secret could not be read",
    description: (
      <>
        Nothing was read. Check that <SettingCode value={SECRET_FILE_SETTING} /> names a readable file that holds the
        API client secret, then run again.
      </>
    ),
  },
  credentials_refused: {
    title: "Jamf Pro refused the API client credentials",
    description: (
      <>
        Nothing was read. The API client may have been disabled or its client secret revoked or rotated: verify the API
        client is enabled, update <SettingCode value={SECRET_FILE_SETTING} />, then run again.
      </>
    ),
  },
  unavailable: {
    title: "Jamf Pro could not be reached",
    description: "Nothing was read. Confirm the server URL is reachable and runs Jamf Pro 11.30.0 or later, then run again.",
  },
};

/** The research names of the checks' parameters, as each test Settings page titles them. */
export const PARAMETER_NAMES: Record<string, string> = {
  maxDaysSinceInventoryReport: "Inventory report age window",
  approvedAntimalwareApplications: "Approved anti-malware applications",
  excludedComputerGroupIds: "Excluded computer groups",
};

function missingParametersDescription(filevaultMissing: readonly string[], antimalwareMissing: readonly string[]): ReactNode {
  const needsFilevault = filevaultMissing.length > 0;
  const needsAntimalware = antimalwareMissing.length > 0;
  if (needsFilevault && needsAntimalware) {
    return (
      <>
        Computers stay undecided and both checks record insufficient evidence until an operator sets the required
        parameters on <Link href={testHref(FILEVAULT_RULE_ID)} hasUnderline>FileVault Settings</Link> and{" "}
        <Link href={testHref(ANTIMALWARE_RULE_ID)} hasUnderline>Anti-malware Settings</Link>.
      </>
    );
  }
  if (needsFilevault) {
    return (
      <>
        Computers stay undecided and the FileVault check records insufficient evidence until an operator sets the
        required parameter on <Link href={testHref(FILEVAULT_RULE_ID)} hasUnderline>the FileVault test&apos;s Settings page</Link>.
      </>
    );
  }
  return (
    <>
      Computers stay undecided and the anti-malware check records insufficient evidence until an operator sets the
      required parameters on <Link href={testHref(ANTIMALWARE_RULE_ID)} hasUnderline>the anti-malware test&apos;s Settings page</Link>.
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
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="Jamf Pro data could not be refreshed and the tests catalog could not be loaded"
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
          title="Jamf Pro data and the tests catalog could not be refreshed"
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
          title="Jamf Pro data could not be refreshed"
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
          description="Check links and catalog results for Jamf Pro tests could not be loaded. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Jamf Pro is disconnected"
        description={(
          <>
            Scheduled runs are stopped and earlier results stay. Reconnect Jamf Pro on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run the checks again.
          </>
        )}
      />
    );
  }

  const run = connection.latestRun;
  const diagnostic = connection.healthReason?.trim() || null;

  if (run?.failure) {
    const fallback = FAILURES[run.failure];
    const title = run.failure === "unavailable" && diagnostic ? "Jamf Pro could not be read" : fallback.title;
    const description: ReactNode = diagnostic
      ? run.failure === "secret_unreadable" && !diagnostic.includes(SECRET_FILE_SETTING)
        ? <>{diagnostic} Check <SettingCode value={SECRET_FILE_SETTING} /> and run again.</>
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
        title={`Jamf Pro did not grant ${missingPrivileges.join(", ")}`}
        description={
          diagnostic
            ?? "Both checks record insufficient evidence until a Jamf Pro administrator adds the privilege to the existing API role (takes effect on new tokens without rotating the client secret; rotate the secret only if changing which API roles are assigned to the API client)."
        }
      />
    );
  }

  if (diagnostic) {
    return (
      <Banner
        status="warning"
        role="status"
        title={connection.health === "revoked" ? "Jamf Pro credentials were refused" : "Jamf Pro needs attention"}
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
        title={`${listFormat.format(missingNames)} not set`}
        description={missingParametersDescription(filevaultMissing, antimalwareMissing)}
      />
    );
  }

  return null;
}
