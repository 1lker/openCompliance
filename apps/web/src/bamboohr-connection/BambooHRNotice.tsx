import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ReactNode } from "react";
import type { PeriodFailure } from "../hr-roster/HrRosterRegion";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import type { BamboohrConnection, BamboohrCredentialSource, BamboohrRunFailure } from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  periodFailure: PeriodFailure | null;
  retry: () => void;
};

const API_KEY_SETTING = "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE";
const ACCESS_TOKEN_SETTING = "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

function credentialSettingNode(source: BamboohrCredentialSource | null): ReactNode {
  if (source === "api_key") return <SettingCode value={API_KEY_SETTING} />;
  if (source === "access_token") return <SettingCode value={ACCESS_TOKEN_SETTING} />;
  return (
    <>
      <SettingCode value={API_KEY_SETTING} /> or <SettingCode value={ACCESS_TOKEN_SETTING} />
    </>
  );
}

function failureNotice(
  failure: BamboohrRunFailure,
  source: BamboohrCredentialSource | null,
): { title: string; description: ReactNode } {
  const setting = credentialSettingNode(source);
  if (failure === "credential_unreadable") {
    return {
      title: "The BambooHR credential file could not be read",
      description: (
        <>
          Nothing was read from BambooHR. Check that {setting} names a readable file on the server holding a valid
          credential, then run again.
        </>
      ),
    };
  }
  return {
    title: "BambooHR refused the configured credential",
    description: (
      <>
        Nothing was read from BambooHR. The API key or OAuth access token may have been rotated, expired, or revoked:
        replace the server file at {setting} and run again.
      </>
    ),
  };
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, credential failure, refused scope or restricted fields,
 * throttling or pagination gaps, revoked credentials, unavailable listing, incomplete/empty roster, or degraded health.
 */
export default function BambooHRNotice({ connection, dataFailure }: {
  connection: BamboohrConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    const { periodFailure } = dataFailure;
    const hasCoreFailure = dataFailure.connectionRefetchFailed || dataFailure.testsLoadFailed || dataFailure.testsRefetchFailed;

    if (periodFailure && !hasCoreFailure) {
      if (periodFailure.kind === "invalid_period") {
        return (
          <Banner
            status="error"
            role="alert"
            title="Invalid date range"
            description="Choose valid start and end dates where the last day is on or after the first."
          />
        );
      }
      if (periodFailure.kind === "refetch_failed") {
        return (
          <Banner
            status="warning"
            role="status"
            title="Joiners and leavers could not be refreshed"
            description={periodFailure.loadedAt
              ? <>Showing results loaded at <DateText value={periodFailure.loadedAt} withTime />.</>
              : "Try again."}
            endContent={<Button label="Retry" onClick={dataFailure.retry} />}
          />
        );
      }
      return (
        <Banner
          status="error"
          role="alert"
          title="Joiners and leavers could not be listed"
          description="Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }

    if (periodFailure && hasCoreFailure) {
      const parts: string[] = [];
      if (dataFailure.connectionRefetchFailed) parts.push("BambooHR data");
      if (dataFailure.testsLoadFailed || dataFailure.testsRefetchFailed) parts.push("the tests catalog");
      parts.push("joiners and leavers");
      const joined = listFormat.format(parts);
      const subject = joined.charAt(0).toUpperCase() + joined.slice(1);
      const hasHardError = dataFailure.testsLoadFailed || periodFailure.kind !== "refetch_failed";
      const loadedAt = (dataFailure.connectionRefetchFailed ? dataFailure.connectionLoadedAt : null)
        ?? (dataFailure.testsRefetchFailed ? dataFailure.testsLoadedAt : null)
        ?? periodFailure.loadedAt;
      const description = periodFailure.kind === "invalid_period"
        ? loadedAt
          ? <>Choose valid start and end dates where the last day is on or after the first. Showing results loaded at <DateText value={loadedAt} withTime />.</>
          : "Choose valid start and end dates where the last day is on or after the first, then try again."
        : loadedAt
          ? <>Showing results loaded at <DateText value={loadedAt} withTime />.</>
          : "Try again.";
      return (
        <Banner
          status={hasHardError ? "error" : "warning"}
          role={hasHardError ? "alert" : "status"}
          title={hasHardError ? `${subject} could not be updated` : `${subject} could not be refreshed`}
          description={description}
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }

    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="BambooHR data could not be refreshed and the tests catalog could not be loaded"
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
          title="BambooHR data and the tests catalog could not be refreshed"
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
          title="BambooHR data could not be refreshed"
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
          description="BambooHR connection details are shown below, but downstream test catalog links could not be read. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="BambooHR is disconnected"
        description="Scheduled and manual runs are stopped, and BambooHR no longer supplies the active people roster. Earlier runs, checks and receipts stay readable and exportable. Reconnect from this page's action menu or Connectors when ready."
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = failureNotice(run.failure, connection.credentialSource);
    return (
      <Banner
        status="error"
        role="alert"
        title={notice.title}
        description={notice.description}
      />
    );
  }

  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title={`BambooHR refused ${listFormat.format(missingScopes)} access`}
        description="Grant read access to the employee scope and every required employee field using a dedicated View-only BambooHR user, then run again."
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title="BambooHR credentials were refused"
      description={(
        <>
          Replace the credential file at {credentialSettingNode(connection.credentialSource)} on the server, then run
          again.
        </>
      )}
    />
  );

  const assessment = run?.assessment;
  if (assessment && assessment.coverage !== "complete") {
    if (assessment.coverageReasons.includes("missing_permission")) {
      return (
        <Banner
          status="warning"
          role="alert"
          title="BambooHR restricted required employee fields"
          description="One or more required fields (status, hire date, termination date, work email, department, job title, or manager) were hidden by BambooHR access permissions. Grant View-only read access to those fields, then run again."
        />
      );
    }
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="BambooHR rate-limited the employee listing"
          description="The run stopped before every employee could be listed and recorded insufficient evidence. Run again later."
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The BambooHR employee listing ended early"
          description="A pagination gap or truncated response prevented reading every employee, so the check recorded insufficient evidence and withheld the roster. Run again."
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (assessment.coverageReasons.includes("source_unavailable")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="BambooHR employees could not be read completely"
          description="BambooHR did not return a complete employee listing in the latest run, so the check recorded insufficient evidence. Run again."
        />
      );
    }
  }

  if (assessment && !assessment.rosterComplete) {
    return (
      <Banner
        status="warning"
        role="status"
        title="The BambooHR people roster is incomplete"
        description={assessment.coverage === "complete" && assessment.totalPeople === 0
          ? "BambooHR returned zero employees, so the check recorded insufficient evidence and withheld the roster. Confirm the credential has visibility into active and inactive employees, then run again."
          : "Joiners and leavers are withheld until a run reads every employee in full."}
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
        title="BambooHR needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest check for details."
      />
    );
  }

  return null;
}
