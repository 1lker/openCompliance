import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ReactNode } from "react";
import type { PeriodFailure } from "../hr-roster/HrRosterRegion";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import type { DeelConnection, DeelRunFailure } from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  periodFailure: PeriodFailure | null;
  retry: () => void;
};

const TOKEN_FILE_SETTING = "OPEN_COMPLIANCE_DEEL_TOKEN_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

const FAILURES: Record<DeelRunFailure, { title: string; description: ReactNode }> = {
  token_unreadable: {
    title: "The Deel API token file could not be read",
    description: (
      <>
        Nothing was read from Deel. Check that <SettingCode value={TOKEN_FILE_SETTING} /> names a readable file on the
        server holding the Organization API token, then run again.
      </>
    ),
  },
  token_refused: {
    title: "Deel refused the Organization API token",
    description: (
      <>
        Nothing was read from Deel. Organization API tokens default to 90-day expiry or may have been revoked: replace
        the token file at <SettingCode value={TOKEN_FILE_SETTING} /> and run again.
      </>
    ),
  },
};

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, refused scope or hidden PII fields,
 * throttling or pagination gaps, revoked token, unavailable listing, incomplete/empty roster, or degraded health.
 */
export default function DeelNotice({ connection, dataFailure }: {
  connection: DeelConnection;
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
      if (dataFailure.connectionRefetchFailed) parts.push("Deel data");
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
          title="Deel data could not be refreshed and the tests catalog could not be loaded"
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
          title="Deel data and the tests catalog could not be refreshed"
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
          title="Deel data could not be refreshed"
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
          description="Deel connection details are shown below, but downstream test catalog links could not be read. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="Deel is disconnected"
        description="Scheduled and manual runs are stopped, and Deel no longer supplies the active people roster. Earlier runs, checks and receipts stay readable and exportable. Reconnect from this page's action menu or Connectors when ready."
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = FAILURES[run.failure];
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
        title={`Deel refused ${listFormat.format(missingScopes)} access`}
        description="Use a Deel Organization token with the Read-only preset (people:read and worker:read), then run again."
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title="Deel API token was refused"
      description={(
        <>
          Replace the Organization API token in <SettingCode value={TOKEN_FILE_SETTING} /> on the server, then run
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
          title="Deel redacted or hid required people fields"
          description="Ensure the Organization token uses the Read-only preset (people:read and worker:read) and keep Hide personally identifiable information turned off so work emails, statuses, and start dates remain visible, then run again."
        />
      );
    }
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Deel rate-limited the people listing"
          description="The run stopped before every person could be listed and recorded insufficient evidence. Run again later."
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The Deel people listing ended early"
          description="A pagination gap or truncated response prevented reading every person, so the check recorded insufficient evidence and withheld the roster. Run again."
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
          title="Deel people could not be read completely"
          description="Deel did not return a complete people listing in the latest run, so the check recorded insufficient evidence. Run again."
        />
      );
    }
  }

  if (assessment && !assessment.rosterComplete) {
    return (
      <Banner
        status="warning"
        role="status"
        title="The Deel people roster is incomplete"
        description={assessment.coverage === "complete" && assessment.totalPeople === 0
          ? "Deel returned zero people, so the check recorded insufficient evidence and withheld the roster. Confirm the Organization token has visibility into workers in the organization, then run again."
          : "Joiners and leavers are withheld until a run reads every person in full."}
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
        title="Deel needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest check for details."
      />
    );
  }

  return null;
}
