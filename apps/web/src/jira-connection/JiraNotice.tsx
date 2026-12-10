import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import {
  JIRA_RULE_ID,
  type JiraConnection,
  type JiraParameters,
  type JiraRunFailure,
} from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const TOKEN_FILE_SETTING = "OPEN_COMPLIANCE_JIRA_TOKEN_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

export const PARAMETER_LABELS: Record<string, string> = {
  project_keys: "Jira project keys",
  issue_types: "Change and access issue types",
  approved_statuses: "Approved statuses",
  implemented_statuses: "Implemented statuses",
  lookback_days: "Audit period in days",
  emergency_label: "Emergency change label",
  retrospective_approval_days: "Retrospective approval window",
  projectKeys: "Jira project keys",
  issueTypes: "Change and access issue types",
  approvedStatuses: "Approved statuses",
  implementedStatuses: "Implemented statuses",
  lookbackDays: "Audit period in days",
  emergencyLabel: "Emergency change label",
  retrospectiveApprovalDays: "Retrospective approval window",
};

export function overlappingJiraStatuses(parameters: JiraParameters): string[] {
  if (!parameters.approvedStatuses || !parameters.implementedStatuses) return [];
  const implemented = new Set(
    parameters.implementedStatuses.map((status) => status.trim().toLowerCase()).filter(Boolean),
  );
  const seen = new Set<string>();
  const overlapping: string[] = [];
  for (const raw of parameters.approvedStatuses) {
    const trimmed = raw.trim();
    const key = trimmed.toLowerCase();
    if (!key || seen.has(key) || !implemented.has(key)) continue;
    seen.add(key);
    overlapping.push(trimmed);
  }
  return overlapping;
}

const FAILURES: Record<JiraRunFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  token_unreadable: {
    status: "error",
    title: "The Jira Cloud token file could not be read",
    description: (
      <>
        Nothing was read from Jira Cloud. Check that <SettingCode value={TOKEN_FILE_SETTING} /> names a readable
        regular file on the server holding a read-only Atlassian token, then run again.
      </>
    ),
  },
  token_refused: {
    status: "error",
    title: "Jira Cloud refused the API token",
    description: (
      <>
        Nothing was read from Jira Cloud. The token may have expired or been revoked: replace the server token file at{" "}
        <SettingCode value={TOKEN_FILE_SETTING} /> and run again.
      </>
    ),
  },
  rate_limited: {
    status: "warning",
    title: "Jira Cloud rate-limited requests",
    description: "The run stopped because Jira Cloud throttled requests beyond the retry budget. Run again later.",
  },
  unavailable: {
    status: "warning",
    title: "Jira Cloud could not be reached",
    description: "Nothing was read from the Atlassian Cloud API gateway. Check network reachability and run again.",
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat.format(names.map((name) => PARAMETER_LABELS[name] ?? name));
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, refused scope, pagination or
 * rate-limit gaps, revoked credentials, missing operator settings, or degraded health.
 */
export default function JiraNotice({ connection, dataFailure }: {
  connection: JiraConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="Jira Cloud data could not be refreshed and the tests catalog could not be loaded"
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
          title="Jira Cloud data and the tests catalog could not be refreshed"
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
          title="Jira Cloud data could not be refreshed"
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
          description="Jira Cloud connection details are shown below, but test catalog links could not be read. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="Jira Cloud is disconnected"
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
        title="Jira Cloud refused a required read scope"
        description={`Grant ${listFormat.format(missingScopes)} to the read-only Atlassian token (no write scope is needed), then run again.`}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title="Jira Cloud credentials were refused"
      description={(
        <>
          Replace the token in <SettingCode value={TOKEN_FILE_SETTING} /> on the server, then run again.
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
          title="Jira Cloud rate-limited ticket collection"
          description="The run stopped before every ticket, changelog, and approval record could be read and recorded insufficient evidence. Run again later."
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The Jira Cloud ticket listing ended early"
          description="A pagination gap prevented reading every ticket or history page, so the check recorded insufficient evidence. Run again to verify the full sample."
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (assessment.coverageReasons.includes("out_of_licence")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Jira Service Management approval records are unavailable on this plan"
          description="Approval records require Jira Service Management (JSM Premium or Enterprise for Change Management). Verify the project type and plan, then run again."
        />
      );
    }
    if (assessment.coverageReasons.includes("source_unavailable")) {
      const missingApprovalRecord = assessment.tickets.some((ticket) => ticket.standing === "approval_record_unavailable");
      return (
        <Banner
          status="warning"
          role="status"
          title={missingApprovalRecord
            ? "Jira Service Management approval records could not be found"
            : "Jira Cloud tickets could not be read completely"}
          description={missingApprovalRecord
            ? "One or more sampled Jira Service Management tickets had no approval record available on this site or plan, so the check recorded insufficient evidence."
            : "Jira Cloud did not return a complete ticket, history, or approval reading in the latest run, so the check recorded insufficient evidence. Run again."}
        />
      );
    }
  }

  const hasUnset = assessment
    ? assessment.missingParameters.length > 0 || assessment.coverageReasons.includes("setting_not_set")
    : false;
  const hasOverlap = assessment
    ? assessment.coverageReasons.includes("overlapping_settings")
    : false;
  if (assessment && (hasUnset || hasOverlap)) {
    const overlapping = overlappingJiraStatuses(connection.parameters);
    const legacyOverlapOnly = !hasOverlap
      && assessment.coverageReasons.includes("setting_not_set")
      && assessment.missingParameters.length === 0
      && overlapping.length > 0;
    if ((hasOverlap && !hasUnset) || legacyOverlapOnly) {
      return (
        <Banner
          status="warning"
          role="status"
          title={overlapping.length > 0
            ? "Approved and implemented statuses overlap"
            : "Approved and implemented statuses overlapped in the latest run"}
          description={overlapping.length > 0 ? (
            <>
              {listFormat.format(overlapping)} {overlapping.length === 1 ? "appears" : "appear"} in both approved and
              implemented statuses. Make them disjoint on{" "}
              <Link href={testRecordHref(JIRA_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>,
              then run again.
            </>
          ) : (
            <>
              Approved and implemented statuses overlapped during the latest run. Confirm they are disjoint on{" "}
              <Link href={testRecordHref(JIRA_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>,
              then run again.
            </>
          )}
        />
      );
    }
    const labelText = assessment.missingParameters.length > 0
      ? missingParameterNames(assessment.missingParameters)
      : "test settings";
    const emergencyOnly = assessment.missingParameters.length > 0
      && assessment.missingParameters.every(
        (param) => param === "emergency_label" || param === "retrospective_approval_days",
      );
    return (
      <Banner
        status="warning"
        role="status"
        title={`Set ${labelText} before deciding ticket approvals`}
        description={emergencyOnly && !hasOverlap ? (
          <>
            Set both the emergency change label and retrospective approval window (or clear both) on{" "}
            <Link href={testRecordHref(JIRA_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>,
            then run again.
          </>
        ) : (
          <>
            Configure the Jira projects, issue types, approved statuses for non-Service Management projects, implemented
            statuses, and audit period
            {hasOverlap ? ", and make approved and implemented statuses disjoint," : ""} on{" "}
            <Link href={testRecordHref(JIRA_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>,
            then run again.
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
        title="Jira Cloud needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest check for details."
      />
    );
  }

  return null;
}
