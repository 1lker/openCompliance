import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import {
  LINEAR_ACCESS_RULE_ID,
  LINEAR_RULE_ID,
  type LinearAccessParameters,
  type LinearAssessment,
  type LinearAuthMode,
  type LinearConnection,
  type LinearParameters,
  type LinearRunFailure,
} from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const TOKEN_FILE_SETTING = "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE";
const CLIENT_ID_SETTING = "OPEN_COMPLIANCE_LINEAR_CLIENT_ID";
const CLIENT_SECRET_FILE_SETTING = "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

export const PARAMETER_LABELS: Record<string, string> = {
  team_keys: "Linear team keys",
  ticket_labels: "Change and access issue labels",
  approved_states: "Approved workflow states",
  implemented_states: "Implemented workflow states",
  lookback_days: "Audit period in days",
  emergency_label: "Emergency change label",
  retrospective_approval_days: "Retrospective approval window",
  teamKeys: "Linear team keys",
  ticketLabels: "Change and access issue labels",
  approvedStates: "Approved workflow states",
  implementedStates: "Implemented workflow states",
  lookbackDays: "Audit period in days",
  emergencyLabel: "Emergency change label",
  retrospectiveApprovalDays: "Retrospective approval window",
};

export const ACCESS_PARAMETER_LABELS: Record<string, string> = {
  team_keys: "Linear access request team keys",
  ticket_labels: "Access request issue labels",
  approved_states: "Approved workflow states",
  granted_states: "Access granted workflow states",
  lookback_days: "Audit period in days",
  teamKeys: "Linear access request team keys",
  ticketLabels: "Access request issue labels",
  approvedStates: "Approved workflow states",
  grantedStates: "Access granted workflow states",
  lookbackDays: "Audit period in days",
};

function overlappingValues(first: readonly string[] | null, second: readonly string[] | null): string[] {
  if (!first || !second) return [];
  const secondSet = new Set(
    second.map((state) => state.trim().toLowerCase()).filter(Boolean),
  );
  const seen = new Set<string>();
  const overlapping: string[] = [];
  for (const raw of first) {
    const trimmed = raw.trim();
    const key = trimmed.toLowerCase();
    if (!key || seen.has(key) || !secondSet.has(key)) continue;
    seen.add(key);
    overlapping.push(trimmed);
  }
  return overlapping;
}

export function overlappingLinearStates(parameters: LinearParameters): string[] {
  return overlappingValues(parameters.approvedStates, parameters.implementedStates);
}

export function overlappingLinearAccessStates(parameters: LinearAccessParameters): string[] {
  return overlappingValues(parameters.approvedStates, parameters.grantedStates);
}

function failureNotice(
  failure: LinearRunFailure,
  authMode: LinearAuthMode | null,
): { status: "error" | "warning"; title: string; description: ReactNode } {
  switch (failure) {
    case "token_unreadable":
      if (authMode === "oauth_app") {
        return {
          status: "error",
          title: "The Linear OAuth client secret file could not be read",
          description: (
            <>
              Nothing was read from Linear. Check that <SettingCode value={CLIENT_SECRET_FILE_SETTING} /> names a
              readable regular file on the server holding the Linear OAuth app client secret, then run again.
            </>
          ),
        };
      }
      return {
        status: "error",
        title: "The Linear token file could not be read",
        description: (
          <>
            Nothing was read from Linear. Check that <SettingCode value={TOKEN_FILE_SETTING} /> names a readable regular
            file on the server holding a read-only Linear OAuth 2.0 token (Personal API Keys starting with lin_api_ are
            not accepted), then run again.
          </>
        ),
      };
    case "token_refused":
      if (authMode === "oauth_app") {
        return {
          status: "error",
          title: "Linear refused the OAuth app credentials",
          description: (
            <>
              Nothing was read from Linear. Confirm client credentials are enabled on the Linear OAuth app,{" "}
              <SettingCode value={CLIENT_ID_SETTING} /> matches the app, and{" "}
              <SettingCode value={CLIENT_SECRET_FILE_SETTING} /> holds the current client secret for this Linear
              organization, then run again.
            </>
          ),
        };
      }
      return {
        status: "error",
        title: "Linear refused the OAuth token",
        description: (
          <>
            Nothing was read from Linear. The token may have expired, been revoked, or belong to a different Linear
            workspace: replace the server token file at <SettingCode value={TOKEN_FILE_SETTING} /> and run again.
          </>
        ),
      };
    case "rate_limited":
      return {
        status: "warning",
        title: "Linear rate-limited requests",
        description: authMode === "oauth_app"
          ? "The run stopped because Linear throttled OAuth token or GraphQL requests beyond the retry budget. Run again later."
          : "The run stopped because Linear throttled GraphQL requests beyond the retry budget. Run again later.",
      };
    case "unavailable":
      return {
        status: "warning",
        title: "Linear could not be reached",
        description: authMode === "oauth_app"
          ? "Nothing was read from Linear's OAuth token or GraphQL endpoint. Check network reachability and run again."
          : "Nothing was read from the Linear GraphQL endpoint. Check network reachability and run again.",
      };
  }
}

function missingParameterNames(names: readonly string[], labels: Record<string, string>): string {
  return listFormat.format(names.map((name) => labels[name] ?? name));
}

type CheckSettingsState = {
  hasUnset: boolean;
  hasOverlap: boolean;
  overlapOnly: boolean;
  overlapping: string[];
  missingParameters: readonly string[];
};

function settingsState(assessment: LinearAssessment | null, overlapping: string[]): CheckSettingsState | null {
  if (!assessment) return null;
  const hasUnset = assessment.missingParameters.length > 0
    || assessment.coverageReasons.includes("setting_not_set");
  const hasOverlap = assessment.coverageReasons.includes("overlapping_settings");
  if (!hasUnset && !hasOverlap) return null;
  const legacyOverlapOnly = !hasOverlap
    && assessment.coverageReasons.includes("setting_not_set")
    && assessment.missingParameters.length === 0
    && overlapping.length > 0;
  return {
    hasUnset,
    hasOverlap,
    overlapOnly: (hasOverlap && !hasUnset) || legacyOverlapOnly,
    overlapping,
    missingParameters: assessment.missingParameters,
  };
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, refused scope or private team access,
 * pagination or rate-limit gaps, revoked credentials, missing operator settings, or degraded health.
 */
export default function LinearNotice({ connection, dataFailure }: {
  connection: LinearConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="Linear data could not be refreshed and the tests catalog could not be loaded"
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
          title="Linear data and the tests catalog could not be refreshed"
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
          title="Linear data could not be refreshed"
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
          description="Linear connection details are shown below, but test catalog links could not be read. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="Linear is disconnected"
        description="Scheduled and manual runs are stopped. Every earlier run, check and receipt stays readable and exportable. Reconnect from this page's action menu or Connectors when ready."
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const failure = failureNotice(run.failure, connection.authMode);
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
        title="Linear refused required read access"
        description={connection.authMode === "oauth_app"
          ? `Confirm the Linear OAuth app carries ${listFormat.format(missingScopes)} (no write scope is needed) and has been granted access to every configured private team on its app details page, then run again.`
          : `Confirm the OAuth token carries ${listFormat.format(missingScopes)} (no write scope is needed) and that its user belongs to every configured private team, then run again.`}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title="Linear credentials were refused"
      description={connection.authMode === "oauth_app" ? (
        <>
          Confirm <SettingCode value={CLIENT_ID_SETTING} /> and replace the client secret in{" "}
          <SettingCode value={CLIENT_SECRET_FILE_SETTING} /> on the server, then run again.
        </>
      ) : (
        <>
          Replace the read-only OAuth token in <SettingCode value={TOKEN_FILE_SETTING} /> on the server, then run again.
        </>
      )}
    />
  );

  const changeAssessment = run?.assessment ?? null;
  const accessAssessment = run?.accessRequests?.assessment ?? null;
  const incompleteAssessments = [changeAssessment, accessAssessment].filter(
    (item): item is LinearAssessment => item !== null && item.coverage !== "complete",
  );
  if (incompleteAssessments.length > 0) {
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("rate_limit"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Linear rate-limited issue collection"
          description="The run stopped before every team, issue, and state history page could be read and recorded insufficient evidence. Run again later."
        />
      );
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("pagination_gap"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The Linear issue listing ended early"
          description="A pagination gap prevented reading every team, issue, or history page, so the check recorded insufficient evidence. Run again to verify the full sample."
        />
      );
    }
    if (connection.health === "revoked") {
      return revokedBanner;
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("missing_permission"))) {
      return (
        <Banner
          status="warning"
          role="alert"
          title="Linear could not read one or more configured teams"
          description={connection.authMode === "oauth_app"
            ? "Confirm the Linear OAuth app has the read scope and has been granted access to every configured private team on its app details page, then run again."
            : "Confirm the OAuth token has the read scope and that its user is a member of every configured private team, then run again."}
        />
      );
    }
    if (incompleteAssessments.some((item) => item.coverageReasons.includes("source_unavailable"))) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Linear issues could not be read completely"
          description="Linear did not return a complete issue or state-history reading in the latest run, so the check recorded insufficient evidence. Run again."
        />
      );
    }
  }

  const changeSettings = settingsState(changeAssessment, overlappingLinearStates(connection.parameters));
  const accessSettings = settingsState(
    accessAssessment,
    overlappingLinearAccessStates(connection.accessRequestParameters),
  );

  if (changeSettings && accessSettings) {
    if (changeSettings.overlapOnly && accessSettings.overlapOnly) {
      return (
        <Banner
          status="warning"
          role="status"
          title="Approved workflow states overlap on both Linear checks"
          description={(
            <>
              Make approved workflow states disjoint from implemented workflow states on{" "}
              <Link href={testRecordHref(LINEAR_RULE_ID, "settings")} hasUnderline>Change approval Settings</Link>{" "}
              and from access granted workflow states on{" "}
              <Link href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")} hasUnderline>Access request Settings</Link>,
              then run again.
            </>
          )}
        />
      );
    }
    const anyOverlap = changeSettings.hasOverlap || accessSettings.hasOverlap
      || changeSettings.overlapOnly || accessSettings.overlapOnly;
    return (
      <Banner
        status="warning"
        role="status"
        title={anyOverlap
          ? "Update Linear change and access-request test settings"
          : "Set Linear change and access-request test settings"}
        description={(
          <>
            Both checks record insufficient evidence until an operator{" "}
            {anyOverlap
              ? "configures missing settings and makes approved workflow states disjoint"
              : "sets the required parameters"}{" "}
            on <Link href={testRecordHref(LINEAR_RULE_ID, "settings")} hasUnderline>Change approval Settings</Link>{" "}
            and{" "}
            <Link href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")} hasUnderline>Access request Settings</Link>,
            then runs again.
          </>
        )}
      />
    );
  }

  if (changeSettings) {
    if (changeSettings.overlapOnly) {
      return (
        <Banner
          status="warning"
          role="status"
          title={changeSettings.overlapping.length > 0
            ? "Approved and implemented workflow states overlap"
            : "Approved and implemented workflow states overlapped in the latest run"}
          description={changeSettings.overlapping.length > 0 ? (
            <>
              {listFormat.format(changeSettings.overlapping)}{" "}
              {changeSettings.overlapping.length === 1 ? "appears" : "appear"} in both approved and implemented
              workflow states. Make them disjoint on{" "}
              <Link href={testRecordHref(LINEAR_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>,
              then run again.
            </>
          ) : (
            <>
              Approved and implemented workflow states overlapped during the latest run. Confirm they are disjoint on{" "}
              <Link href={testRecordHref(LINEAR_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>,
              then run again.
            </>
          )}
        />
      );
    }
    const labelText = changeSettings.missingParameters.length > 0
      ? missingParameterNames(changeSettings.missingParameters, PARAMETER_LABELS)
      : "test settings";
    const emergencyOnly = changeSettings.missingParameters.length > 0
      && changeSettings.missingParameters.every(
        (param) => param === "emergency_label" || param === "retrospective_approval_days",
      );
    return (
      <Banner
        status="warning"
        role="status"
        title={`Set ${labelText} before deciding issue approvals`}
        description={emergencyOnly && !changeSettings.hasOverlap ? (
          <>
            Set both the emergency change label and retrospective approval window (or clear both) on{" "}
            <Link href={testRecordHref(LINEAR_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>,
            then run again.
          </>
        ) : (
          <>
            Configure the Linear teams, issue labels, approved workflow states, implemented workflow states, and audit
            period{changeSettings.hasOverlap ? ", and make approved and implemented workflow states disjoint," : ""} on{" "}
            <Link href={testRecordHref(LINEAR_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>,
            then run again.
          </>
        )}
      />
    );
  }

  if (accessSettings) {
    if (accessSettings.overlapOnly) {
      return (
        <Banner
          status="warning"
          role="status"
          title={accessSettings.overlapping.length > 0
            ? "Approved and access granted workflow states overlap"
            : "Approved and access granted workflow states overlapped in the latest run"}
          description={accessSettings.overlapping.length > 0 ? (
            <>
              {listFormat.format(accessSettings.overlapping)}{" "}
              {accessSettings.overlapping.length === 1 ? "appears" : "appear"} in both approved and access granted
              workflow states. Make them disjoint on{" "}
              <Link href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")} hasUnderline>
                the access-request test&apos;s Settings page
              </Link>, then run again.
            </>
          ) : (
            <>
              Approved and access granted workflow states overlapped during the latest run. Confirm they are disjoint on{" "}
              <Link href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")} hasUnderline>
                the access-request test&apos;s Settings page
              </Link>, then run again.
            </>
          )}
        />
      );
    }
    const labelText = accessSettings.missingParameters.length > 0
      ? missingParameterNames(accessSettings.missingParameters, ACCESS_PARAMETER_LABELS)
      : "access-request test settings";
    return (
      <Banner
        status="warning"
        role="status"
        title={`Set ${labelText} before deciding access-request approvals`}
        description={(
          <>
            Configure the Linear access request teams, issue labels, approved workflow states, access granted workflow
            states, and audit period
            {accessSettings.hasOverlap ? ", and make approved and access granted workflow states disjoint," : ""} on{" "}
            <Link href={testRecordHref(LINEAR_ACCESS_RULE_ID, "settings")} hasUnderline>
              the access-request test&apos;s Settings page
            </Link>, then run again.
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
        title="Linear needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest check for details."
      />
    );
  }

  return null;
}
