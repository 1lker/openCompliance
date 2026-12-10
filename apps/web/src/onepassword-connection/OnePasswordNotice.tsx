import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  ONEPASSWORD_MFA_RULE_ID,
  ONEPASSWORD_RULE_ID,
  type OnepasswordConnection,
  type OnepasswordFailure,
} from "./transport";

export type DataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retry: () => void;
};

const SECRET_FILE_SETTING = "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

export const PARAMETER_LABELS: Record<string, string> = {
  leaverGraceDays: "Leaver grace period",
  approvedUnmatchedAccounts: "Approved unmatched accounts",
  ssoEnforced: "Unlock with SSO enforced",
};

const FAILURES: Record<OnepasswordFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  secret_unreadable: {
    status: "error",
    title: "The 1Password client secret file could not be read",
    description: (
      <>
        Nothing was read from 1Password. Check that <SettingCode value={SECRET_FILE_SETTING} /> names a readable file on
        the server holding the OAuth client secret, then run again.
      </>
    ),
  },
  token_refused: {
    status: "error",
    title: "1Password refused the OAuth client credentials",
    description: (
      <>
        Nothing was read from 1Password. The OAuth client secret may have been rotated or revoked: replace the server
        secret file at <SettingCode value={SECRET_FILE_SETTING} /> and run again.
      </>
    ),
  },
  rate_limited: {
    status: "warning",
    title: "1Password rate-limited token issuance",
    description: "Nothing was read because 1Password throttled token requests beyond the retry budget. Run again later.",
  },
  token_unavailable: {
    status: "warning",
    title: "1Password could not be reached",
    description: "Nothing was read from the 1Password OAuth token endpoint. Check network reachability to your 1Password region and run again.",
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat.format(names.map((name) => PARAMETER_LABELS[name] ?? name));
}

/** Whether the latest run read 1Password cleanly, but the workspace lacked a complete HR people roster. */
export function isMissingOrIncompleteRoster(connection: OnepasswordConnection): boolean {
  const run = connection.latestRun;
  if (!run || run.failure !== null) return false;
  return (
    connection.health === "verified"
    && !run.assessment.scimUnsupported
    && run.assessment.coverage !== "complete"
    && (!run.assessment.rosterSource || !run.assessment.rosterComplete)
  );
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, token failure, revoked credentials,
 * SCIM unsupported, refused scope, pagination or throttling gaps, missing/incomplete HR people
 * roster, incomplete 1Password listing, missing leaver grace period, or degraded health.
 */
export default function OnePasswordNotice({ connection, dataFailure }: {
  connection: OnepasswordConnection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="1Password data could not be refreshed and the tests catalog could not be loaded"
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
          title="1Password data and the tests catalog could not be refreshed"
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
          title="1Password data could not be refreshed"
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
          description="1Password connection details are shown below, but test catalog links could not be read. Try again."
          endContent={<Button label="Retry" onClick={dataFailure.retry} />}
        />
      );
    }
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="1Password is disconnected"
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

  if (connection.health === "revoked") {
    return (
      <Banner
        status="error"
        role="alert"
        title="1Password credentials were refused"
        description={(
          <>
            Replace the OAuth client secret in <SettingCode value={SECRET_FILE_SETTING} /> on the server, then run again.
          </>
        )}
      />
    );
  }

  const assessment = run?.assessment;
  if (assessment?.scimUnsupported) {
    return (
      <Banner
        status="warning"
        role="alert"
        title="Automated provisioning (SCIM) is active on this 1Password account"
        description="The 1Password Users API is not supported on SCIM-provisioned accounts, so coverage is incomplete and the check recorded insufficient evidence."
      />
    );
  }

  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title="1Password refused a required read scope"
        description={`Grant ${listFormat.format(missingScopes)} to the 1Password OAuth app (no write or vault-item scope is needed), then run again.`}
      />
    );
  }

  if (assessment && assessment.coverage !== "complete") {
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="1Password rate-limited the latest run"
          description="The run stopped before every user and audit event could be read and recorded insufficient evidence. Run again later."
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The 1Password listing ended early"
          description="A pagination error prevented reading the full user list or audit events, so the check recorded insufficient evidence. Run again."
        />
      );
    }
    if (isMissingOrIncompleteRoster(connection)) {
      if (!assessment.rosterSource) {
        return (
          <Banner
            status="warning"
            role="status"
            title="No HR people roster is recorded yet"
            description={(
              <>
                1Password compares vault accounts against the workspace&apos;s shared HR people roster. Connect and run
                an HR connector such as Rippling on{" "}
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
          title={`The latest HR people roster from ${assessment.rosterSource} is incomplete`}
          description={(
            <>
              Workforce enrolment and leaver suspension stay undecided until a complete HR people roster is recorded.
              Check <Link href={views.connectors.href} hasUnderline>Connectors</Link> and run again once the roster
              completes.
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
          title="1Password data could not be read completely"
          description="1Password did not return a complete user listing and 120-day audit event history in the latest run, so the check recorded insufficient evidence. Verify the Account ID and run again."
        />
      );
    }
  }

  if (assessment && assessment.missingParameters.length > 0) {
    const missing = missingParameterNames(assessment.missingParameters);
    return (
      <Banner
        status="warning"
        role="status"
        title={`Set ${missing} before deciding workforce enrolment and leavers`}
        description={(
          <>
            Configure {missing} on{" "}
            <Link href={testRecordHref(ONEPASSWORD_RULE_ID, "settings")} hasUnderline>the test&apos;s Settings page</Link>, then run again.
          </>
        )}
      />
    );
  }

  const mfaAssessment = run?.mfaAssessment;
  if (mfaAssessment && mfaAssessment.missingParameters.length > 0) {
    const missing = missingParameterNames(mfaAssessment.missingParameters);
    return (
      <Banner
        status="warning"
        role="status"
        title={`Set ${missing} before deciding MFA disable events`}
        description={(
          <>
            Confirm whether this account enforces Unlock with SSO on{" "}
            <Link href={testRecordHref(ONEPASSWORD_MFA_RULE_ID, "settings")} hasUnderline>the MFA test&apos;s Settings page</Link>, then run again.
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
        title="1Password needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest check for details."
      />
    );
  }

  return null;
}
