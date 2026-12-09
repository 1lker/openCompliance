import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { hasCompleteCollection } from "../connectors/runCoverage";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  isAnonymizedOrUnidentifiableResponse,
  isMissingOrIncompleteRoster,
  parameterLabel,
  type DataFailure,
} from "./knowbe4Meta";
import {
  TRAINING_COMPLETION_RULE_ID,
  type Knowbe4Connection,
  type Knowbe4RunFailure,
} from "./transport";

const API_KEY_FILE_SETTING = "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

const FAILURES: Record<Knowbe4RunFailure, { status: "error" | "warning"; title: string; description: ReactNode }> = {
  secret_unreadable: {
    status: "error",
    title: "The KnowBe4 Reporting API key file could not be read",
    description: (
      <>
        Nothing was read from KnowBe4. Check that <SettingCode value={API_KEY_FILE_SETTING} /> names a readable file
        on the server holding the read-only Reporting API Bearer token, then run again.
      </>
    ),
  },
};

function missingParameterNames(names: readonly string[]): string {
  return listFormat.format(names.map(parameterLabel));
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh/catalog failures, disconnected state, unreadable key file, refused endpoint scope,
 * rate limit, pagination gap, revoked token, plan/licence exclusion, missing/incomplete HR roster,
 * anonymized console or source unavailability, unset test settings, degraded health, or empty active roster.
 */
export default function KnowBe4Notice({ connection, dataFailure }: {
  connection: Knowbe4Connection;
  dataFailure: DataFailure | null;
}) {
  if (dataFailure) {
    if (dataFailure.connectionRefetchFailed && dataFailure.testsLoadFailed) {
      return (
        <Banner
          status="error"
          role="alert"
          title="KnowBe4 data could not be refreshed and the tests catalog could not be loaded"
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
          title="KnowBe4 data and the tests catalog could not be refreshed"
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
          title="KnowBe4 data could not be refreshed"
          description={dataFailure.connectionLoadedAt
            ? <>Showing connection results loaded at <DateText value={dataFailure.connectionLoadedAt} withTime />.</>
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
          description="KnowBe4 connection details are shown below, but test catalog links could not be read. Try again."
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
        title="KnowBe4 is disconnected"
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
        role="status"
        title="KnowBe4 refused a required Reporting API read endpoint"
        description={`Confirm the token is a KnowBe4 Reporting API Bearer token with read access to ${listFormat.format(missingScopes)} (never a User Event API key), then run again.`}
      />
    );
  }

  const revokedBanner = (
    <Banner
      status="error"
      role="alert"
      title="KnowBe4 refused the Reporting API Bearer token"
      description={(
        <>
          Replace the read-only Reporting API Bearer token in <SettingCode value={API_KEY_FILE_SETTING} /> on the
          server (never a User Event API key), then run again.
        </>
      )}
    />
  );

  const assessment = run?.assessment;
  if (assessment && !hasCompleteCollection(assessment)) {
    if (assessment.coverageReasons.includes("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="KnowBe4 rate-limited the Reporting API listing"
          description="The run stopped before every user, campaign, and enrolment could be listed and recorded insufficient evidence. Wait and run again later."
        />
      );
    }
    if (assessment.coverageReasons.includes("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="The KnowBe4 listing ended early"
          description="A cursor pagination gap prevented reading every KnowBe4 user, campaign, or enrolment, so training completion recorded insufficient evidence. Run again."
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
          title="KnowBe4 Reporting API is not included in this subscription plan"
          description="Reporting API access requires KnowBe4 Platinum, Diamond, SAT Foundation, or SAT Advanced. Training completion stays insufficient evidence until Reporting API access is enabled."
        />
      );
    }
    if (isMissingOrIncompleteRoster(connection)) {
      if (!assessment.rosterSource) {
        return (
          <Banner
            status="warning"
            role="status"
            title="No HR roster is recorded yet"
            description={(
              <>
                KnowBe4 compares training enrolments against the workspace&apos;s HR people roster. Connect and run an
                HR connector such as Rippling on{" "}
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
          title={`The latest HR roster from ${assessment.rosterSource} is incomplete`}
          description={(
            <>
              Training completion stays undecided until a complete HR roster is recorded. Check{" "}
              <Link href={views.connectors.href} hasUnderline>Connectors</Link> and run again once the roster completes.
            </>
          )}
        />
      );
    }
    if (isAnonymizedOrUnidentifiableResponse(connection)) {
      return (
        <Banner
          status="warning"
          role="status"
          title="KnowBe4 returned anonymized or unidentifiable records"
          description="Active KnowBe4 users or training enrolments arrived without identifiable emails or user IDs, so population completeness could not be verified. Training completion stays insufficient evidence."
        />
      );
    }
    if (assessment.coverageReasons.includes("missing_permission")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="KnowBe4 refused access to the Reporting API"
          description="Confirm the server secret file holds a KnowBe4 Reporting API Bearer token (never a User Event API key) with read access on this account, then run again."
        />
      );
    }
    if (assessment.coverageReasons.includes("source_unavailable")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="KnowBe4 records could not be read completely"
          description="KnowBe4 did not return a complete user, campaign, and enrolment listing in the latest run, so training completion recorded insufficient evidence. Run again."
        />
      );
    }
  }

  if (assessment && assessment.missingParameters.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`Set ${missingParameterNames(assessment.missingParameters)} before deciding training completion`}
        description={(
          <>
            KnowBe4 defines no default training window, onboarding grace, or exclusions. Configure these parameters on{" "}
            <Link href={testRecordHref(TRAINING_COMPLETION_RULE_ID, "settings")} hasUnderline>
              the test&apos;s Settings tab
            </Link>
            , then run again.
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
        title="KnowBe4 needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest check for details."
      />
    );
  }

  if (assessment && assessment.inScope === 0 && assessment.outcome === "insufficient_evidence") {
    return (
      <Banner
        status="warning"
        role="status"
        title="No active HR roster people were in scope"
        description="The latest HR roster contained no active non-excluded people, so training completion recorded insufficient evidence."
      />
    );
  }

  return null;
}
