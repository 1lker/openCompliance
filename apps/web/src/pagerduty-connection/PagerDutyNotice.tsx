import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ReactNode } from "react";
import { DateText } from "../ui/DateText";
import { SettingCode } from "../ui/layout";
import type { PagerdutyAuthMode, PagerdutyConnection, PagerdutyRunFailure } from "./transport";

export type RefreshFailure = {
  loadedAt: string | null;
  retry: () => void;
};

const API_KEY_FILE_SETTING = "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE";
const OAUTH_SECRET_FILE_SETTING = "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE";
const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

function secretSettingFor(authMode: PagerdutyAuthMode | null): string {
  return authMode === "oauth_app" ? OAUTH_SECRET_FILE_SETTING : API_KEY_FILE_SETTING;
}

function failureNotice(
  failure: PagerdutyRunFailure,
  authMode: PagerdutyAuthMode | null,
): { status: "error" | "warning"; title: string; description: ReactNode } {
  const setting = secretSettingFor(authMode);
  switch (failure) {
    case "secret_unreadable":
      return {
        status: "error",
        title: "The PagerDuty credential file could not be read",
        description: (
          <>
            Nothing was read from PagerDuty. Check that <SettingCode value={setting} /> names a readable server secret
            file holding the {authMode === "oauth_app" ? "OAuth client secret" : "read-only API key"}, then run again.
          </>
        ),
      };
    case "token_refused":
      return {
        status: "error",
        title: "PagerDuty refused the credentials",
        description: (
          <>
            Nothing was read from PagerDuty. The credential may have been rotated or revoked: replace the server secret
            file at <SettingCode value={setting} /> and run again.
          </>
        ),
      };
    case "rate_limited":
      return {
        status: "warning",
        title: "PagerDuty rate-limited token issuance",
        description: "Nothing was read because PagerDuty throttled requests beyond the retry budget. Run again later.",
      };
    case "token_unavailable":
      return {
        status: "warning",
        title: "PagerDuty could not be reached",
        description: "Nothing was read from PagerDuty. Check network reachability to PagerDuty and run again.",
      };
  }
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh failure, disconnected state, credential/token failure, revoked credentials, missing scopes,
 * plan-gated features ("not on this plan"), rate-limit/pagination/availability gaps, or degraded health.
 */
export default function PagerDutyNotice({ connection, refreshFailure }: {
  connection: PagerdutyConnection;
  refreshFailure: RefreshFailure | null;
}) {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="PagerDuty data could not be refreshed"
        description={refreshFailure.loadedAt
          ? <>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>
          : "Try again."}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />}
      />
    );
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        title="PagerDuty is disconnected"
        description="Scheduled and manual runs are stopped. Every earlier run, check and receipt stays readable and exportable."
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = failureNotice(run.failure, connection.authMode);
    return (
      <Banner
        status={notice.status}
        role={notice.status === "error" ? "alert" : "status"}
        title={notice.title}
        description={notice.description}
      />
    );
  }

  if (connection.health === "revoked") {
    const setting = secretSettingFor(connection.authMode);
    return (
      <Banner
        status="error"
        role="alert"
        title="PagerDuty credentials were refused"
        description={(
          <>
            Replace the credential in <SettingCode value={setting} /> on the server, then run again.
          </>
        )}
      />
    );
  }

  const missingScopes = connection.scopes
    .filter((scope) => scope.state === "missing")
    .map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="alert"
        title="PagerDuty refused a read scope"
        description={`Grant ${listFormat.format(missingScopes)} (read-only; no write scope is needed), then run again.`}
      />
    );
  }

  if (run) {
    const allReasons = new Set([
      ...run.serviceCoverage.coverageReasons,
      ...run.incidentTimings.coverageReasons,
      ...run.postIncidentReviews.coverageReasons,
      ...run.auditTrail.coverageReasons,
    ]);

    if (allReasons.has("rate_limit")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="PagerDuty rate-limited the latest run"
          description="One or more PagerDuty listings stopped after hitting rate limits and recorded insufficient evidence. Run again later."
        />
      );
    }

    if (allReasons.has("pagination_gap")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="A PagerDuty listing ended before all pages were read"
          description="Incomplete pagination recorded insufficient evidence rather than passing partial data. Run again to verify full coverage."
        />
      );
    }

    const planGatedFeatures: string[] = [];
    if (run.postIncidentReviews.planGated) planGatedFeatures.push("Post-Incident Reviews");
    if (run.auditTrail.planGated) planGatedFeatures.push("Audit Trail");
    if (planGatedFeatures.length > 0) {
      const joined = listFormat.format(planGatedFeatures);
      const plural = planGatedFeatures.length > 1;
      return (
        <Banner
          status="warning"
          role="status"
          title={`${joined} ${plural ? "are" : "is"} not on this plan`}
          description={`${joined} ${plural ? "are" : "is"} not on this PagerDuty plan, so ${plural ? "those checks record" : "that check records"} insufficient evidence and never pass by default.`}
        />
      );
    }

    if (allReasons.has("source_unavailable")) {
      return (
        <Banner
          status="warning"
          role="status"
          title="PagerDuty could not be read completely"
          description="One or more PagerDuty endpoints returned an error or incomplete data in the latest run and recorded insufficient evidence. Run again."
        />
      );
    }
  }

  if (connection.health === "degraded") {
    return (
      <Banner
        status="warning"
        role="status"
        title="PagerDuty needs attention"
        description="The latest attempt did not complete cleanly. Run again or inspect the latest checks for details."
      />
    );
  }

  return null;
}
