import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { DateText } from "../ui/DateText";
import { views } from "../workspace-nav";
import {
  MONITORED_RULE_ID,
  SLA_RULE_ID,
  type SnykConnection,
  type SnykRun,
  type SnykRunFailure,
} from "./transport";

export type RefreshFailure = {
  loadedAt: string | null;
  retry: () => void;
};

const listFormat = new Intl.ListFormat("en", { type: "conjunction" });

/** Whether a run collected any Snyk organization, target/project, finding, or register-sync data before failing. */
export function hasObservedOrgData(run: SnykRun): boolean {
  return run.orgs.length > 0
    || run.monitored.repositories.some((repo) =>
      repo.orgIds.length > 0 || repo.targetIds.length > 0 || repo.activeProjects > 0 || repo.inactiveProjects > 0)
    || run.sla.openFindings.length > 0
    || run.sla.ignoredIssues.length > 0
    || run.vulnerabilitySync !== null;
}

/** Parameter labels matching `apps/api/crates/snyk/src/snyk/rules.rs`. */
const PARAMETER_NAMES: Record<string, string> = {
  scan_window_days: "Scan freshness window",
  critical_days: "Days to fix a critical finding",
  high_days: "Days to fix a high finding",
  in_scope_repositories: "In-scope repositories",
};

export function parameterLabel(name: string): string {
  return PARAMETER_NAMES[name] ?? name;
}

const FAILURES: Record<SnykRunFailure, { status: "error" | "warning"; title: string; description: string }> = {
  secret_unreadable: {
    status: "error",
    title: "The Snyk API token could not be read",
    description:
      "Nothing was read from Snyk. Have the server administrator check the Snyk API token setup, then run again.",
  },
  token_refused: {
    status: "error",
    title: "Snyk refused the API token",
    description:
      "Nothing was read from Snyk. Confirm the Service Account token belongs to a Snyk Enterprise plan, has not been revoked, and matches the configured Snyk region, then run again.",
  },
  org_not_found: {
    status: "error",
    title: "The pinned Snyk organization could not be found",
    description:
      "Nothing was read from Snyk. Confirm the configured Snyk organization belongs to the configured region and is visible to the Service Account, then run again.",
  },
  unavailable: {
    status: "warning",
    title: "Snyk could not be reached",
    description:
      "Nothing was read from Snyk. Confirm network reachability to Snyk in the configured region and run again.",
  },
};

function missingParameterNotice(connection: SnykConnection): { title: string; description: ReactNode } | null {
  const run = connection.latestRun;
  if (!run) return null;
  const monitoredMissing = run.monitored.missingParameters;
  const slaMissing = run.sla.missingParameters;
  const labels = [...new Set([...monitoredMissing, ...slaMissing].map(parameterLabel))];
  if (labels.length === 0) return null;

  const needsMonitored = monitoredMissing.length > 0;
  const needsSla = slaMissing.length > 0;
  const links = needsMonitored && needsSla ? (
    <>
      <Link href={testRecordHref(MONITORED_RULE_ID, "settings")} hasUnderline>Monitoring settings</Link>
      {" and "}
      <Link href={testRecordHref(SLA_RULE_ID, "settings")} hasUnderline>Deadline settings</Link>
    </>
  ) : needsMonitored ? (
    <Link href={testRecordHref(MONITORED_RULE_ID, "settings")} hasUnderline>Monitoring settings</Link>
  ) : (
    <Link href={testRecordHref(SLA_RULE_ID, "settings")} hasUnderline>Deadline settings</Link>
  );

  return {
    title: `${listFormat.format(labels)} not set`,
    description: (
      <>
        Snyk checks record insufficient evidence until an operator sets the required parameters in {links}.
      </>
    ),
  };
}

/**
 * The single prioritized notice shown above the facts strip (DESIGN.md Pattern 18):
 * refresh failure, disconnected state, credential or region failure, missing permissions,
 * rate limit, pagination gap, source unavailability, degraded health, or unset operator settings.
 */
export default function SnykNotice({ connection, refreshFailure }: {
  connection: SnykConnection;
  refreshFailure: RefreshFailure | null;
}) {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Snyk data could not be refreshed"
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
        role="status"
        title="Snyk is disconnected"
        description={(
          <>
            Scheduled and manual runs are stopped and earlier results stay readable. Reconnect Snyk here or on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run checks again.
          </>
        )}
      />
    );
  }

  const run = connection.latestRun;
  if (run?.failure) {
    const notice = FAILURES[run.failure];
    const description = hasObservedOrgData(run)
      ? run.failure === "token_refused"
        ? "Snyk refused the API token partway through collection. Data read before the refusal is shown below."
        : "Collection stopped partway through. Data read before the interruption is shown below."
      : notice.description;
    return (
      <Banner
        status={notice.status}
        role={notice.status === "error" ? "alert" : "status"}
        title={notice.title}
        description={description}
      />
    );
  }

  if (connection.health === "revoked") {
    return (
      <Banner
        status="error"
        role="alert"
        title="Snyk API token was refused"
        description="Confirm the Service Account token belongs to a Snyk Enterprise plan, has not been revoked, and matches the configured Snyk region, then run again."
      />
    );
  }

  const missingPermissions = connection.permissions
    .filter((item) => item.granted === false)
    .map((item) => item.permission);
  if (missingPermissions.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Snyk refused a read permission"
        description={`Grant ${listFormat.format(missingPermissions)} to the Snyk Service Account, then run again.`}
      />
    );
  }

  const allReasons = new Set([
    ...(connection.healthCoverageReason ? [connection.healthCoverageReason] : []),
    ...(run?.monitored.coverageReasons ?? []),
    ...(run?.sla.coverageReasons ?? []),
  ]);

  if (allReasons.has("rate_limit")) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Snyk rate-limited the latest run"
        description="One or more Snyk listings stopped after hitting request limits and recorded insufficient evidence. Run again later."
      />
    );
  }

  if (allReasons.has("pagination_gap")) {
    return (
      <Banner
        status="warning"
        role="status"
        title="A Snyk listing ended before all pages were read"
        description="Incomplete pagination recorded insufficient evidence rather than passing partial data. Run again to verify full coverage."
      />
    );
  }

  if (allReasons.has("source_unavailable")) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Snyk could not be read completely"
        description="One or more Snyk listings returned an error or incomplete data in the latest run and recorded insufficient evidence. Run again."
      />
    );
  }

  if (connection.health === "degraded") {
    return (
      <Banner
        status="warning"
        role="status"
        title="Snyk needs attention"
        description="The latest run did not complete cleanly. Run again or inspect the latest checks for details."
      />
    );
  }

  const missingSettings = missingParameterNotice(connection);
  if (missingSettings) {
    return (
      <Banner
        status="warning"
        role="status"
        title={missingSettings.title}
        description={missingSettings.description}
      />
    );
  }

  return null;
}
