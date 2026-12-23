import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { Banner } from "@astryxdesign/core/Banner";
import type { ReactNode } from "react";
import { testRecordHref } from "../test-catalog/route";
import { PageFailure } from "../ui/layout";
import { views } from "../workspace-nav";
import {
  MONITORED_RULE_ID,
  SLA_RULE_ID,
  type SnykConnection,
  type SnykRun,
  type SnykRunFailure,
} from "./transport";
import { TextLink } from "../ui/layout/TextLink";
import { sourceNotRead } from "../connectors/connectionState";

export type RefreshFailure = {
  loadedAt: string | null;
  retry: () => void;
};

const listFormat = () => new Intl.ListFormat(i18n.language, { type: "conjunction" });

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
  get scan_window_days() { return connectorText("providers.snyk.scanFreshnessWindow"); },
  get critical_days() { return connectorText("providers.snyk.daysToFixACriticalFinding"); },
  get high_days() { return connectorText("providers.snyk.daysToFixAHighFinding"); },
  get in_scope_repositories() { return connectorText("providers.snyk.inScopeRepositories"); },
};

export function parameterLabel(name: string): string {
  return PARAMETER_NAMES[name] ?? name;
}

const FAILURES: Record<SnykRunFailure, { status: "error" | "warning"; title: string; description: string }> = {
  secret_unreadable: {
    status: "error",
    get title() { return connectorText("providers.snyk.theSnykAPITokenCouldNotBeRead"); },
    get description() { return connectorText("providers.snyk.nothingWasReadFromSnykHaveTheServer"); },
  },
  token_refused: {
    status: "error",
    get title() { return connectorText("providers.snyk.snykRefusedTheAPIToken"); },
    get description() { return connectorText("providers.snyk.nothingWasReadFromSnykConfirmTheService"); },
  },
  org_not_found: {
    status: "error",
    get title() { return connectorText("providers.snyk.thePinnedSnykOrganizationCouldNotBeFound"); },
    get description() { return connectorText("providers.snyk.nothingWasReadFromSnykConfirmTheConfigured"); },
  },
  unavailable: {
    status: "warning",
    get title() { return connectorText("providers.snyk.snykCouldNotBeReached"); },
    get description() { return connectorText("providers.snyk.nothingWasReadFromSnykCheckThatThis"); },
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
      <TextLink href={testRecordHref(MONITORED_RULE_ID, "settings")}>{connectorText("providers.snyk.monitoringSettings")}</TextLink>
      {connectorText("providers.common.and2")}
      <TextLink href={testRecordHref(SLA_RULE_ID, "settings")}>{connectorText("providers.snyk.deadlineSettings")}</TextLink>
    </>
  ) : needsMonitored ? (
    <TextLink href={testRecordHref(MONITORED_RULE_ID, "settings")}>{connectorText("providers.snyk.monitoringSettings")}</TextLink>
  ) : (
    <TextLink href={testRecordHref(SLA_RULE_ID, "settings")}>{connectorText("providers.snyk.deadlineSettings")}</TextLink>
  );

  return {
    title: connectorText("providers.common.notSet2", { v0: listFormat().format(labels) }),
    description: (
      <>
        {connectorText("providers.snyk.snykChecksRecordInsufficientEvidenceUntilAnOperator")} {links}.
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
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.snyk.snykDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt ?? undefined}
        description={refreshFailure.loadedAt ? undefined : t("providers.common.tryAgain")}
        onRetry={refreshFailure.retry}
      />
    );
  }

  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.snyk.snykIsDisconnected2")}
        description={(
          <>
            {t("providers.snyk.scheduledAndManualRunsAreStoppedAndEarlier")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink> {t("providers.common.toRunChecksAgain")}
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
        ? t("providers.snyk.snykRefusedTheAPITokenPartwayThroughCollection")
        : t("providers.snyk.collectionStoppedPartwayThroughDataReadBeforeThe")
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
        title={t("providers.snyk.snykAPITokenWasRefused")}
        description={t("providers.snyk.confirmTheServiceAccountTokenBelongsToA")}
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
        title={t("providers.snyk.snykRefusedAReadPermission")}
        description={t("providers.snyk.grantToTheSnykServiceAccountThenRun", { v0: listFormat().format(missingPermissions) })}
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
        title={t("providers.snyk.snykRateLimitedTheLatestRun")}
        description={t("providers.snyk.oneOrMoreSnykListingsStoppedAfterHitting")}
      />
    );
  }

  if (allReasons.has("pagination_gap")) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.snyk.snykStoppedBeforeSendingEveryPage")}
        description={t("providers.snyk.notEveryPageCouldBeReadSoThe")}
      />
    );
  }

  if (sourceNotRead([...allReasons])) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.snyk.snykCouldNotBeReadCompletely")}
        description={t("providers.snyk.oneOrMoreSnykListingsReturnedAnError")}
      />
    );
  }

  if (connection.health === "degraded") {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.snyk.snykNeedsAttention")}
        description={t("providers.snyk.theLatestRunDidNotCompleteCleanlyRun")}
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
