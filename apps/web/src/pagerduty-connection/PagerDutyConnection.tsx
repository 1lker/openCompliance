import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { useScheduledActions } from "../connector-screen/useScheduledActions";
import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { intervalText } from "../connectors/ScheduleDialog";
import { ApiError } from "../shared/apiError";
import { reasonText } from "../test-catalog/display";
import type { CoverageReason } from "../test-catalog/transport";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { ContentStack, Facts } from "../ui/layout";
import { type CheckResult } from "../ui/status/CheckResultBadge";
import { type Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import PagerDutyAccessRegion from "./PagerDutyAccessRegion";
import PagerDutyAuditTrailRegion from "./PagerDutyAuditTrailRegion";
import PagerDutyIncidentsRegion from "./PagerDutyIncidentsRegion";
import PagerDutyNotice, { type RefreshFailure } from "./PagerDutyNotice";
import PagerDutyServicesRegion from "./PagerDutyServicesRegion";
import { pagerDutyConnectionKeys, pagerDutyConnectionQuery } from "./queries";
import {
  AUDIT_TRAIL_RULE_ID,
  INCIDENT_TIMINGS_RULE_ID,
  POST_INCIDENT_REVIEWS_RULE_ID,
  runPagerDutyCheck,
  schedulePagerDutyCheck,
  SERVICE_ONCALL_COVERAGE_RULE_ID,
  type PagerdutyConnection as Connection,
  type PagerdutyTestSummary,
} from "./transport";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

const SHIPPED_TESTS = [
  {
    ruleId: SERVICE_ONCALL_COVERAGE_RULE_ID,
    get title() { return connectorText("providers.pagerduty.pagerdutyServicesHaveActiveOnCallSchedulesAnd"); },
  },
  {
    ruleId: INCIDENT_TIMINGS_RULE_ID,
    get title() { return connectorText("providers.pagerduty.pagerdutyIncidentsRecordAcknowledgementAndResolutionTimes"); },
  },
  {
    ruleId: POST_INCIDENT_REVIEWS_RULE_ID,
    get title() { return connectorText("providers.pagerduty.pagerdutyMajorIncidentsHaveCompletedPostIncidentReviews"); },
  },
  {
    ruleId: AUDIT_TRAIL_RULE_ID,
    get title() { return connectorText("providers.pagerduty.pagerdutyAccountAuditTrailIsEnabledAndReadable"); },
  },
] as const;

type PagerDutyTestRow = {
  ruleId: string;
  title: string;
  result: CheckResult;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<PagerdutyTestSummary["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function pagerDutyReasonText(reasons: readonly CoverageReason[]): string | undefined {
  if (reasons.length === 0) return undefined;
  return reasons
    .map((reason) => (reason === "out_of_licence" ? connectorText("providers.pagerduty.notOnThisPlan") : reasonText([reason])))
    .join(", ");
}

function accountLabel(connection: Connection): string {
  const region = connection.region === "eu" ? connectorText("providers.common.eu") : connectorText("providers.common.us");
  if (connection.subdomain) {
    const host = connection.region === "eu"
      ? `${connection.subdomain}.eu.pagerduty.com`
      : `${connection.subdomain}.pagerduty.com`;
    return `${host} (${region})`;
  }
  if (connection.targetId) {
    return `${connection.targetId.replace(/^https?:\/\//, "")} (${region})`;
  }
  return connectorText("providers.pagerduty.pagerduty", { v0: region });
}

function buildTestRows(connection: Connection): PagerDutyTestRow[] {
  const run = connection.latestRun;
  const byId = new Map((run?.tests ?? []).map((item) => [item.ruleId, item]));
  const rows: PagerDutyTestRow[] = [];
  const seen = new Set<string>();

  for (const shipped of SHIPPED_TESTS) {
    seen.add(shipped.ruleId);
    const live = byId.get(shipped.ruleId);
    if (live && run) {
      rows.push({
        ruleId: live.ruleId,
        title: live.title,
        result: live.outcome,
        coverage: COVERAGE_KINDS[live.coverage],
        coverageReasons: live.coverageReasons,
        checkedAt: run.finishedAt,
        checkId: live.checkId || null,
      });
    } else {
      rows.push({
        ruleId: shipped.ruleId,
        title: shipped.title,
        result: "not_run",
        coverage: null,
        coverageReasons: [],
        checkedAt: null,
        checkId: null,
      });
    }
  }

  for (const live of run?.tests ?? []) {
    if (seen.has(live.ruleId) || !run) continue;
    rows.push({
      ruleId: live.ruleId,
      title: live.title,
      result: live.outcome,
      coverage: COVERAGE_KINDS[live.coverage],
      coverageReasons: live.coverageReasons,
      checkedAt: run.finishedAt,
      checkId: live.checkId || null,
    });
  }

  return rows;
}

function PagerDutyTestsTable({ rows, running }: { rows: readonly PagerDutyTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <ConnectorTestsTable
      label={t("providers.pagerduty.pagerdutyTests")}
      rows={rows}
      running={running}
      reasonOf={(row) => pagerDutyReasonText(row.coverageReasons) ?? null}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.pagerduty.pagerdutyIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To1682");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.pagerduty.pagerdutyIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The PagerDuty account this workspace reads: its four checks, service on-call coverage, incidents, audit trail, and read-only scopes. */
export default function PagerDutyConnection({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("evidence-connectors");

  const queryClient = useQueryClient();
  const query = useQuery(pagerDutyConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? query.error instanceof ApiError && query.error.status === 401
        ? { kind: "loading" }
        : query.error instanceof ApiError && query.error.status === 403
          ? { kind: "unavailable" }
          : { kind: "error" }
      : { kind: "loading" };

  const writeConnection = useCallback((next: Connection) => {
    queryClient.setQueryData(pagerDutyConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: pagerDutyConnectionKeys.connection(access), exact: true });
  }, [access, queryClient]);

  const { headerActions, overlays } = useScheduledActions({
    provider: "pagerduty",
    access,
    connection: query.data,
    run: runPagerDutyCheck,
    schedule: schedulePagerDutyCheck,
    writeConnection,
    refresh,
    scheduleErrorMessage,
    text: {
      started: t("providers.pagerduty.pagerdutyCheckStarted"),
      busy: t("providers.pagerduty.aPagerDutyRunIsAlreadyInProgress"),
      disconnected: t("providers.pagerduty.pagerdutyIsDisconnected"),
      paused: t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis"),
      conflict: t("providers.pagerduty.thePagerDutyCheckCouldNotStartRightNow"),
      missing: t("providers.pagerduty.pagerdutyIsNotConfiguredForThisWorkspace"),
      failed: t("providers.pagerduty.thePagerDutyCheckCouldNotRun"),
      disconnectFailed: t("providers.pagerduty.pagerdutyCouldNotBeDisconnectedTryAgain"),
      connected: t("providers.pagerduty.pagerdutyIsConnectedAgain"),
      reconnectFailed: t("providers.pagerduty.pagerdutyCouldNotBeReconnected"),
      menu: t("providers.pagerduty.pagerdutyConnectionActions"),
      subtitle: t("providers.pagerduty.scheduledRunsReadPagerDutyAtThisIntervalIn"),
      confirm: t("providers.pagerduty.disconnectPagerDuty"),
      hint: t("providers.common.noNewRunStartsIncludingScheduledRunsEvery"),
      runAgain: t("providers.common.runAgain2"),
    },
  });

  const testRows = load.kind === "ready" && load.connection.configured ? buildTestRows(load.connection) : [];

  if (load.kind === "loading") return <WorkspacePending view="pagerduty" />;

  if (load.kind === "unavailable") {
    return (
      <ConnectorScreen provider="pagerduty" denied />
    );
  }

  if (load.kind === "error") {
    return (
      <ConnectorScreen
        provider="pagerduty"
        failure={{
          title: t("providers.pagerduty.couldNotLoadThePagerDutyConnection"),
          description: t("providers.common.theConnectionAndTheLatestResultsCouldNot"),
          onRetry: () => void query.refetch(),
        }}
      />
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <ConnectorScreen
        provider="pagerduty"
        setup={{
          access,
          consequence: t("providers.pagerduty.onCallCoverageIncidentLifecyclePostIncidentReview"),
          permissions: (
            <PagerDutyAccessRegion
              scopes={connection.scopes}
              configured={false}
              authMode={connection.authMode}
              credentialSource={connection.credentialSource}
            />
          ),
        }}
      />
    );
  }

  const { running, disconnected, schedule } = connection;

  const refreshFailure: RefreshFailure | null = query.isRefetchError
    ? {
      loadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      retry: () => void query.refetch(),
    }
    : null;

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.account")}>
          <BreakAtSeparators value={accountLabel(connection)} />
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun
              ? <DateText value={connection.latestRun.finishedAt} withTime />
              : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  return (
    <ConnectorScreen
      provider="pagerduty"
      health={disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={<PagerDutyNotice connection={connection} refreshFailure={refreshFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <ConnectorTestsRegion
        running={running}
        description={t("providers.pagerduty.theFourPagerDutyChecksThatRunOnThis")}
      >
        <PagerDutyTestsTable rows={testRows} running={running} />
      </ConnectorTestsRegion>

      <PagerDutyServicesRegion connection={connection} />

      <PagerDutyIncidentsRegion connection={connection} />

      <PagerDutyAuditTrailRegion connection={connection} />

      <PagerDutyAccessRegion
        scopes={connection.scopes}
        configured
        authMode={connection.authMode}
        credentialSource={connection.credentialSource}
      />
    </ConnectorScreen>
  );
}
