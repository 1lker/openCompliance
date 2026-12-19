import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { useScheduledActions } from "../connector-screen/useScheduledActions";
import { connectorText } from "../connectors/connectorText";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { hasCompleteCollection, resolveRunOverlappingSettings, resolveRunUnsetSettings } from "../connectors/runCoverage";
import { intervalText } from "../connectors/ScheduleDialog";
import { ApiError } from "../shared/apiError";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, MachineText, Region } from "../ui/layout";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import JiraAccessRegion, { jiraSiteHost } from "./JiraAccessRegion";
import JiraNotice, { ACCESS_PARAMETER_LABELS, jiraSettingsNamed, PARAMETER_LABELS, type DataFailure } from "./JiraNotice";
import JiraTicketsRegion, { approvalSummary, JiraAccessRequestsRegion } from "./JiraTicketsRegion";
import { jiraConnectionKeys, jiraConnectionQuery, jiraTestsQuery } from "./queries";
import {
  JIRA_ACCESS_RULE_ID,
  JIRA_RULE_ID,
  runJiraCheck,
  scheduleJiraCheck,
  type JiraConnection as Connection,
  type JiraRun,
} from "./transport";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type CatalogLoadState = "loading" | "error" | "ready";

const SHIPPED_TESTS = [
  {
    ruleId: JIRA_RULE_ID,
    get title() { return connectorText("providers.jira.jiraCloudChangeApprovals"); },
  },
  {
    ruleId: JIRA_ACCESS_RULE_ID,
    get title() { return connectorText("providers.jira.jiraCloudAccessRequestApprovals"); },
  },
] as const;

type JiraTestRow = {
  ruleId: string;
  title: string;
  summary: string | null;
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  overlappingSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<JiraRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, cloudId: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = cloudId
    ? entry.scopes.filter((scope) => scope.targetId === cloudId)
    : entry.scopes;
  const scopes = matching.length > 0 ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): JiraTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: JiraTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): JiraTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.cloudId);
    const run = connection.latestRun;
    const runCheck = !run
      ? null
      : ruleId === JIRA_RULE_ID
        ? {
          assessment: run.assessment,
          checkId: run.checkId || null,
          overlappingKeys: ["approved_statuses", "implemented_statuses"] as const,
          parameterLabels: PARAMETER_LABELS,
        }
        : ruleId === JIRA_ACCESS_RULE_ID && run.accessRequests
          ? {
            assessment: run.accessRequests.assessment,
            checkId: run.accessRequests.checkId || null,
            overlappingKeys: ["approved_statuses", "granted_statuses"] as const,
            parameterLabels: ACCESS_PARAMETER_LABELS,
          }
          : null;
    const summary = runCheck
      && run
      && run.failure === null
      && hasCompleteCollection(runCheck.assessment)
      && runCheck.assessment.sampledTickets > 0
      ? approvalSummary(runCheck.assessment)
      : null;
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (run && runCheck && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && ((runCheck.checkId !== null && scope.checkId === runCheck.checkId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary,
        status: "ready",
        result: runCheck.assessment.outcome,
        coverage: COVERAGE_KINDS[runCheck.assessment.coverage],
        coverageReasons: runCheck.assessment.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          runCheck.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          runCheck.assessment.missingParameters,
          (name) => runCheck.parameterLabels[name] ?? name,
        ),
        overlappingSettings: resolveRunOverlappingSettings(
          runCheck.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          runCheck.overlappingKeys,
          (name) => runCheck.parameterLabels[name] ?? name,
        ),
        checkedAt: run.finishedAt,
        checkId: runCheck.checkId ?? (scopeMatchesRun ? (scope?.checkId ?? null) : null),
      };
    }

    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary: null,
        status: "ready",
        result: scope.result,
        coverage: COVERAGE_KINDS[scope.coverage],
        coverageReasons: scope.coverageReasons,
        unsetSettings: scope.unsetSettings,
        overlappingSettings: scope.overlappingSettings,
        checkedAt: scope.checkedAt,
        checkId: scope.checkId,
      };
    }

    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summary: null,
        status: catalogState === "loading" ? "loading" : "unavailable",
        result: null,
        coverage: null,
        coverageReasons: [],
        checkedAt: null,
        checkId: null,
      };
    }

    return {
      ruleId,
      title: entry?.title ?? fallbackTitle,
      summary: null,
      status: "ready",
      result: "not_run",
      coverage: null,
      coverageReasons: [],
      checkedAt: null,
      checkId: null,
    };
  };

  for (const known of SHIPPED_TESTS) {
    seen.add(known.ruleId);
    rows.push(toRow(known.ruleId, known.title));
  }
  for (const entry of entries ?? []) {
    if (entry.provider === "jira" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

function JiraTestsTable({ rows, running, settingsNamed }: {
  rows: readonly JiraTestRow[];
  running: boolean;
  /** The tests whose unset or overlapping settings the page's notice names. */
  settingsNamed: ReadonlySet<string>;
}) {
  const { t } = useTranslation("evidence-connectors");
  return (
    <ConnectorTestsTable
      label={t("providers.jira.jiraCloudTests")}
      rows={rows}
      running={running}
      settingsNamed={(ruleId) => settingsNamed.has(ruleId)}
    />
  );
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.jira.jiraCloudIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To1682");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.jira.jiraCloudIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The Jira Cloud site this workspace reads: its approval tests, sampled tickets, and read-only scopes. */
export default function JiraConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");

  const queryClient = useQueryClient();
  const query = useQuery(jiraConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? query.error instanceof ApiError && query.error.status === 401
        ? { kind: "loading" }
        : query.error instanceof ApiError && query.error.status === 403
          ? { kind: "unavailable" }
          : { kind: "error" }
      : { kind: "loading" };

  const configured = load.kind === "ready" && load.connection.configured;
  const testsQuery = useQuery(jiraTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const isRunning = query.data?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({ queryKey: jiraConnectionKeys.tests(access), exact: true });
    }
    wasRunning.current = isRunning;
  }, [access, isRunning, queryClient]);

  const { isError: connectionErrored, refetch: refetchConnection } = query;
  const { isError: testsErrored, refetch: refetchTests } = testsQuery;
  const retryFailed = useCallback(() => {
    if (connectionErrored) void refetchConnection();
    if (testsErrored) void refetchTests();
  }, [connectionErrored, refetchConnection, testsErrored, refetchTests]);

  const writeConnection = useCallback((next: Connection) => {
    queryClient.setQueryData(jiraConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: jiraConnectionKeys.connection(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: jiraConnectionKeys.tests(access), exact: true });
  }, [access, queryClient]);

  const { headerActions, overlays } = useScheduledActions({
    provider: "jira",
    access,
    connection: query.data,
    run: runJiraCheck,
    schedule: scheduleJiraCheck,
    writeConnection,
    refresh,
    scheduleErrorMessage,
    text: {
      started: t("providers.jira.jiraCloudCheckStarted"),
      busy: t("providers.jira.aJiraCloudRunIsAlreadyInProgress"),
      disconnected: t("providers.jira.jiraCloudIsDisconnected"),
      paused: t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis"),
      conflict: t("providers.jira.theJiraCloudCheckCouldNotStartRight"),
      missing: t("providers.jira.jiraCloudIsNotConfiguredForThisWorkspace"),
      failed: t("providers.jira.theJiraCloudCheckCouldNotRun"),
      disconnectFailed: t("providers.jira.jiraCloudCouldNotBeDisconnectedTryAgain"),
      connected: t("providers.jira.jiraCloudIsConnectedAgain"),
      reconnectFailed: t("providers.jira.jiraCloudCouldNotBeReconnectedTryAgain"),
      menu: t("providers.jira.jiraCloudConnectionActions"),
      subtitle: t("providers.jira.scheduledRunsReadJiraCloudAtThisInterval"),
      confirm: t("providers.jira.disconnectJiraCloud"),
      hint: t("providers.common.noNewRunStartsIncludingScheduledRunsEvery"),
      runAgain: t("providers.common.runAgain2"),
    },
  });

  const testRows = load.kind === "ready" && load.connection.configured
    ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
    : [];

  if (load.kind === "loading") return <WorkspacePending view="jira" />;

  if (load.kind === "unavailable") {
    return (
      <ConnectorScreen provider="jira" denied />
    );
  }

  if (load.kind === "error") {
    return (
      <ConnectorScreen
        provider="jira"
        failure={{
          title: t("providers.jira.couldNotLoadTheJiraCloudConnection"),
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
        provider="jira"
        setup={{
          access,
          consequence: t("providers.jira.changeAndAccessApprovalChecksCannotRunUntil"),
          permissions: (
            <JiraAccessRegion
              scopes={connection.scopes}
              authMode={connection.authMode}
              cloudId={connection.cloudId}
              siteUrl={connection.siteUrl}
              configured={false}
              description={t("providers.jira.readOnlyAtlassianCloudAPIScopesRequiredTo")}
            />
          ),
        }}
      />
    );
  }

  const { running, disconnected, schedule } = connection;

  const connectionRefetchFailed = query.isRefetchError;
  const testsRefetchFailed = testsQuery.isRefetchError;
  const testsLoadFailed = catalogState === "error";
  const dataFailure: DataFailure | null = connectionRefetchFailed || testsRefetchFailed || testsLoadFailed
    ? {
      connectionRefetchFailed,
      connectionLoadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
      testsLoadFailed,
      testsRefetchFailed,
      testsLoadedAt: testsQuery.dataUpdatedAt > 0 ? new Date(testsQuery.dataUpdatedAt).toISOString() : null,
      retry: retryFailed,
    }
    : null;
  const settingsNamed = jiraSettingsNamed(connection, dataFailure);

  const siteHost = jiraSiteHost(connection.siteUrl);
  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.jira.site")}>
          {siteHost ? (
            <MachineText><BreakAtSeparators value={siteHost} /></MachineText>
          ) : connection.cloudId ? (
            <Identifier value={connection.cloudId} label={t("providers.jira.cloudID2")} />
          ) : (
            t("providers.common.notAvailable")
          )}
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
      provider="jira"
      health={disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={<JiraNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={t("providers.jira.theJiraCloudChecksThatRunOnThis")}
      >
        <JiraTestsTable rows={testRows} running={running} settingsNamed={settingsNamed} />
      </Region>

      <JiraTicketsRegion connection={connection} settingsNamed={settingsNamed.has(JIRA_RULE_ID)} />

      <JiraAccessRequestsRegion connection={connection} settingsNamed={settingsNamed.has(JIRA_ACCESS_RULE_ID)} />

      <JiraAccessRegion
        scopes={connection.scopes}
        authMode={connection.authMode}
        cloudId={connection.cloudId}
        siteUrl={connection.siteUrl}
        configured
        description={t("providers.jira.readOnlyAtlassianCloudAPIScopesUsedOn")}
      />
    </ConnectorScreen>
  );
}
