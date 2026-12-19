import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { useScheduledActions } from "../connector-screen/useScheduledActions";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { ConnectorTestsTable } from "../connectors/ConnectorTestsTable";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { hasCompleteCollection, resolveRunUnsetSettings } from "../connectors/runCoverage";
import { intervalText } from "../connectors/ScheduleDialog";
import { ApiError } from "../shared/apiError";
import type { CoverageReason, TestCatalogEntry, TestScopeState } from "../test-catalog/transport";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Region } from "../ui/layout";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { Coverage } from "../ui/status/CoverageText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import OnePasswordAccessRegion, { onePasswordRegionLabel } from "./OnePasswordAccessRegion";
import OnePasswordMfaRegion from "./OnePasswordMfaRegion";
import OnePasswordNotice, {
  PARAMETER_LABELS,
  type DataFailure,
} from "./OnePasswordNotice";
import OnePasswordPeopleRegion from "./OnePasswordPeopleRegion";
import { onePasswordConnectionKeys, onePasswordConnectionQuery, onePasswordTestsQuery } from "./queries";
import {
  ONEPASSWORD_MFA_RULE_ID,
  ONEPASSWORD_RULE_ID,
  runOnePasswordCheck,
  scheduleOnePasswordCheck,
  type OnepasswordConnection as Connection,
  type OnepasswordRun,
} from "./transport";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type CatalogLoadState = "loading" | "error" | "ready";

const SHIPPED_TESTS = [
  {
    ruleId: ONEPASSWORD_RULE_ID,
    get title() { return connectorText("providers.onepassword.1passwordWorkforceEnrollmentAndLeaverSuspension"); },
  },
  {
    ruleId: ONEPASSWORD_MFA_RULE_ID,
    get title() { return connectorText("providers.onepassword.1passwordActiveAccountsHaveNoUnremediatedMFADisable"); },
  },
] as const;

type OnePasswordTestRow = {
  ruleId: string;
  title: string;
  summaryParts: readonly string[];
  status: "ready" | "loading" | "unavailable";
  result: CheckResult | null;
  coverage: Coverage | null;
  coverageReasons: CoverageReason[];
  unsetSettings?: readonly string[];
  checkedAt: string | null;
  checkId: string | null;
};

const COVERAGE_KINDS: Record<OnepasswordRun["assessment"]["coverage"], Coverage> = {
  complete: "covered",
  partial: "partial",
  unknown: "not_assessed",
};

function timestampMs(value: string): number {
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? Number.NEGATIVE_INFINITY : parsed;
}

function latestScope(entry: TestCatalogEntry | undefined, accountId: string | null): TestScopeState | undefined {
  if (!entry || entry.scopes.length === 0) return undefined;
  const matching = accountId
    ? entry.scopes.filter((scope) => scope.targetId === accountId)
    : entry.scopes;
  const scopes = matching.length > 0 ? matching : entry.scopes;
  return [...scopes].sort((a, b) => timestampMs(a.checkedAt) - timestampMs(b.checkedAt)).at(-1);
}

function buildTestRows(
  connection: Connection,
  entries: readonly TestCatalogEntry[] | undefined,
  catalogState: CatalogLoadState,
): OnePasswordTestRow[] {
  const byId = new Map((entries ?? []).map((entry) => [entry.ruleId, entry]));
  const seen = new Set<string>();
  const rows: OnePasswordTestRow[] = [];

  const toRow = (ruleId: string, fallbackTitle: string): OnePasswordTestRow => {
    const entry = byId.get(ruleId);
    const scope = latestScope(entry, connection.accountId);
    const run = connection.latestRun;
    const isEnrolmentRule = ruleId === ONEPASSWORD_RULE_ID;
    const isMfaRule = ruleId === ONEPASSWORD_MFA_RULE_ID;
    const summaryParts: string[] = [];
    if (isEnrolmentRule && run && run.failure === null && hasCompleteCollection(run.assessment)) {
      if (run.assessment.activePeople > 0) {
        summaryParts.push(connectorText("providers.onepassword.ofActiveEnrolled", { v0: connectorCount(run.assessment.activeEnrolled), v1: connectorCount(run.assessment.activePeople) }));
      }
      if (run.assessment.leaversTotal > 0) {
        summaryParts.push(connectorText("providers.onepassword.ofLeaversSuspendedOrAbsent", { v0: connectorCount(run.assessment.leaversSatisfied), v1: connectorCount(run.assessment.leaversTotal) }));
      }
      if ((run.assessment.unmatchedActiveUnapproved ?? 0) > 0) {
        const count = run.assessment.unmatchedActiveUnapproved ?? 0;
        summaryParts.push(connectorText("providers.onepassword.unapprovedUnmatchedAccounts", { count, amount: connectorCount(count) }));
      }
    }
    if (isMfaRule && run && run.failure === null && run.mfaAssessment && hasCompleteCollection(run.mfaAssessment)) {
      const mfa = run.mfaAssessment;
      if (mfa.outcome === "not_applicable") {
        summaryParts.push(connectorText("providers.onepassword.unlockWithSSOEnforced"));
      } else if (mfa.activeMfaDisabled > 0) {
        summaryParts.push(
          connectorText("providers.onepassword.activeAccountsWithMFAStillDisabled", { count: mfa.activeMfaDisabled, amount: connectorCount(mfa.activeMfaDisabled) }),
        );
      } else if (mfa.unattributedUserMfaDisableEvents > 0) {
        summaryParts.push(
          connectorText("providers.onepassword.unmatchedMFADisableEvents", { count: mfa.unattributedUserMfaDisableEvents, amount: connectorCount(mfa.unattributedUserMfaDisableEvents) }),
        );
      } else if (mfa.undecided === 0 && mfa.activeAccounts > 0) {
        summaryParts.push(connectorText("providers.onepassword.ofActiveClean", { v0: connectorCount(mfa.activeClean) + mfa.activeReenrolled, v1: connectorCount(mfa.activeAccounts) }));
      }
    }
    const runFinishedAt = run ? timestampMs(run.finishedAt) : Number.NEGATIVE_INFINITY;

    if (isEnrolmentRule && run && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const scopeMatchesRun = scope !== undefined
        && ((run.checkId !== "" && scope.checkId === run.checkId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summaryParts,
        status: "ready",
        result: run.assessment.outcome,
        coverage: COVERAGE_KINDS[run.assessment.coverage],
        coverageReasons: run.assessment.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          run.assessment.coverageReasons,
          scope,
          scopeMatchesRun,
          run.assessment.missingParameters,
          (name) => PARAMETER_LABELS[name] ?? name,
        ),
        checkedAt: run.finishedAt,
        checkId: run.checkId || null,
      };
    }

    if (isMfaRule && run && run.mfaAssessment && (!scope || runFinishedAt >= timestampMs(scope.checkedAt))) {
      const mfa = run.mfaAssessment;
      const scopeMatchesRun = scope !== undefined
        && ((run.mfaCheckId !== null && run.mfaCheckId !== "" && scope.checkId === run.mfaCheckId)
          || (Number.isFinite(runFinishedAt) && timestampMs(scope.checkedAt) === runFinishedAt));
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summaryParts,
        status: "ready",
        result: mfa.outcome,
        coverage: COVERAGE_KINDS[mfa.coverage],
        coverageReasons: mfa.coverageReasons,
        unsetSettings: resolveRunUnsetSettings(
          mfa.coverageReasons,
          scope,
          scopeMatchesRun,
          mfa.missingParameters,
          (name) => PARAMETER_LABELS[name] ?? name,
        ),
        checkedAt: run.finishedAt,
        checkId: run.mfaCheckId || null,
      };
    }

    if (scope) {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summaryParts: [],
        status: "ready",
        result: scope.result,
        coverage: COVERAGE_KINDS[scope.coverage],
        coverageReasons: scope.coverageReasons,
        unsetSettings: scope.unsetSettings,
        checkedAt: scope.checkedAt,
        checkId: scope.checkId,
      };
    }

    if (catalogState !== "ready") {
      return {
        ruleId,
        title: entry?.title ?? fallbackTitle,
        summaryParts: [],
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
      summaryParts: [],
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
    if (entry.provider === "onepassword" && !seen.has(entry.ruleId)) {
      seen.add(entry.ruleId);
      rows.push(toRow(entry.ruleId, entry.title));
    }
  }
  return rows;
}

function OnePasswordTestsTable({ rows, running }: { rows: readonly OnePasswordTestRow[]; running: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  return <ConnectorTestsTable label={t("providers.onepassword.1passwordTests")} rows={rows.map((row) => ({ ...row, facts: row.summaryParts }))} running={running} />;
}

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") return connectorText("providers.onepassword.1passwordIsDisconnected");
    if (error.code === "invalid_schedule_interval") return connectorText("providers.common.enterAWholeNumberFrom1To1682");
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.onepassword.1passwordIsNotConfiguredForThisWorkspace");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

/** The 1Password account this workspace reads: its test, workforce enrolment and leaver results, and read-only scopes. */
export default function OnePasswordConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const { t } = useTranslation("evidence-connectors");

  const queryClient = useQueryClient();
  const query = useQuery(onePasswordConnectionQuery(access));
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
  const testsQuery = useQuery(onePasswordTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const isRunning = query.data?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({ queryKey: onePasswordConnectionKeys.tests(access), exact: true });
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
    queryClient.setQueryData(onePasswordConnectionKeys.connection(access), next);
  }, [access, queryClient]);

  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: onePasswordConnectionKeys.connection(access), exact: true });
    void queryClient.invalidateQueries({ queryKey: onePasswordConnectionKeys.tests(access), exact: true });
  }, [access, queryClient]);

  const { headerActions, overlays } = useScheduledActions({
    provider: "onepassword",
    access,
    connection: query.data,
    run: runOnePasswordCheck,
    schedule: scheduleOnePasswordCheck,
    writeConnection,
    refresh,
    scheduleErrorMessage,
    text: {
      started: t("providers.onepassword.1passwordCheckStarted"),
      busy: t("providers.onepassword.a1PasswordRunIsAlreadyInProgress"),
      disconnected: t("providers.onepassword.1passwordIsDisconnected"),
      paused: t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis"),
      conflict: t("providers.onepassword.the1PasswordCheckCouldNotStartRightNow"),
      missing: t("providers.onepassword.1passwordIsNotConfiguredForThisWorkspace"),
      failed: t("providers.onepassword.the1PasswordCheckCouldNotRun"),
      disconnectFailed: t("providers.onepassword.1passwordCouldNotBeDisconnectedTryAgain"),
      connected: t("providers.onepassword.1passwordIsConnectedAgain"),
      reconnectFailed: t("providers.onepassword.1passwordCouldNotBeReconnectedTryAgain"),
      menu: t("providers.onepassword.1passwordConnectionActions"),
      subtitle: t("providers.onepassword.scheduledRunsRead1PasswordAtThisIntervalIn"),
      confirm: t("providers.onepassword.disconnect1Password"),
      hint: t("providers.common.noNewRunStartsIncludingScheduledRunsEvery"),
      runAgain: t("providers.common.runAgain2"),
    },
  });

  const testRows = load.kind === "ready" && load.connection.configured
    ? buildTestRows(load.connection, testsQuery.data?.entries, catalogState)
    : [];

  if (load.kind === "loading") return <WorkspacePending view="onepassword" />;

  if (load.kind === "unavailable") {
    return (
      <ConnectorScreen provider="onepassword" denied />
    );
  }

  if (load.kind === "error") {
    return (
      <ConnectorScreen
        provider="onepassword"
        failure={{
          title: t("providers.onepassword.couldNotLoadThe1PasswordConnection"),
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
        provider="onepassword"
        setup={{
          access,
          consequence: t("providers.onepassword.workforceEnrollmentLeaverSuspensionAndMFADisableChecks"),
          permissions: (
            <OnePasswordAccessRegion
              scopes={connection.scopes}
              configured={false}
              description={t("providers.onepassword.theReadOnlyOAuthAppUsesAnOperator")}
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

  const facts = (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.onepassword.1passwordRegion")}>
          <BreakAtSeparators value={onePasswordRegionLabel(connection.baseUrl)} />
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
        <MetadataListItem label={t("providers.onepassword.accountID")}>
          {connection.accountId
            ? <Identifier value={connection.accountId} label={t("providers.onepassword.accountID2")} />
            : t("providers.common.notAvailable")}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  return (
    <ConnectorScreen
      provider="onepassword"
      health={disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={<OnePasswordNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description={t("providers.onepassword.openATestForItsRunHistoryAnd")}
      >
        <OnePasswordTestsTable rows={testRows} running={running} />
      </Region>

      <OnePasswordPeopleRegion connection={connection} />

      <OnePasswordMfaRegion connection={connection} />

      <OnePasswordAccessRegion
        scopes={connection.scopes}
        configured
        description={t("providers.onepassword.readOnlyOAuthScopesGrantedToThe1Password")}
      />
    </ConnectorScreen>
  );
}
