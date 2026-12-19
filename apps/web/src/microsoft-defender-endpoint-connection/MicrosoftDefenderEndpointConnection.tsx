import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError, isAuthError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Page, PageFailure, PageHeaderMenu, Region } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  buildDefenderTestRows,
  DEFENDER_MARK,
  DEFENDER_SCOPE,
  GRAPH_SCOPE,
  isMissingOrIncompleteRoster,
  type CatalogLoadState,
  type DataFailure,
} from "./defenderMeta";
import MicrosoftDefenderEndpointAccessRegion from "./MicrosoftDefenderEndpointAccessRegion";
import MicrosoftDefenderEndpointComputersRegion from "./MicrosoftDefenderEndpointComputersRegion";
import MicrosoftDefenderEndpointNotice from "./MicrosoftDefenderEndpointNotice";
import MicrosoftDefenderEndpointTestsTable from "./MicrosoftDefenderEndpointTestsTable";
import {
  microsoftDefenderEndpointConnectionKeys,
  microsoftDefenderEndpointConnectionQuery,
  microsoftDefenderEndpointTestsQuery,
} from "./queries";
import {
  runMicrosoftDefenderEndpointCheck,
  scheduleMicrosoftDefenderEndpointCheck,
  type MicrosoftDefenderEndpointConnection as Connection,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type ScheduleChange = { intervalHours: number; enabled: boolean };

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ApiError) {
    if (error.code === "connector_disconnected") {
      return connectorText("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointIsDisconnected");
    }
    if (error.code === "invalid_schedule_interval") {
      return connectorText("providers.common.enterAWholeNumberFrom1To1682");
    }
    if (error.status === 404 || error.code === "not_found") {
      return connectorText("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointIsNotConfiguredFor");
    }
  }
  return enabled ? connectorText("providers.common.theScheduleCouldNotBeSavedTryAgain") : connectorText("providers.common.theScheduleCouldNotBeTurnedOffTry");
}

function rosterFactValue(connection: Connection): string {
  const run = connection.latestRun;
  if (!run) return connectorText("providers.microsoftDefenderEndpoint.notReadYet");
  if (run.assessment.rosterSource) {
    return isMissingOrIncompleteRoster(connection)
      ? connectorText("providers.common.incomplete", { v0: run.assessment.rosterSource })
      : run.assessment.rosterSource;
  }
  if (run.failure !== null) return connectorText("providers.common.notRead");
  return connectorText("providers.common.noneRecorded");
}

/** The Microsoft Defender for Endpoint tenant this workspace reads: its checks, managed computers, and Entra app access. */
export default function MicrosoftDefenderEndpointConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const removal = useConnectionRemoval(access, "microsoft_defender_endpoint");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(microsoftDefenderEndpointConnectionQuery(access));
  const credentials = useCredentialChange(access, "microsoft_defender_endpoint", Boolean(query.data?.configured && !query.data.disconnected));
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
  const testsQuery = useQuery(microsoftDefenderEndpointTestsQuery(access, configured));
  const catalogState: CatalogLoadState = testsQuery.data
    ? "ready"
    : testsQuery.isError && !testsQuery.isFetching ? "error" : "loading";

  const isRunning = query.data?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning) {
      void queryClient.invalidateQueries({
        queryKey: microsoftDefenderEndpointConnectionKeys.tests(access),
        exact: true,
      });
    }
    wasRunning.current = isRunning;
  }, [access, isRunning, queryClient]);

  const { isError: connectionErrored, refetch: refetchConnection } = query;
  const { isError: testsErrored, refetch: refetchTests } = testsQuery;
  const retryFailed = useCallback(() => {
    if (connectionErrored) void refetchConnection();
    if (testsErrored) void refetchTests();
  }, [connectionErrored, refetchConnection, testsErrored, refetchTests]);

  const setConnection = useCallback(
    (connection: Connection) => {
      queryClient.setQueryData(microsoftDefenderEndpointConnectionKeys.connection(access), connection);
      void queryClient.invalidateQueries({
        queryKey: microsoftDefenderEndpointConnectionKeys.tests(access),
        exact: true,
      });
    },
    [access, queryClient],
  );
  const refresh = useCallback(() => {
    void queryClient.invalidateQueries({
      queryKey: microsoftDefenderEndpointConnectionKeys.connection(access),
      exact: true,
    });
    void queryClient.invalidateQueries({
      queryKey: microsoftDefenderEndpointConnectionKeys.tests(access),
      exact: true,
    });
  }, [access, queryClient]);

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => runMicrosoftDefenderEndpointCheck(access),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) =>
      scheduleMicrosoftDefenderEndpointCheck(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "microsoft_defender_endpoint", connected),
    onSuccess: () => refresh(),
  });

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done(t("providers.common.runStarted")),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          const message = error.code === "microsoft_defender_endpoint_run_in_progress"
            ? t("providers.common.aRunIsAlreadyInProgress")
            : error.code === "connector_disconnected"
              ? t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointIsDisconnected")
              : error.code === "collection_paused"
                ? t("providers.common.collectionIsPausedUntilAnAdministratorConfirmsThis")
                : t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointChecksCouldNotStart");
          toast.failed(message);
          refresh();
        } else if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed(t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointIsNotConfiguredFor"));
          refresh();
        } else {
          toast.failed(t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointChecksCouldNotRun"), { retry: runNow });
        }
      },
    });
  }, [startRun, refresh, toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const changeSchedule = useCallback((change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    saveSchedule(change, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(change.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = scheduleErrorMessage(error, change.enabled);
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refresh();
      },
    });
  }, [saveSchedule, toast, refresh]);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    mutateConnection(false, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done(t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointIsDisconnected"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointCouldNotBeDisconnected"));
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done(t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointIsConnectedAgain")),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointCouldNotBeReconnected"), { retry: reconnect });
      },
    });
  }, [mutateConnection, toast]);

  const testRows = load.kind === "ready" ? buildDefenderTestRows(load.connection, testsQuery.data?.entries, catalogState) : [];

  if (load.kind === "loading") return <WorkspacePending view="microsoft-defender-endpoint" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={DEFENDER_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={DEFENDER_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.microsoftDefenderEndpoint.couldNotLoadTheMicrosoftDefenderForEndpoint")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot")}
          onRetry={() => void query.refetch()}
        />
      </Page>
    );
  }

  const { connection } = load;
  const defenderScopeCode = (
    <Code size="inherit">
      <BreakAtSeparators value={DEFENDER_SCOPE} />
    </Code>
  );
  const graphScopeCode = (
    <Code size="inherit">
      <BreakAtSeparators value={GRAPH_SCOPE} />
    </Code>
  );

  if (!connection.configured) {
    return (
      <Page type="connection" mark={DEFENDER_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="microsoft_defender_endpoint"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.microsoftDefenderEndpoint.defenderChecksCannotRunUntilAnAdministratorConfigures")}
          permissions={(
            <MicrosoftDefenderEndpointAccessRegion
              permissions={connection.permissions}
              description={(
                <>
                  {t("providers.microsoftDefenderEndpoint.registerAnEntraAppWithAdminConsentFor")}{defenderScopeCode}{t("providers.microsoftDefenderEndpoint.andMicrosoftGraph")}{graphScopeCode}).
                </>
              )}
            />
          )}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = connection.latestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={savingSchedule || disconnected}
          onClick={openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={starting || running}
        isDisabled={starting || running || disconnected}
        onClick={runNow}
      />
      <PageHeaderMenu
        label={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointConnectionActions")}
        items={[
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          ...credentials.items,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: t("providers.common.disconnect"),
              variant: "destructive" as const,
              isDisabled: togglingConnection,
              onClick: () => {
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
          ...removal.items(disconnected),
        ]}
      />
    </>
  );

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
        <MetadataListItem label={t("providers.common.tenant")}>
          {connection.tenantId ? <Identifier value={connection.tenantId} label={t("providers.common.tenantID")} /> : t("providers.common.notAvailable")}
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
        <MetadataListItem label={t("providers.microsoftDefenderEndpoint.deviceRoster")}>
          {rosterFactValue(connection)}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider="microsoft_defender_endpoint" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.common.scheduledRunsReadTheTenantAtThisInterval")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.microsoftDefenderEndpoint.disconnectMicrosoftDefenderForEndpoint")}
          description={t("providers.common.noNewRunStartsIncludingScheduledRunsEvery")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="connection"
      mark={DEFENDER_MARK}
      status={<ConnectorHealthText state={disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<MicrosoftDefenderEndpointNotice connection={connection} dataFailure={dataFailure} />}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
      >
        <MicrosoftDefenderEndpointTestsTable rows={testRows} running={running} />
      </Region>

      <MicrosoftDefenderEndpointComputersRegion connection={connection} runLabel={runLabel} />

      <MicrosoftDefenderEndpointAccessRegion
        permissions={connection.permissions}
        description={(
          <>
            {t("providers.microsoftDefenderEndpoint.readOnlyApplicationPermissionsForWindowsDefenderATP")}{defenderScopeCode}{t("providers.microsoftDefenderEndpoint.andMicrosoftGraph")}
            {graphScopeCode}).
          </>
        )}
        clientId={connection.clientId}
        credentialSource={connection.credentialSource}
      />
    </Page>
  );
}
