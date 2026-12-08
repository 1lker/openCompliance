import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { setConnected } from "../connectors/transport";
import { ControlApiError } from "../controls/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Page, PageHeaderMenu, Region } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import {
  buildDefenderTestRows,
  DEFENDER_MARK,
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

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: Connection };

type ScheduleChange = { intervalHours: number; enabled: boolean };

function scheduleErrorMessage(error: unknown, enabled: boolean): string {
  if (error instanceof ControlApiError) {
    if (error.code === "connector_disconnected") {
      return "Microsoft Defender for Endpoint is disconnected.";
    }
    if (error.code === "invalid_schedule_interval") {
      return "Enter a whole number from 1 to 168 hours.";
    }
    if (error.status === 404 || error.code === "not_found") {
      return "Microsoft Defender for Endpoint is not configured for this workspace.";
    }
  }
  return enabled ? "The schedule could not be saved. Try again." : "The schedule could not be turned off. Try again.";
}

function rosterFactValue(connection: Connection): string {
  const run = connection.latestRun;
  if (!run) return "Not read yet";
  if (run.assessment.rosterSource) {
    return isMissingOrIncompleteRoster(connection)
      ? `${run.assessment.rosterSource} (incomplete)`
      : run.assessment.rosterSource;
  }
  if (run.failure !== null) return "Not read";
  return "None recorded";
}

/** The Microsoft Defender for Endpoint tenant this workspace reads: its coverage check, managed computers, and Entra app access. */
export default function MicrosoftDefenderEndpointConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const headingId = useId();
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(microsoftDefenderEndpointConnectionQuery(access));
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
      onSuccess: () => toast.done("Run started"),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        if (error instanceof ControlApiError && error.status === 409) {
          const message = error.code === "microsoft_defender_endpoint_run_in_progress"
            ? "A run is already in progress."
            : error.code === "connector_disconnected"
              ? "Microsoft Defender for Endpoint is disconnected."
              : error.code === "collection_paused"
                ? "Collection is paused until an administrator confirms this restored installation."
                : "The Microsoft Defender for Endpoint check could not start right now.";
          toast.failed(message);
          refresh();
        } else if (error instanceof ControlApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed("Microsoft Defender for Endpoint is not configured for this workspace.");
          refresh();
        } else {
          toast.failed("The Microsoft Defender for Endpoint check could not run.", { retry: runNow });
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
        toast.done(change.enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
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
        toast.done("Microsoft Defender for Endpoint is disconnected.");
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        setDisconnectError("Microsoft Defender for Endpoint could not be disconnected. Try again.");
      },
    });
  }, [mutateConnection, toast]);

  const reconnect = useCallback(() => {
    mutateConnection(true, {
      onSuccess: () => toast.done("Microsoft Defender for Endpoint is connected again."),
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 403)) return;
        toast.failed("Microsoft Defender for Endpoint could not be reconnected.", { retry: reconnect });
      },
    });
  }, [mutateConnection, toast]);

  const testRows = useMemo(
    () => (load.kind === "ready" ? buildDefenderTestRows(load.connection, testsQuery.data?.entries, catalogState) : []),
    [load, testsQuery.data, catalogState],
  );

  if (load.kind === "loading") return <WorkspacePending view="microsoft-defender-endpoint" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={DEFENDER_MARK} actions={null}>
        <Banner
          status="warning"
          title="The Microsoft Defender for Endpoint connection is not available"
          description="Only an operator of this workspace can see the Microsoft Defender for Endpoint connection."
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={DEFENDER_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the Microsoft Defender for Endpoint connection</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => void query.refetch()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  const scopeCode = (
    <Code size="inherit">
      <BreakAtSeparators value="https://api.securitycenter.microsoft.com/.default" />
    </Code>
  );

  if (!connection.configured) {
    return (
      <Page type="connection" mark={DEFENDER_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="Microsoft Defender for Endpoint"
          labelledBy={headingId}
          access={access}
          consequence="Endpoint sensor coverage checks cannot run until the server administrator connects a Microsoft Defender for Endpoint tenant using a server-managed client secret file or PEM certificate with an RSA private key."
        />
        <MicrosoftDefenderEndpointAccessRegion
          permissions={connection.permissions}
          description={(
            <>
              Register an app in Microsoft Entra ID with this WindowsDefenderATP application permission, grant tenant
              admin consent, and provide either a client secret file or a PEM X.509 certificate and RSA private key on
              the server (token scope {scopeCode}).
            </>
          )}
        />
      </Page>
    );
  }

  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = connection.latestRun ? "Run again" : "Run now";

  const headerActions = (
    <>
      {!scheduleOn && (
        <Button
          label="Enable schedule"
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
        label="Microsoft Defender for Endpoint connection actions"
        items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: "Disable schedule",
              isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          { label: "Open Setup check", href: views["setup-check"].href },
          { label: "Manage connectors", href: views.connectors.href },
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: "Reconnect", isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: "Disconnect",
              variant: "destructive" as const,
              isDisabled: togglingConnection,
              onClick: () => {
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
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
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Tenant">
          {connection.tenantId ? <Identifier value={connection.tenantId} label="tenant ID" /> : "Not available"}
        </MetadataListItem>
        <MetadataListItem label="Schedule">
          {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : connection.latestRun
              ? <DateText value={connection.latestRun.finishedAt} withTime />
              : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected ? "Stopped" : "Not scheduled"}
        </MetadataListItem>
        <MetadataListItem label="Device roster">
          {rosterFactValue(connection)}
        </MetadataListItem>
      </Facts>
    </ContentStack>
  );

  const overlays = (
    <>
      {editingSchedule && (
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle="Scheduled runs read the tenant at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Microsoft Defender for Endpoint?"
          description="No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      )}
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
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
        description="The Microsoft Defender for Endpoint check that runs on this tenant. Open the test to inspect its history and configure its settings."
      >
        <MicrosoftDefenderEndpointTestsTable rows={testRows} running={running} />
      </Region>

      <MicrosoftDefenderEndpointComputersRegion connection={connection} runLabel={runLabel} />

      <MicrosoftDefenderEndpointAccessRegion
        permissions={connection.permissions}
        description={(
          <>
            The Entra app registration authenticates with a server-managed credential file for scope {scopeCode} and
            reads Microsoft Defender for Endpoint with this WindowsDefenderATP application permission.
          </>
        )}
        clientId={connection.clientId}
        credentialSource={connection.credentialSource}
      />
    </Page>
  );
}
