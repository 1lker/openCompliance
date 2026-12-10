import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  Facts,
  MachineText,
  Page,
  PageHeaderMenu,
  Region,
  Rows,
  type FactItem,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import {
  buildTestRows,
  connectErrorMessage,
  disconnectErrorFeedback,
  isAccessFailure,
  RUN_FAILURES,
  runErrorFeedback,
  scheduleErrorFeedback,
  verifyErrorDetails,
} from "./catalog";
import { ConnectDrawer, type ConnectDrawerMode } from "./ConnectDrawer";
import { mongodbAtlasConnectionKeys, mongodbAtlasConnectionQuery } from "./queries";
import { TestsTable } from "./TestsTable";
import {
  connectMongodbAtlas,
  disconnectMongodbAtlas,
  runMongodbAtlasTests,
  scheduleMongodbAtlasTests,
  verifyMongodbAtlasConnection,
  type MongodbAtlasConnection as Connection,
  type MongodbAtlasConnectRequest,
} from "./transport";

const MONGODB_ATLAS_MARK = { kind: "connector", id: "mongodb_atlas" } as const;
const SCHEDULE_SUBTITLE = "Scheduled runs read the organization at this interval, in UTC, until you turn the schedule off.";

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };
type VerifyFailure = { title: string; description: string };

/**
 * The one notice the page shows (DESIGN.md pattern 18), most pressing first: a refresh failure
 * keeping the last loaded data, a disconnected connection, a failed verification, a fatal run
 * failure, or an incomplete run.
 */
function PageNotice({
  connection,
  verifyFailed,
  refreshFailure,
}: {
  connection: Connection;
  verifyFailed: VerifyFailure | null;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
}): ReactNode {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="MongoDB Atlas data could not be refreshed"
        description={<>Showing results loaded at <DateText value={refreshFailure.loadedAt} withTime />.</>}
        endContent={<Button label="Retry" onClick={refreshFailure.retry} />}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title="MongoDB Atlas is disconnected"
        description="Scheduled runs are stopped and earlier results stay. Select Reconnect MongoDB Atlas to verify credentials and run tests again."
      />
    );
  }
  if (verifyFailed) {
    return <Banner status="error" role="alert" title={verifyFailed.title} description={verifyFailed.description} />;
  }
  const run = connection.latestRun;
  if (run?.failure) {
    const failure = RUN_FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (run && !run.complete) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Not every MongoDB Atlas check read its full scope"
        description="Checks that could not read all resources or permissions recorded insufficient evidence."
      />
    );
  }
  return null;
}

/**
 * The MongoDB Atlas organization this workspace reads through a read-only OAuth 2.0 Service Account:
 * connection state, schedule, tests, and required read-only roles.
 */
export default function MongoDbAtlasConnection({ access }: { access: WorkspaceAccess }) {
  const headingId = useId();
  const toast = useActionToast();
  const [connectMode, setConnectMode] = useState<ConnectDrawerMode | null>(null);
  const [connectAttempt, setConnectAttempt] = useState(0);
  const [connectError, setConnectError] = useState("");
  const [verifyFailed, setVerifyFailed] = useState<VerifyFailure | null>(null);
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(mongodbAtlasConnectionQuery(access));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  const setConnection = useCallback(
    (connection: Connection) => queryClient.setQueryData(mongodbAtlasConnectionKeys.connection(access), connection),
    [access, queryClient],
  );
  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: mongodbAtlasConnectionKeys.connection(access), exact: true }),
    [access, queryClient],
  );

  const { mutate: mutateConnect, isPending: connecting } = useMutation({
    mutationFn: (request: MongodbAtlasConnectRequest) => connectMongodbAtlas(access, request),
    onSuccess: setConnection,
  });
  const { mutate: mutateVerify, isPending: verifying } = useMutation({
    mutationFn: () => verifyMongodbAtlasConnection(access),
    onSuccess: setConnection,
  });
  const { mutate: mutateRun, isPending: starting } = useMutation({
    mutationFn: () => runMongodbAtlasTests(access),
    onSuccess: setConnection,
  });
  const { mutate: mutateSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleMongodbAtlasTests(access, intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: mutateDisconnect, isPending: disconnecting } = useMutation({
    mutationFn: () => disconnectMongodbAtlas(access),
    onSuccess: setConnection,
  });

  const openConnect = useCallback((mode: ConnectDrawerMode) => {
    toast.clearFailures();
    setConnectError("");
    setConnectAttempt((count) => count + 1);
    setConnectMode(mode);
  }, [toast]);

  const submitConnect = useCallback((input: { orgId: string; clientId: string }, existingParameters?: Connection["connection"]) => {
    setConnectError("");
    const request: MongodbAtlasConnectRequest = {};
    if (input.orgId) request.orgId = input.orgId;
    if (input.clientId) request.clientId = input.clientId;
    if (existingParameters?.parameters && Object.keys(existingParameters.parameters).length > 0) {
      request.parameters = existingParameters.parameters;
    }
    const mode = connectMode;
    mutateConnect(request, {
      onSuccess: () => {
        setVerifyFailed(null);
        setConnectMode(null);
        toast.done(mode === "update" ? "MongoDB Atlas connection saved" : "MongoDB Atlas connected");
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        setConnectError(connectErrorMessage(error));
        if (error instanceof ApiError && error.status === 404) {
          refresh();
        }
      },
    });
  }, [connectMode, mutateConnect, refresh, toast]);

  const verify = useCallback(() => {
    toast.clearFailures();
    setVerifyFailed(null);
    mutateVerify(undefined, {
      onSuccess: () => toast.done("MongoDB Atlas connection verified"),
      onError: (error) => {
        if (isAccessFailure(error)) return;
        setVerifyFailed(verifyErrorDetails(error));
        refresh();
      },
    });
  }, [mutateVerify, refresh, toast]);

  const runNow = useCallback(function runNow() {
    toast.clearFailures();
    mutateRun(undefined, {
      onSuccess: () => {
        setVerifyFailed(null);
        toast.done("MongoDB Atlas tests ran");
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const feedback = runErrorFeedback(error);
        toast.failed(feedback.message, feedback.retryable ? { retry: runNow } : undefined);
        if (feedback.shouldRefresh) refresh();
      },
    });
  }, [mutateRun, refresh, toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const changeSchedule = useCallback((change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    mutateSchedule(change, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(change.enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const feedback = scheduleErrorFeedback(error);
        if (fromDialog) setScheduleError(feedback.message);
        else toast.failed(feedback.message);
        if (feedback.shouldRefresh) refresh();
      },
    });
  }, [mutateSchedule, refresh, toast]);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    mutateDisconnect(undefined, {
      onSuccess: () => {
        setVerifyFailed(null);
        setConfirmingDisconnect(false);
        toast.done("MongoDB Atlas is disconnected.");
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const feedback = disconnectErrorFeedback(error);
        if (feedback.shouldRefresh) {
          setConfirmingDisconnect(false);
          toast.failed(feedback.message);
          refresh();
        } else {
          setDisconnectError(feedback.message);
        }
      },
    });
  }, [mutateDisconnect, refresh, toast]);

  if (load.kind === "loading") return <WorkspacePending view="mongodb-atlas" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={MONGODB_ATLAS_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the MongoDB Atlas connection</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => refresh()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={MONGODB_ATLAS_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="MongoDB Atlas"
          labelledBy={headingId}
          access={access}
          consequence="MongoDB Atlas tests cannot run until the server administrator configures a read-only OAuth 2.0 Service Account client secret file for this workspace."
        />
      </Page>
    );
  }

  const details = connection.connection;
  const active = connection.disconnected ? null : details;
  const { running, disconnected, schedule, latestRun } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? "Run again" : "Run now";
  const anyBusy = connecting || verifying || starting || savingSchedule || disconnecting;

  const linksOut = [
    { label: "Open Setup check", href: views["setup-check"].href },
    { label: "Manage connectors", href: views.connectors.href },
  ];

  const headerActions = !active ? (
    <>
      <Button
        label={disconnected ? "Reconnect MongoDB Atlas" : "Connect MongoDB Atlas"}
        variant="primary"
        isDisabled={anyBusy}
        onClick={() => openConnect(disconnected ? "reconnect" : "connect")}
      />
      <PageHeaderMenu label="MongoDB Atlas connection actions" items={linksOut} />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label="Enable schedule"
          variant="secondary"
          isDisabled={anyBusy}
          onClick={openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={starting || running}
        isDisabled={starting || running || anyBusy}
        onClick={runNow}
      />
      <PageHeaderMenu
        label="MongoDB Atlas connection actions"
        items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: anyBusy, onClick: openSchedule },
            {
              label: "Disable schedule",
              isDisabled: anyBusy,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          { label: "Update connection", isDisabled: anyBusy, onClick: () => openConnect("update") },
          ...linksOut,
          { type: "divider" as const },
          {
            label: "Disconnect",
            variant: "destructive" as const,
            isDisabled: anyBusy,
            onClick: () => {
              toast.clearFailures();
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          },
        ]}
      />
    </>
  );

  const connectionFacts: FactItem[] = active ? [
    { label: "Organization", value: active.orgName || <MachineText>{active.orgId}</MachineText> },
    { label: "Schedule", value: schedule?.enabled ? intervalText(schedule.intervalHours) : "Off" },
    {
      label: "Latest run",
      value: running
        ? <LifecycleText kind="connector_run" state="running" />
        : latestRun ? <DateText value={latestRun.finishedAt} withTime /> : "No run yet",
    },
    {
      label: "Next run",
      value: connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime /> : "Not scheduled",
    },
  ] : disconnected ? [
    { label: "Schedule", value: "Off" },
    {
      label: "Latest run",
      value: latestRun ? <DateText value={latestRun.finishedAt} withTime /> : "No run yet",
    },
    { label: "Next run", value: "Stopped" },
  ] : [];

  const secretFile = details?.secretReference || connection.secretReference;
  const accessFacts: FactItem[] = details ? [
    {
      label: "Organization ID",
      value: details.orgId
        ? <Identifier value={details.orgId} label="MongoDB Atlas organization ID" />
        : "Not available",
    },
    {
      label: "Client ID",
      value: details.clientId
        ? <Identifier value={details.clientId} label="Service Account client ID" />
        : "Not available",
    },
    {
      label: "Secret file",
      value: secretFile
        ? <Identifier value={secretFile} label="secret file path" isWhole />
        : "Not available",
    },
    { label: "Connected by", value: <Person person={details.connectedBy} /> },
    { label: "Connected", value: <DateText value={details.connectedAt} withTime /> },
  ] : [
    {
      label: "Secret file",
      value: secretFile
        ? <Identifier value={secretFile} label="secret file path" isWhole />
        : "Not configured",
    },
    ...(connection.defaultOrgId
      ? [{
        label: "Default organization ID",
        value: <Identifier value={connection.defaultOrgId} label="default organization ID" />,
      }]
      : []),
  ];

  const facts = connectionFacts.length > 0 ? (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page" items={connectionFacts} />
    </ContentStack>
  ) : undefined;

  const notice = (
    <PageNotice
      connection={connection}
      verifyFailed={verifyFailed}
      refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null}
    />
  );

  const testsDescription = disconnected && latestRun
    ? "Results from the latest run before MongoDB Atlas was disconnected. Open any test to inspect its history and rule versions."
    : latestRun
      ? "The latest results for the organization. Open any test to inspect its history and rule versions."
      : running
        ? "The first run is in progress. Results appear here when it finishes."
        : scheduleOn
          ? "No result yet. The first scheduled run records results for the organization."
          : "No result yet. Run now, or enable the schedule, to record results for the organization.";

  const overlays = (
    <>
      <OverlayPresence value={connectMode}>
        {(activeMode) => (
          <ConnectDrawer
            key={`${activeMode}-${connectAttempt}`}
            isOpen
            mode={activeMode}
            defaultOrgId={connection.defaultOrgId}
            currentOrgId={details?.orgId ?? null}
            currentClientId={details?.clientId ?? null}
            secretReference={details?.secretReference || connection.secretReference}
            busy={connecting}
            error={connectError}
            onSave={(input) => submitConnect(input, activeMode === "update" ? details : null)}
            onClose={() => { setConnectMode(null); setConnectError(""); }}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={`Disconnect ${details?.orgName || "MongoDB Atlas"}?`}
          description="The stored Service Account connection is deleted and scheduled runs stop. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
          actionVariant="destructive"
          isBusy={disconnecting}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  const testCount = buildTestRows(latestRun).length;

  return (
    <Page
      type="connection"
      mark={MONGODB_ATLAS_MARK}
      status={<ConnectorHealthText state={active ? connection.health : "not_configured"} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : `${testCount} tests`}
        description={active || latestRun !== null
          ? testsDescription
          : "Connect a MongoDB Atlas organization to run automated compliance checks."}
      >
        {active || latestRun !== null ? (
          <TestsTable latestRun={latestRun} running={running} />
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title={disconnected ? "Reconnect MongoDB Atlas" : "Connect MongoDB Atlas"}
            description="Connect a MongoDB Atlas organization using a read-only OAuth 2.0 Service Account. The client secret stays in the server's secret file."
          />
        )}
      </Region>

      <Region
        title="Access"
        description="Open Compliance authenticates through a strictly read-only OAuth 2.0 Service Account and writes nothing to MongoDB Atlas."
        actions={active ? (
          <Button
            label="Verify connection"
            variant="secondary"
            isLoading={verifying}
            isDisabled={verifying || anyBusy}
            onClick={verify}
          />
        ) : undefined}
      >
        <Facts placement="page" items={accessFacts} />
        {connection.permissions.length > 0 && (
          <Rows aria-label="MongoDB Atlas access">
            {connection.permissions.map((permission) => (
              <ListItem
                key={permission.roleName}
                label={<MachineText><BreakAtSeparators value={permission.roleName} /></MachineText>}
                description={<Text color="secondary">{permission.purpose}</Text>}
              />
            ))}
          </Rows>
        )}
      </Region>
    </Page>
  );
}
