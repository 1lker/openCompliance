import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { connectionHeaderLinks, useCredentialChange } from "../connectors/connectionMenu";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  EmptyState,
  Facts,
  MachineText,
  Page,
  PageFailure,
  PageHeaderMenu,
  Region,
  Rows,
  type FactItem,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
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
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";

const MONGODB_ATLAS_MARK = { kind: "connector", id: "mongodb_atlas" } as const;
const scheduleSubtitleText = () => connectorText("providers.common.scheduledRunsReadTheOrganizationAtThisInterval");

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
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.mongodbAtlas.mongodbAtlasDataCouldNotBeRefreshed")}
        loadedAt={refreshFailure.loadedAt}
        onRetry={refreshFailure.retry}
      />
    );
  }
  if (connection.disconnected) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.mongodbAtlas.mongodbAtlasIsDisconnected")}
        description={t("providers.mongodbAtlas.scheduledRunsAreStoppedAndEarlierResultsStay6")}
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
        title={t("providers.mongodbAtlas.notEveryMongoDBAtlasCheckReadItsFull")}
        description={t("providers.mongodbAtlas.checksThatCouldNotReadAllResourcesOr")}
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
  const removal = useConnectionRemoval(access, "mongodb_atlas");
  const { t } = useTranslation("evidence-connectors");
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
  const credentials = useCredentialChange(access, "mongodb_atlas", Boolean(query.data?.connection && !query.data.disconnected));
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
        toast.done(mode === "update" ? t("providers.mongodbAtlas.mongodbAtlasConnectionSaved") : t("providers.mongodbAtlas.mongodbAtlasConnected"));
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
      onSuccess: () => toast.done(t("providers.mongodbAtlas.mongodbAtlasConnectionVerified")),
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
        toast.done(t("providers.mongodbAtlas.mongodbAtlasTestsRan"));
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
        toast.done(change.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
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
        toast.done(t("providers.mongodbAtlas.mongodbAtlasIsDisconnected2"));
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
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.mongodbAtlas.couldNotLoadTheMongoDBAtlasConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultsCouldNot")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={MONGODB_ATLAS_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="mongodb_atlas"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.mongodbAtlas.mongodbAtlasTestsCannotRunUntilAnAdministrator")}
        />
      </Page>
    );
  }

  const details = connection.connection;
  const active = connection.disconnected ? null : details;
  const { running, disconnected, schedule, latestRun } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? t("providers.common.runAgain2") : t("providers.common.runNow");
  const anyBusy = connecting || verifying || starting || savingSchedule || disconnecting;

  const headerActions = !active ? (
    <>
      <Button
        label={disconnected ? t("providers.mongodbAtlas.reconnectMongoDBAtlas") : t("providers.mongodbAtlas.connectMongoDBAtlas")}
        variant="primary"
        isDisabled={anyBusy}
        onClick={() => openConnect(disconnected ? "reconnect" : "connect")}
      />
      <PageHeaderMenu label={t("providers.mongodbAtlas.mongodbAtlasConnectionActions")} items={[...connectionHeaderLinks, ...removal.items(true, true)]} />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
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
        label={t("providers.mongodbAtlas.mongodbAtlasConnectionActions")}
        items={[
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: anyBusy, onClick: openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: anyBusy,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          { label: t("providers.common.editConnection"), isDisabled: anyBusy, onClick: () => openConnect("update") },
          ...credentials.items,
          { type: "divider" as const },
          {
            label: t("providers.common.disconnect"),
            variant: "destructive" as const,
            isDisabled: anyBusy,
            onClick: () => {
              toast.clearFailures();
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          },
          ...removal.items(disconnected),
        ]}
      />
    </>
  );

  const connectionFacts: FactItem[] = active ? [
    { label: t("providers.common.organization"), value: active.orgName || <MachineText>{active.orgId}</MachineText> },
    { label: t("providers.common.schedule"), value: schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off") },
    {
      label: t("providers.common.latestRun"),
      value: running
        ? <LifecycleText kind="connector_run" state="running" />
        : latestRun ? <DateText value={latestRun.finishedAt} withTime /> : t("providers.common.noRunYet"),
    },
    {
      label: t("providers.common.nextRun"),
      value: connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime /> : t("providers.common.notScheduled"),
    },
  ] : disconnected ? [
    { label: t("providers.common.schedule"), value: t("providers.common.off") },
    {
      label: t("providers.common.latestRun"),
      value: latestRun ? <DateText value={latestRun.finishedAt} withTime /> : t("providers.common.noRunYet"),
    },
    { label: t("providers.common.nextRun"), value: t("providers.common.stopped") },
  ] : [];

  const secretFile = details?.secretReference || connection.secretReference;
  const accessFacts: FactItem[] = details ? [
    {
      label: t("providers.common.organizationID"),
      value: details.orgId
        ? <Identifier value={details.orgId} label={t("providers.mongodbAtlas.mongodbAtlasOrganizationID")} />
        : t("providers.common.notAvailable"),
    },
    {
      label: t("providers.mongodbAtlas.clientID"),
      value: details.clientId
        ? <Identifier value={details.clientId} label={t("providers.mongodbAtlas.serviceAccountClientID2")} />
        : t("providers.common.notAvailable"),
    },
    {
      label: t("providers.mongodbAtlas.secretFile"),
      value: secretFile
        ? <Identifier value={secretFile} label={t("providers.mongodbAtlas.secretFilePath")} isWhole />
        : t("providers.common.notAvailable"),
    },
    { label: t("providers.common.connectedBy"), value: <Person person={details.connectedBy} /> },
    { label: t("providers.common.connected"), value: <DateText value={details.connectedAt} withTime /> },
  ] : [
    {
      label: t("providers.mongodbAtlas.secretFile"),
      value: secretFile
        ? <Identifier value={secretFile} label={t("providers.mongodbAtlas.secretFilePath")} isWhole />
        : t("providers.common.notConfigured"),
    },
    ...(connection.defaultOrgId
      ? [{
        label: t("providers.mongodbAtlas.defaultOrganizationID"),
        value: <Identifier value={connection.defaultOrgId} label={t("providers.mongodbAtlas.defaultOrganizationID2")} />,
      }]
      : []),
  ];

  const facts = connectionFacts.length > 0 ? (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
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
    ? t("providers.mongodbAtlas.resultsFromTheLatestRunBeforeMongoDBAtlas")
    : latestRun
      ? t("providers.mongodbAtlas.theLatestResultsForTheOrganizationOpenAny")
      : running
        ? t("providers.common.theFirstRunIsInProgressResultsAppear")
        : scheduleOn
          ? t("providers.common.noResultYetTheFirstScheduledRunRecords2")
          : t("providers.common.noResultYetRunNowOrEnableThe3");

  const overlays = (
    <>
      {removal.dialog}
      {credentials.isOpen && <ConnectorConnect provider="mongodb_atlas" access={access} onReplacementClose={credentials.close} />}
      <OverlayPresence value={connectMode}>
        {(activeMode) => (
          <ConnectDrawer
            key={`${activeMode}-${connectAttempt}`}
            isOpen
            mode={activeMode}
            defaultOrgId={connection.defaultOrgId}
            currentOrgId={details?.orgId ?? null}
            currentClientId={details?.clientId ?? null}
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
          subtitle={scheduleSubtitleText()}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.common.disconnect2", { v0: details?.orgName || "MongoDB Atlas" })}
          description={t("providers.mongodbAtlas.theStoredServiceAccountConnectionIsDeletedAnd")}
          actionLabel={t("providers.common.disconnect")}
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
        isDescriptionShown
        title={t("providers.common.tests")}
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : t("providers.common.tests2", { v0: connectorCount(testCount) })}
        description={active || latestRun !== null
          ? testsDescription
          : t("providers.mongodbAtlas.connectAMongoDBAtlasOrganizationToRunAutomated")}
      >
        {active || latestRun !== null ? (
          <TestsTable latestRun={latestRun} running={running} />
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("providers.mongodbAtlas.connectAMongoDBAtlasOrganizationUsingARead")}
          >
            {disconnected ? t("providers.mongodbAtlas.reconnectMongoDBAtlas") : t("providers.mongodbAtlas.connectMongoDBAtlas")}
          </EmptyState>
        )}
      </Region>

      <Region
        title={t("providers.common.access")}
        description={t("providers.mongodbAtlas.openComplianceAuthenticatesThroughAStrictlyReadOnly")}
        actions={active ? (
          <Button
            label={t("providers.common.verifyConnection")}
            variant="secondary"
            isLoading={verifying}
            isDisabled={verifying || anyBusy}
            onClick={verify}
          />
        ) : undefined}
      >
        <Facts placement="page" items={accessFacts} />
        {connection.permissions.length > 0 && (
          <Rows aria-label={t("providers.mongodbAtlas.mongodbAtlasAccess")}>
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
