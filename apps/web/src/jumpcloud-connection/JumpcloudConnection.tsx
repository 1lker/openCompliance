import { connectorCount, connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { connectionHeaderLinks, useCredentialChange } from "../connectors/connectionMenu";
import { setConnected } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError, isAuthError } from "../shared/apiError";
import { testRecordHref } from "../test-catalog/route";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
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
  TightStack,
} from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { views } from "../workspace-nav";
import JumpcloudConnectDrawer, { type ConnectDrawerMode } from "./JumpcloudConnectDrawer";
import {
  DISK_ENCRYPTION_PARAMETER_NAMES,
  JumpcloudAdministratorsTable,
  JumpcloudDiskEncryptionTable,
  JumpcloudTestsTable,
} from "./JumpcloudTables";
import { jumpcloudConnectionKeys, jumpcloudConnectionQuery } from "./queries";
import {
  connectJumpcloud,
  disconnectJumpcloud,
  DISK_ENCRYPTION_RULE_ID,
  runJumpcloudTests,
  scheduleJumpcloudTests,
  verifyJumpcloudConnection,
  type JumpcloudConnection as Connection,
  type JumpcloudConnectRequest,
  type JumpcloudRegion,
  type JumpcloudRunFailure,
} from "./transport";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { ActionLink } from "../ui/layout/ActionLink";
import { TextLink } from "../ui/layout/TextLink";

const JUMPCLOUD_MARK = { kind: "connector", id: "jumpcloud" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

const REGION_LABELS: Record<JumpcloudRegion, string> = {
  get us() { return connectorText("providers.common.us"); },
  get eu() { return connectorText("providers.common.eu"); },
  get in() { return connectorText("providers.jumpcloud.india"); },
};

const FAILURES: Record<JumpcloudRunFailure, { title: string; description: string }> = {
  key_unreadable: {
    get title() { return connectorText("providers.jumpcloud.theSealedAPIKeyCouldNotBeOpened"); },
    get description() { return connectorText("providers.jumpcloud.nothingWasReadHaveTheServerAdministratorReplace"); },
  },
  key_refused: {
    get title() { return connectorText("providers.jumpcloud.jumpcloudRefusedTheAPIKey"); },
    get description() { return connectorText("providers.jumpcloud.nothingWasReadTheKeyMayHaveBeen"); },
  },
  unavailable: {
    get title() { return connectorText("providers.jumpcloud.jumpcloudCouldNotBeReached"); },
    get description() { return connectorText("providers.jumpcloud.nothingWasReadRunAgainConnectionHealthShows"); },
  },
};

function isSessionFailure(error: unknown): boolean {
  return isAuthError(error);
}

function connectErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "collection_paused") {
      return connectorText("providers.jumpcloud.collectionIsPausedForThisWorkspace");
    }
    if (error.status === 502) return connectorText("providers.jumpcloud.jumpcloudCouldNotBeReachedTryAgain");
    if (error.status === 400) return connectorText("providers.jumpcloud.checkTheOrganizationIDAndProviderIDAnd");
    switch (error.code) {
      case "connector_disconnected":
        return connectorText("providers.jumpcloud.jumpcloudIsDisconnectedReconnectItBeforeConnectingAgain");
      case "jumpcloud_api_key_unreadable":
        return connectorText("providers.jumpcloud.theServerCouldNotReadTheJumpCloudAPI");
      case "jumpcloud_api_key_refused":
        return connectorText("providers.jumpcloud.jumpcloudRefusedTheAPIKeyCheckTheKey");
      case "jumpcloud_missing_scope":
        return connectorText("providers.jumpcloud.jumpcloudDeniedOrganizationReadsOpenAPIScopeOrganizationsReadonly");
      case "jumpcloud_organization_not_found":
        return connectorText("providers.jumpcloud.noMatchingJumpCloudOrganizationWasFoundCheckThe");
      case "jumpcloud_org_id_required":
        return connectorText("providers.jumpcloud.thisAPIKeyAccessesMultipleOrganizationsEnterAn");
      default:
        break;
    }
  }
  return connectorText("providers.jumpcloud.jumpcloudCouldNotBeConnectedTryAgain");
}

function verifyErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 404) return connectorText("providers.jumpcloud.jumpcloudIsNotConnected");
    if (error.code === "collection_paused") {
      return connectorText("providers.jumpcloud.collectionIsPausedForThisWorkspace");
    }
    if (error.status === 502) return connectorText("providers.jumpcloud.jumpcloudCouldNotBeReachedTryAgain");
    switch (error.code) {
      case "connector_disconnected":
        return connectorText("providers.jumpcloud.jumpcloudIsDisconnected");
      case "jumpcloud_api_key_unreadable":
        return connectorText("providers.jumpcloud.theSealedAPIKeyCouldNotBeOpened2");
      case "jumpcloud_api_key_refused":
        return connectorText("providers.jumpcloud.jumpcloudRefusedTheAPIKey2");
      case "jumpcloud_missing_scope":
        return connectorText("providers.jumpcloud.jumpcloudDeniedOrganizationReadsOpenAPIScopeOrganizationsReadonly2");
      case "jumpcloud_organization_not_found":
        return connectorText("providers.jumpcloud.theConnectedJumpCloudOrganizationWasNotFound");
      default:
        break;
    }
  }
  return connectorText("providers.jumpcloud.jumpcloudCouldNotBeVerifiedTryAgain");
}

/**
 * The one notice the page shows, the most pressing first: a refresh failure, a disconnected
 * connector, a run that read nothing, a revoked key, missing scopes, Directory Insights or
 * System Insights not enabled on the JumpCloud plan, or unset required parameters.
 */
function PageNotice({
  connection,
  refreshFailure,
  reconnecting,
  onReconnect,
}: {
  connection: Connection;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
  reconnecting: boolean;
  onReconnect: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (refreshFailure) {
    return (
      <PageFailure
        kind="refresh"
        title={t("providers.jumpcloud.jumpcloudDataCouldNotBeRefreshed")}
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
        title={t("providers.jumpcloud.jumpcloudIsDisconnected2")}
        description={(
          <Text>
            {t("providers.jumpcloud.theSealedAPIKeyWasRemovedAndScheduled")}{" "}
            <TextLink href={views.connectors.href}>{views.connectors.label}</TextLink>{t("providers.jumpcloud.thenConnectJumpCloudAgain")}
          </Text>
        )}
        endContent={(
          <Button
            label={t("providers.common.reconnect")}
            variant="secondary"
            isLoading={reconnecting}
            isDisabled={reconnecting}
            onClick={onReconnect}
          />
        )}
      />
    );
  }
  const details = connection.connection;
  if (!details) return null;
  const run = connection.latestRun;
  const connectedAfterRun = run !== null
    && Date.parse(details.connectedAt) > Date.parse(run.finishedAt);
  if (run?.failure) {
    if (connection.health === "verified" && connectedAfterRun) {
      return (
        <Banner
          status="warning"
          role="status"
          title={t("providers.jumpcloud.jumpcloudWasUpdatedAfterTheLatestFailedRun")}
          description={t("providers.jumpcloud.theConnectionWasVerifiedWhenSavedRunAgain")}
        />
      );
    }
    const failure = FAILURES[run.failure];
    return <Banner status="error" role="alert" title={failure.title} description={failure.description} />;
  }
  if (connection.health === "revoked") {
    return (
      <Banner
        status="error"
        role="alert"
        title={t("providers.jumpcloud.jumpcloudRefusedTheAPIKey")}
        description={t("providers.jumpcloud.replaceTheAdministratorAPIKeyInTheServer")}
      />
    );
  }
  const missing = run?.receipt.inputs.missingScopes ?? [];
  if (missing.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.jumpcloud.jumpcloudDenied", { v0: missing.join(", ") })}
        description={t("providers.jumpcloud.theseAreJumpCloudOpenAPIScopesCheckedByThe")}
      />
    );
  }
  const directoryInsightsOutOfLicence = run?.receipt.inputs.insightsError === "payment_required";
  const systemInsightsUnlicensed = run?.receipt.inputs.diskEncryptionError === "payment_required"
    || run?.receipt.inputs.bitlockerError === "payment_required";
  const systemInsightsBlocksScope = (run?.receipt.assessment.diskEncryption?.coverageReasons.includes("out_of_licence") ?? false)
    || (run?.receipt.assessment.diskEncryptionDetail?.coverageReasons.includes("out_of_licence") ?? false);
  const hasInScopeComputers = (run?.receipt.assessment.diskEncryptionDetail?.inScope ?? 0) > 0;
  if (directoryInsightsOutOfLicence && systemInsightsBlocksScope) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.jumpcloud.directoryInsightsAndSystemInsightsAreNotEnabled")}
        description={t("providers.jumpcloud.theDirectoryInsightsTestStaysUndecidedUntilDirectory")}
      />
    );
  }
  if (directoryInsightsOutOfLicence) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.jumpcloud.directoryInsightsIsNotEnabledOnThisJumpCloud")}
        description={t("providers.jumpcloud.theDirectoryInsightsTestRecordsInsufficientEvidenceUntil")}
      />
    );
  }
  if (systemInsightsBlocksScope) {
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.jumpcloud.systemInsightsIsNotEnabledOnThisJumpCloud")}
        description={t("providers.jumpcloud.macosAndWindowsComputersAreJudgedFromJumpCloud")}
      />
    );
  }
  const missingDiskParams = run?.receipt.assessment.diskEncryptionDetail?.missingParameters ?? [];
  if (missingDiskParams.length > 0) {
    const names = missingDiskParams.map((name) => DISK_ENCRYPTION_PARAMETER_NAMES[name] ?? name);
    return (
      <Banner
        status="warning"
        role="status"
        title={t("providers.common.notSet2", { v0: names.join(", ") })}
        description={(
          <>
            {t("providers.jumpcloud.managedComputersStayUndecidedAndTheDiskEncryption")}{" "}
            <TextLink href={testRecordHref(DISK_ENCRYPTION_RULE_ID, "settings")}>{t("providers.jumpcloud.diskEncryptionSettings2")}</TextLink>.
          </>
        )}
      />
    );
  }
  if (systemInsightsUnlicensed && !systemInsightsBlocksScope && hasInScopeComputers) {
    return (
      <Banner
        status="info"
        role="status"
        title={t("providers.jumpcloud.systemInsightsIsNotEnabledOnThisJumpCloud")}
        description={t("providers.jumpcloud.macosAndWindowsComputersWereJudgedFromJumpCloud")}
      />
    );
  }
  return null;
}

/** The JumpCloud connection: its state, organization, tests, provider administrators and access. */
export default function JumpcloudConnection({ access }: { access: WorkspaceAccess }) {
  const removal = useConnectionRemoval(access, "jumpcloud");
  const { t } = useTranslation("evidence-connectors");
  const headingId = useId();
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const [connectDrawer, setConnectDrawer] = useState<ConnectDrawerMode | null>(null);
  const [connectSession, setConnectSession] = useState(0);
  const [connectError, setConnectError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const queryClient = useQueryClient();
  const query = useQuery(jumpcloudConnectionQuery(access));
  const credentials = useCredentialChange(access, "jumpcloud", Boolean(query.data?.connection && !query.data.disconnected));
  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? { kind: "error" }
      : { kind: "loading" };

  const setConnection = useCallback(
    (connection: Connection) => queryClient.setQueryData(jumpcloudConnectionKeys.connection(access), connection),
    [access, queryClient],
  );
  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: jumpcloudConnectionKeys.connection(access), exact: true }),
    [access, queryClient],
  );

  const { mutate: submitConnect, isPending: connecting } = useMutation({
    mutationFn: (request: JumpcloudConnectRequest) => connectJumpcloud(request),
    onSuccess: setConnection,
  });
  const { mutate: triggerVerify, isPending: verifying } = useMutation({
    mutationFn: () => verifyJumpcloudConnection(),
    onSuccess: setConnection,
  });
  const { mutate: startRun, isPending: startingRun } = useMutation({
    mutationFn: () => runJumpcloudTests(),
    onSuccess: setConnection,
  });
  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleJumpcloudTests(intervalHours, enabled),
    onSuccess: setConnection,
  });
  const { mutate: performDisconnect, isPending: disconnecting } = useMutation({
    mutationFn: () => disconnectJumpcloud(),
    onSuccess: setConnection,
  });
  const { mutate: performReconnect, isPending: reconnecting } = useMutation({
    mutationFn: () => setConnected(access, "jumpcloud", true),
    onSuccess: () => refresh(),
  });

  const openConnect = useCallback((mode: ConnectDrawerMode) => {
    toast.clearFailures();
    setConnectError("");
    setConnectSession((session) => session + 1);
    setConnectDrawer(mode);
  }, [toast]);

  const handleConnect = useCallback((request: JumpcloudConnectRequest) => {
    setConnectError("");
    const updating = connectDrawer === "update";
    submitConnect(request, {
      onSuccess: () => {
        setConnectDrawer(null);
        toast.done(updating ? t("providers.jumpcloud.jumpcloudConnectionUpdated") : t("providers.jumpcloud.jumpcloudConnected"));
      },
      onError: (error) => {
        if (isSessionFailure(error)) return;
        setConnectError(connectErrorMessage(error));
        if (error instanceof ApiError && error.code === "connector_disconnected") refresh();
      },
    });
  }, [connectDrawer, submitConnect, toast, refresh]);

  const verifyNow = useCallback(() => {
    triggerVerify(undefined, {
      onSuccess: () => toast.done(t("providers.jumpcloud.jumpcloudConnectionVerified")),
      onError: (error) => {
        if (isSessionFailure(error)) return;
        toast.failed(verifyErrorMessage(error));
        if (error instanceof ApiError && (error.status === 404 || error.status === 409)) refresh();
      },
    });
  }, [triggerVerify, toast, refresh]);

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done(t("providers.jumpcloud.jumpcloudTestsRan")),
      onError: (error) => {
        if (isSessionFailure(error)) return;
        if (error instanceof ApiError) {
          if (error.status === 404) {
            toast.failed(t("providers.jumpcloud.jumpcloudIsNotConnected"));
            refresh();
            return;
          }
          if (error.code === "collection_paused") {
            toast.failed(t("providers.jumpcloud.collectionIsPausedForThisWorkspace"));
            return;
          }
          if (error.code === "jumpcloud_run_in_progress" || error.code === "connector_disconnected") {
            toast.failed(error.code === "jumpcloud_run_in_progress" ? t("providers.common.aRunIsAlreadyInProgress") : t("providers.jumpcloud.jumpcloudIsDisconnected"));
            refresh();
            return;
          }
        }
        toast.failed(t("providers.jumpcloud.jumpcloudTestsCouldNotRun"), { retry: runNow });
      },
    });
  }, [startRun, toast, refresh]);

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
        if (isSessionFailure(error)) return;
        const message = error instanceof ApiError && error.status === 404
          ? t("providers.jumpcloud.jumpcloudIsNotConnected")
          : error instanceof ApiError && error.code === "connector_disconnected"
            ? t("providers.jumpcloud.jumpcloudIsDisconnected")
            : t("providers.common.theScheduleCouldNotBeSavedTryAgain");
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refresh();
      },
    });
  }, [saveSchedule, toast, refresh]);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    performDisconnect(undefined, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done(t("providers.jumpcloud.jumpcloudDisconnected"));
      },
      onError: (error) => {
        if (isSessionFailure(error)) return;
        if (error instanceof ApiError && error.status === 404) {
          setConfirmingDisconnect(false);
          toast.failed(t("providers.jumpcloud.jumpcloudIsNotConnected"));
          refresh();
          return;
        }
        if (error instanceof ApiError && error.code === "collection_paused") {
          setDisconnectError(t("providers.jumpcloud.collectionIsPausedForThisWorkspace"));
          return;
        }
        setDisconnectError(t("providers.jumpcloud.jumpcloudCouldNotBeDisconnectedTryAgain"));
      },
    });
  }, [performDisconnect, toast, refresh]);

  const reconnect = useCallback(() => {
    performReconnect(undefined, {
      onSuccess: () => toast.done(t("providers.jumpcloud.jumpcloudReconnectedConnectAgainToSealTheAPI")),
      onError: (error) => {
        if (isSessionFailure(error)) return;
        toast.failed(t("providers.jumpcloud.jumpcloudCouldNotBeReconnectedTryAgain"));
      },
    });
  }, [performReconnect, toast]);

  if (load.kind === "loading") return <WorkspacePending view="jumpcloud" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={JUMPCLOUD_MARK} actions={null}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("providers.jumpcloud.couldNotLoadTheJumpCloudConnection")}
          description={t("providers.common.theConnectionAndTheLatestResultCouldNot")}
          onRetry={() => refresh()}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={JUMPCLOUD_MARK} headingId={headingId} actions={null}>
        <ConnectorNotSetUp
          provider="jumpcloud"
          labelledBy={headingId}
          access={access}
          consequence={t("providers.jumpcloud.jumpcloudTestsCannotRunUntilAnAdministratorConfigures")}
          permissions={connection.scopes.length > 0 && (
            <Region
              title={t("providers.common.access")}
              meta={t("providers.common.scopes", { count: connection.scopes.length, amount: connectorCount(connection.scopes.length) })}
              description={t("providers.jumpcloud.jumpcloudOpenAPIReadOnlyScopesCheckedByThe")}
            >
              <Rows aria-label={t("providers.jumpcloud.jumpcloudAccess")}>
                {connection.scopes.map((scope) => {
                  const status = (
                    <LifecycleText
                      kind="connector_scope"
                      state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"}
                    />
                  );
                  return (
                    <ListItem
                      key={scope.scope}
                      align="first-line"
                      label={<MachineText><BreakAtSeparators value={scope.scope} /></MachineText>}
                      description={(
                        <TightStack>
                          <Text color="secondary">{scope.purpose}</Text>
                          {narrow && status}
                        </TightStack>
                      )}
                      endContent={narrow ? undefined : status}
                    />
                  );
                })}
              </Rows>
            </Region>
          )}
        />
      </Page>
    );
  }

  const details = connection.connection;
  const run = connection.latestRun;
  const running = details?.running ?? false;
  const { disconnected } = connection;
  const schedule = details?.schedule ?? null;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const busy = connecting || verifying || startingRun || savingSchedule || disconnecting || reconnecting;
  const runLabel = run ? t("providers.common.runAgain2") : t("providers.common.runNow");
  const regionText = connection.region ? REGION_LABELS[connection.region] : t("providers.common.notAvailable");

  const headerActions = !details ? (
    <>
      <Button
        label={t("providers.jumpcloud.connectJumpCloud")}
        variant="primary"
        isDisabled={busy || disconnected}
        onClick={() => openConnect("connect")}
      />
      <PageHeaderMenu
        label={t("providers.jumpcloud.jumpcloudConnectionActions")}
        items={[
          ...connectionHeaderLinks,
          ...(disconnected ? [
            { type: "divider" as const },
            { label: t("providers.common.reconnect"), isDisabled: busy, onClick: reconnect },
          ] : []),
          ...removal.items(disconnected),
        ]}
      />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label={t("providers.common.enableSchedule")}
          variant="secondary"
          isDisabled={busy || disconnected}
          onClick={openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={startingRun || running}
        isDisabled={busy || running || disconnected}
        onClick={runNow}
      />
      <PageHeaderMenu
        label={t("providers.jumpcloud.jumpcloudConnectionActions")}
        items={[
          { label: t("providers.common.verifyConnection"), isDisabled: busy || disconnected, onClick: verifyNow },
          { label: t("providers.common.editConnection"), isDisabled: busy || disconnected, onClick: () => openConnect("update") },
          ...(scheduleOn ? [
            { type: "divider" as const },
            { label: t("providers.common.editSchedule"), isDisabled: busy || disconnected, onClick: openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: busy,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
          ] : []),
          { type: "divider" as const },
          ...credentials.items,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: t("providers.common.reconnect"), isDisabled: busy, onClick: reconnect }]
            : [{
              label: t("providers.common.disconnect"),
              variant: "destructive" as const,
              isDisabled: busy,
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

  const notice = (
    <PageNotice
      connection={connection}
      refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null}
      reconnecting={reconnecting}
      onReconnect={reconnect}
    />
  );

  const facts = details ? (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.organization")}>{details.orgName}</MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}>
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : run
              ? <DateText value={run.finishedAt} withTime />
              : t("providers.common.noRunYet")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {details.nextRunAt
            ? <DateText value={details.nextRunAt} withTime />
            : disconnected
              ? t("providers.common.stopped")
              : t("providers.common.notScheduled")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.region")}>{regionText}</MetadataListItem>
      </Facts>
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      {removal.dialog}
      {credentials.isOpen && <ConnectorConnect provider="jumpcloud" access={access} onReplacementClose={credentials.close} />}
      <OverlayPresence value={connectDrawer}>
        {(activeMode) => (
          <JumpcloudConnectDrawer
            key={`${activeMode}:${connectSession}`}
            mode={activeMode}
            current={details}
            busy={connecting}
            error={connectError}
            onSave={handleConnect}
            onClose={() => setConnectDrawer(null)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={editingSchedule && details !== null}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.jumpcloud.scheduledRunsReadJumpCloudAtThisIntervalIn")}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect && details !== null}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.jumpcloud.disconnectJumpCloud")}
          description={t("providers.jumpcloud.theSealedAPIKeyIsDeletedAndScheduled")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={disconnecting}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  const administrators = run?.receipt.inputs.administrators ?? null;
  const completedRun = run && !run.failure ? run : null;
  const diskEncryptionDetail = completedRun?.receipt.assessment.diskEncryptionDetail ?? null;
  const systemsUnreadable = completedRun?.receipt.inputs.systemsError != null;
  const diskEncryptionInScope = diskEncryptionDetail?.devices.filter((device) => device.standing !== "out_of_scope") ?? [];
  const diskEncryptionFailing = diskEncryptionDetail
    ? diskEncryptionDetail.notEncrypted
      + diskEncryptionDetail.keyNotEscrowed
      + diskEncryptionDetail.missingEncryptionReport
      + diskEncryptionDetail.missingFromRoster
    : 0;
  const testsDescription = !details
    ? disconnected
      ? t("providers.jumpcloud.earlierResultsFromThisWorkspaceStayReadableAfter")
      : t("providers.jumpcloud.earlierResultsFromThisWorkspaceStayReadableConnect")
    : run === null
      ? running
        ? t("providers.common.theFirstRunIsInProgressResultsAppear")
        : scheduleOn
          ? t("providers.jumpcloud.noResultYetTheFirstScheduledRunRecords")
          : t("providers.jumpcloud.noResultYetRunNowOrEnableThe2")
      : details.providerId
        ? t("providers.jumpcloud.theLatestResultsForThisProviderTenantOpen")
        : t("providers.jumpcloud.theLatestResultsForThisSingleOrganizationTenant");

  return (
    <Page
      type="connection"
      mark={JUMPCLOUD_MARK}
      status={<ConnectorHealthText state={!details || disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      {!details && (!disconnected || !run) && (
        <EmptyState
          headingLevel={2}
          variant="first-use"
          hint={disconnected
            ? t("providers.jumpcloud.reconnectJumpCloudFirstThenConnectAgainToRead")
            : t("providers.jumpcloud.connectReadsTheAdministratorAPIKeyFromThe")}
        >
          {disconnected ? t("providers.jumpcloud.noActiveJumpCloudConnection") : t("providers.jumpcloud.connectJumpCloud")}
        </EmptyState>
      )}

      {(details || run) && (
        <Region isDescriptionShown
          title={t("providers.common.tests")}
          meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
          description={testsDescription}
        >
          <JumpcloudTestsTable run={run} running={running} />
        </Region>
      )}

      {administrators !== null && (
        <Region
          title={t("providers.common.administrators")}
          description={t("providers.jumpcloud.providerAdministratorsReadFromJumpCloudForTheAdministrator")}
        >
          {administrators.length > 0 ? (
            <JumpcloudAdministratorsTable administrators={administrators} />
          ) : (
            <Text color="secondary">{t("providers.jumpcloud.noProviderAdministratorsWereReturnedInTheLatest")}</Text>
          )}
        </Region>
      )}

      {diskEncryptionDetail !== null && (
        <Region
          title={t("providers.common.managedComputers")}
          description={t("providers.jumpcloud.managedMacOSWindowsAndLinuxComputersEvaluatedFor")}
          actions={<ActionLink href={testRecordHref(DISK_ENCRYPTION_RULE_ID, "settings")} label={t("providers.jumpcloud.diskEncryptionSettings2")} />}
        >
          {systemsUnreadable && diskEncryptionInScope.length === 0 ? (
            <Text color="secondary">
              {diskEncryptionDetail.reason.trim() || t("providers.jumpcloud.managedComputersCouldNotBeReadInThe")}
            </Text>
          ) : (
            <>
              <Facts placement="page" aria-label={t("providers.jumpcloud.diskEncryptionSummary")}>
                <MetadataListItem label={t("providers.jumpcloud.inScope")}>{String(diskEncryptionDetail.inScope)}</MetadataListItem>
                <MetadataListItem label={t("providers.common.encrypted")}>
                  {t("providers.common.of2", { v0: connectorCount(diskEncryptionDetail.encrypted), v1: connectorCount(diskEncryptionDetail.inScope) })}
                </MetadataListItem>
                <MetadataListItem label={t("providers.jumpcloud.failing")}>{String(diskEncryptionFailing)}</MetadataListItem>
                <MetadataListItem label={t("providers.jumpcloud.undecided2")}>{String(diskEncryptionDetail.undecided)}</MetadataListItem>
              </Facts>
              {diskEncryptionInScope.length > 0 ? (
                <JumpcloudDiskEncryptionTable devices={diskEncryptionInScope} />
              ) : (
                <Text color="secondary">{t("providers.jumpcloud.noManagedComputersInScopeInTheLatest")}</Text>
              )}
            </>
          )}
        </Region>
      )}

      <Region
        title={t("providers.common.access")}
        description={t("providers.jumpcloud.jumpcloudOpenAPIReadOnlyScopesCheckedByThe2")}
      >
        <Facts placement="page">
          {details ? (
            <>
              <MetadataListItem label={t("providers.common.organizationID")}>
                <MachineText>{details.orgId}</MachineText>
              </MetadataListItem>
              {details.providerId && (
                <MetadataListItem label={t("providers.jumpcloud.providerID")}>
                  <MachineText>{details.providerId}</MachineText>
                </MetadataListItem>
              )}
              <MetadataListItem label={t("providers.common.connectedBy")}>
                <Person person={details.connectedBy} />
              </MetadataListItem>
              <MetadataListItem label={t("providers.common.connected")}>
                <DateText value={details.connectedAt} withTime />
              </MetadataListItem>
            </>
          ) : (
            <MetadataListItem label={t("providers.common.region")}>{regionText}</MetadataListItem>
          )}
        </Facts>
        <Rows aria-label={t("providers.jumpcloud.jumpcloudAccess")}>
          {connection.scopes.map((scope) => {
            const status = (
              <LifecycleText
                kind="connector_scope"
                state={scope.granted === null ? "unchecked" : scope.granted ? "granted" : "missing"}
              />
            );
            return (
              <ListItem
                key={scope.scope}
                align="first-line"
                label={<MachineText><BreakAtSeparators value={scope.scope} /></MachineText>}
                description={(
                  <TightStack>
                    <Text color="secondary">{scope.purpose}</Text>
                    {narrow && status}
                  </TightStack>
                )}
                endContent={narrow ? undefined : status}
              />
            );
          })}
        </Rows>
      </Region>
    </Page>
  );
}
