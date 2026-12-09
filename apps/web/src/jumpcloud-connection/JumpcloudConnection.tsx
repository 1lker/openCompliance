import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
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
  Facts,
  MachineText,
  Page,
  PageHeaderMenu,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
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

const JUMPCLOUD_MARK = { kind: "connector", id: "jumpcloud" } as const;

type Load = { kind: "loading" } | { kind: "error" } | { kind: "ready"; connection: Connection };
type ScheduleChange = { intervalHours: number; enabled: boolean };

const REGION_LABELS: Record<JumpcloudRegion, string> = {
  us: "US",
  eu: "EU",
  in: "India",
};

const FAILURES: Record<JumpcloudRunFailure, { title: string; description: string }> = {
  key_unreadable: {
    title: "The sealed API key could not be opened",
    description: "Nothing was read. Replace the key file in OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE and update the connection, then run again.",
  },
  key_refused: {
    title: "JumpCloud refused the API key",
    description: "Nothing was read. The key may have been reset or revoked: place a new administrator API key in the server file and update the connection.",
  },
  unavailable: {
    title: "JumpCloud could not be reached",
    description: "Nothing was read. Run again; connection health shows when JumpCloud answers.",
  },
};

function isSessionFailure(error: unknown): boolean {
  return isAuthError(error);
}

function connectErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.code === "collection_paused") {
      return "Collection is paused for this workspace.";
    }
    if (error.status === 502) return "JumpCloud could not be reached. Try again.";
    if (error.status === 400) return "Check the organization ID and provider ID and try again.";
    switch (error.code) {
      case "connector_disconnected":
        return "JumpCloud is disconnected. Reconnect it before connecting again.";
      case "jumpcloud_api_key_unreadable":
        return "The API key file could not be read. Check OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE on the server.";
      case "jumpcloud_api_key_refused":
        return "JumpCloud refused the API key. Check the key file on the server.";
      case "jumpcloud_missing_scope":
        return "JumpCloud denied organization reads (OpenAPI scope organizations.readonly). Use an administrator with the built-in Read Only role or a Custom Admin Role with organization read access, or enter an Organization ID.";
      case "jumpcloud_organization_not_found":
        return "No matching JumpCloud organization was found. Check the Organization ID.";
      case "jumpcloud_org_id_required":
        return "This API key accesses multiple organizations. Enter an Organization ID.";
      default:
        break;
    }
  }
  return "JumpCloud could not be connected. Try again.";
}

function verifyErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 404) return "JumpCloud is not connected.";
    if (error.code === "collection_paused") {
      return "Collection is paused for this workspace.";
    }
    if (error.status === 502) return "JumpCloud could not be reached. Try again.";
    switch (error.code) {
      case "connector_disconnected":
        return "JumpCloud is disconnected.";
      case "jumpcloud_api_key_unreadable":
        return "The sealed API key could not be opened. Update the connection from the server key file.";
      case "jumpcloud_api_key_refused":
        return "JumpCloud refused the API key.";
      case "jumpcloud_missing_scope":
        return "JumpCloud denied organization reads (OpenAPI scope organizations.readonly). Use an administrator with the built-in Read Only role or a Custom Admin Role with organization read access.";
      case "jumpcloud_organization_not_found":
        return "The connected JumpCloud organization was not found.";
      default:
        break;
    }
  }
  return "JumpCloud could not be verified. Try again.";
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
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="JumpCloud data could not be refreshed"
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
        title="JumpCloud is disconnected"
        description={(
          <Text>
            The sealed API key was removed and scheduled runs are stopped; earlier results stay. Reconnect here or on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link>, then connect JumpCloud again.
          </Text>
        )}
        endContent={(
          <Button
            label="Reconnect"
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
          title="JumpCloud was updated after the latest failed run"
          description="The connection was verified when saved. Run again to record fresh results."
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
        title="JumpCloud refused the API key"
        description="Replace the administrator API key in the server file and update the connection before running again."
      />
    );
  }
  const missing = run?.receipt.inputs.missingScopes ?? [];
  if (missing.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`JumpCloud denied ${missing.join(", ")}`}
        description="These are JumpCloud OpenAPI scopes checked by the API. Tests that need them record insufficient evidence until the administrator behind the API key holds the built-in Read Only role or a Custom Admin Role with the required read permissions."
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
        title="Directory Insights and System Insights are not enabled on this JumpCloud plan"
        description="The Directory Insights test stays undecided until Directory Insights is enabled on a qualifying JumpCloud plan. macOS and Windows computers are still judged from JumpCloud's systems inventory, while Linux computers and any computer without reported encryption status stay undecided until the System Insights add-on is enabled. This is a plan licence requirement, not a revoked API key or missing permission."
      />
    );
  }
  if (directoryInsightsOutOfLicence) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Directory Insights is not enabled on this JumpCloud plan"
        description="The Directory Insights test records insufficient evidence until Directory Insights is enabled on a qualifying JumpCloud plan for the organization. This is a plan licence requirement, not a revoked API key or missing permission."
      />
    );
  }
  if (systemInsightsBlocksScope) {
    return (
      <Banner
        status="warning"
        role="status"
        title="System Insights is not enabled on this JumpCloud plan"
        description="macOS and Windows computers are judged from JumpCloud's systems inventory, while Linux computers and any computer without reported encryption status stay undecided until the System Insights add-on is enabled. This is a licence requirement, not a revoked API key or missing permission."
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
        title={`${names.join(", ")} not set`}
        description={(
          <>
            Managed computers stay undecided and the disk encryption test records insufficient evidence until an
            operator sets the required parameter on{" "}
            <Link href={testRecordHref(DISK_ENCRYPTION_RULE_ID, "settings")} hasUnderline>Disk encryption Settings</Link>.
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
        title="System Insights is not enabled on this JumpCloud plan"
        description="macOS and Windows computers were judged from JumpCloud's systems inventory. Enable the System Insights add-on to add per-volume detail or check Linux computers."
      />
    );
  }
  return null;
}

/** The JumpCloud connection: its state, organization, tests, provider administrators and access. */
export default function JumpcloudConnection({ access }: { access: WorkspaceAccess }) {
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
        toast.done(updating ? "JumpCloud connection updated" : "JumpCloud connected");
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
      onSuccess: () => toast.done("JumpCloud connection verified"),
      onError: (error) => {
        if (isSessionFailure(error)) return;
        toast.failed(verifyErrorMessage(error));
        if (error instanceof ApiError && (error.status === 404 || error.status === 409)) refresh();
      },
    });
  }, [triggerVerify, toast, refresh]);

  const runNow = useCallback(() => {
    startRun(undefined, {
      onSuccess: () => toast.done("JumpCloud tests ran"),
      onError: (error) => {
        if (isSessionFailure(error)) return;
        if (error instanceof ApiError) {
          if (error.status === 404) {
            toast.failed("JumpCloud is not connected.");
            refresh();
            return;
          }
          if (error.code === "collection_paused") {
            toast.failed("Collection is paused for this workspace.");
            return;
          }
          if (error.code === "jumpcloud_run_in_progress" || error.code === "connector_disconnected") {
            toast.failed(error.code === "jumpcloud_run_in_progress" ? "A run is already in progress." : "JumpCloud is disconnected.");
            refresh();
            return;
          }
        }
        toast.failed("JumpCloud tests could not run.", { retry: runNow });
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
        toast.done(change.enabled ? "Schedule saved" : "Schedule turned off");
      },
      onError: (error) => {
        if (isSessionFailure(error)) return;
        const message = error instanceof ApiError && error.status === 404
          ? "JumpCloud is not connected."
          : error instanceof ApiError && error.code === "connector_disconnected"
            ? "JumpCloud is disconnected."
            : "The schedule could not be saved. Try again.";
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
        toast.done("JumpCloud disconnected.");
      },
      onError: (error) => {
        if (isSessionFailure(error)) return;
        if (error instanceof ApiError && error.status === 404) {
          setConfirmingDisconnect(false);
          toast.failed("JumpCloud is not connected.");
          refresh();
          return;
        }
        if (error instanceof ApiError && error.code === "collection_paused") {
          setDisconnectError("Collection is paused for this workspace.");
          return;
        }
        setDisconnectError("JumpCloud could not be disconnected. Try again.");
      },
    });
  }, [performDisconnect, toast, refresh]);

  const reconnect = useCallback(() => {
    performReconnect(undefined, {
      onSuccess: () => toast.done("JumpCloud reconnected. Connect again to seal the API key."),
      onError: (error) => {
        if (isSessionFailure(error)) return;
        toast.failed("JumpCloud could not be reconnected. Try again.");
      },
    });
  }, [performReconnect, toast]);

  if (load.kind === "loading") return <WorkspacePending view="jumpcloud" />;
  if (load.kind === "error") {
    return (
      <Page type="connection" mark={JUMPCLOUD_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the JumpCloud connection</Heading>}
          description="The connection and the latest result could not be read. Try again."
          endContent={<Button label="Retry" onClick={() => refresh()} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={JUMPCLOUD_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="JumpCloud"
          labelledBy={headingId}
          access={access}
          consequence="JumpCloud tests cannot run until the server administrator configures a JumpCloud API key file for this workspace."
        />
        {connection.scopes.length > 0 && (
          <Region
            title="Access"
            meta={`${connection.scopes.length} scopes`}
            description="JumpCloud OpenAPI read-only scopes checked by the API (including systems.readonly and systeminsights.readonly for managed computers and disk encryption). Assign the administrator behind the API key the built-in Read Only role or a Custom Admin Role with read permissions only. Never grant full-disk encryption recovery-key access."
          >
            <Rows aria-label="JumpCloud access">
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
  const runLabel = run ? "Run again" : "Run now";
  const regionText = connection.region ? REGION_LABELS[connection.region] : "Not available";

  const linksOut = [
    { label: "Open Setup check", href: views["setup-check"].href },
    { label: "Manage connectors", href: views.connectors.href },
  ];

  const headerActions = !details ? (
    <>
      <Button
        label="Connect JumpCloud"
        variant="primary"
        isDisabled={busy || disconnected}
        onClick={() => openConnect("connect")}
      />
      <PageHeaderMenu
        label="JumpCloud connection actions"
        items={[
          ...linksOut,
          ...(disconnected ? [
            { type: "divider" as const },
            { label: "Reconnect", isDisabled: busy, onClick: reconnect },
          ] : []),
        ]}
      />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label="Enable schedule"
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
        label="JumpCloud connection actions"
        items={[
          { label: "Verify connection", isDisabled: busy || disconnected, onClick: verifyNow },
          { label: "Update connection", isDisabled: busy || disconnected, onClick: () => openConnect("update") },
          ...(scheduleOn ? [
            { type: "divider" as const },
            { label: "Edit schedule", isDisabled: busy || disconnected, onClick: openSchedule },
            {
              label: "Disable schedule",
              isDisabled: busy,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
          ] : []),
          { type: "divider" as const },
          ...linksOut,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: "Reconnect", isDisabled: busy, onClick: reconnect }]
            : [{
              label: "Disconnect",
              variant: "destructive" as const,
              isDisabled: busy,
              onClick: () => {
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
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
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Organization">{details.orgName}</MetadataListItem>
        <MetadataListItem label="Schedule">
          {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : run
              ? <DateText value={run.finishedAt} withTime />
              : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {details.nextRunAt
            ? <DateText value={details.nextRunAt} withTime />
            : disconnected
              ? "Stopped"
              : "Not scheduled"}
        </MetadataListItem>
        <MetadataListItem label="Region">{regionText}</MetadataListItem>
      </Facts>
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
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
          subtitle="Scheduled runs read JumpCloud at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect && details !== null}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect JumpCloud?"
          description="The sealed API key is deleted and scheduled runs stop. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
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
      ? "Earlier results from this workspace stay readable after JumpCloud is disconnected."
      : "Earlier results from this workspace stay readable. Connect JumpCloud to record new results."
    : run === null
      ? running
        ? "The first run is in progress. Results appear here when it finishes."
        : scheduleOn
          ? "No result yet. The first scheduled run records results for all five JumpCloud tests."
          : "No result yet. Run now, or enable the schedule, to record results for all five JumpCloud tests."
      : details.providerId
        ? "The latest results for this provider tenant. Open any test to inspect its history, settings and rule versions."
        : "The latest results for this single-organization tenant. Because JumpCloud exposes no per-administrator API outside provider tenants, upload a screenshot of the Admin Portal Administrators list as manual evidence.";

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
          title={disconnected ? "No active JumpCloud connection" : "Connect JumpCloud"}
          description={disconnected
            ? "Reconnect JumpCloud first, then connect again to read the API key from the server file and resume tests."
            : "Connect reads the administrator API key from the server's configured file, verifies your JumpCloud organization and seals the key at rest."}
        />
      )}

      {(details || run) && (
        <Region
          title="Tests"
          meta={running ? <LifecycleText kind="connector_run" state="running" /> : undefined}
          description={testsDescription}
        >
          <JumpcloudTestsTable run={run} running={running} />
        </Region>
      )}

      {administrators !== null && (
        <Region
          title="Administrators"
          description="Provider administrators read from JumpCloud for the administrator multi-factor authentication test."
        >
          {administrators.length > 0 ? (
            <JumpcloudAdministratorsTable administrators={administrators} />
          ) : (
            <Text color="secondary">No provider administrators were returned in the latest run.</Text>
          )}
        </Region>
      )}

      {diskEncryptionDetail !== null && (
        <Region
          title="Managed computers"
          description="Managed macOS, Windows and Linux computers evaluated for full-disk encryption (sleeping laptops stay in scope). Check-in age window and excluded systems come from Disk encryption Settings."
          actions={<Link href={testRecordHref(DISK_ENCRYPTION_RULE_ID, "settings")} hasUnderline>Disk encryption Settings</Link>}
        >
          {systemsUnreadable && diskEncryptionInScope.length === 0 ? (
            <Text color="secondary">
              {diskEncryptionDetail.reason.trim() || "Managed computers could not be read in the latest run."}
            </Text>
          ) : (
            <>
              <Facts placement="page" aria-label="Disk encryption summary">
                <MetadataListItem label="In scope">{String(diskEncryptionDetail.inScope)}</MetadataListItem>
                <MetadataListItem label="Encrypted">
                  {`${diskEncryptionDetail.encrypted} of ${diskEncryptionDetail.inScope}`}
                </MetadataListItem>
                <MetadataListItem label="Failing">{String(diskEncryptionFailing)}</MetadataListItem>
                <MetadataListItem label="Undecided">{String(diskEncryptionDetail.undecided)}</MetadataListItem>
              </Facts>
              {diskEncryptionInScope.length > 0 ? (
                <JumpcloudDiskEncryptionTable devices={diskEncryptionInScope} />
              ) : (
                <Text color="secondary">No managed computers in scope in the latest run.</Text>
              )}
            </>
          )}
        </Region>
      )}

      <Region
        title="Access"
        description="JumpCloud OpenAPI read-only scopes checked by the API (including systems.readonly and systeminsights.readonly for managed computers and disk encryption), and whether the latest run succeeded under each one. Assign the administrator behind the API key the built-in Read Only role or a Custom Admin Role with read permissions only. Never grant full-disk encryption recovery-key access."
      >
        <Facts placement="page">
          {details ? (
            <>
              <MetadataListItem label="Organization ID">
                <MachineText>{details.orgId}</MachineText>
              </MetadataListItem>
              {details.providerId && (
                <MetadataListItem label="Provider ID">
                  <MachineText>{details.providerId}</MachineText>
                </MetadataListItem>
              )}
              <MetadataListItem label="Connected by">
                <Person person={details.connectedBy} />
              </MetadataListItem>
              <MetadataListItem label="Connected">
                <DateText value={details.connectedAt} withTime />
              </MetadataListItem>
            </>
          ) : (
            <MetadataListItem label="Region">{regionText}</MetadataListItem>
          )}
        </Facts>
        <Rows aria-label="JumpCloud access">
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
