import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useId, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import {
  ContentStack,
  Facts,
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
import { renderOverlayError, shouldCloseRenderOverlay } from "./actionResult";
import { ConnectRenderDrawer } from "./ConnectRenderDrawer";
import { RenderTestsTable } from "./RenderTestsTable";
import {
  buildTestRows,
  PLAN_LABELS,
  RUN_FAILURES,
  type RenderNoticeFailure,
} from "./rules";
import type { RenderConnection as Connection, RenderConnectRequest } from "./transport";
import { useRenderConnection } from "./useRenderConnection";

const RENDER_MARK = { kind: "connector", id: "render" } as const;
const SCHEDULE_SUBTITLE = "Scheduled runs read the Render workspace at this interval, in UTC, until you turn the schedule off.";

/**
 * The single page notice (DESIGN.md pattern 18), most pressing first: failed refresh, disconnected
 * state, failed verification, a run that read nothing, missing read-only scopes, or an unreadable
 * server key file.
 */
function PageNotice({
  connection,
  verifyFailed,
  refreshFailure,
}: {
  connection: Connection;
  verifyFailed: RenderNoticeFailure | null;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
}) {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Render data could not be refreshed"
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
        title="Render is disconnected"
        description="Scheduled runs are stopped and earlier results stay. Connect Render again to resume tests."
      />
    );
  }
  if (verifyFailed) {
    return (
      <Banner
        status="error"
        role="alert"
        title={verifyFailed.title}
        description={verifyFailed.description}
      />
    );
  }
  if (connection.latestRun?.failure) {
    const failure = RUN_FAILURES[connection.latestRun.failure];
    return (
      <Banner
        status="error"
        role="alert"
        title={failure.title}
        description={failure.description}
      />
    );
  }
  const missingScopes = connection.scopes.filter((scope) => scope.granted === false).map((scope) => scope.scope);
  if (missingScopes.length > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`Render did not grant ${missingScopes.length === 1 ? "1 required scope" : `${missingScopes.length} required scopes`}`}
        description={`Tests that need ${missingScopes.join(", ")} record insufficient evidence until those read-only scopes are granted.`}
      />
    );
  }
  if (!connection.hasTokenFile) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Render API key file is not ready"
        description="Confirm the read-only Render API key file is configured and readable on the server before connecting."
      />
    );
  }
  return null;
}

/** The Render workspace this workspace reads through a scoped read-only API key (never calling secret endpoints): its facts, 29 tests, and scopes. */
export default function RenderConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const headingId = useId();
  const narrow = useIsNarrow();
  const toast = useActionToast();
  const [connectOpen, setConnectOpen] = useState(false);
  const [connectError, setConnectError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const {
    load,
    busy,
    verifyFailed,
    refreshFailure,
    refresh,
    connect,
    verify,
    runNow,
    saveSchedule,
    disconnect,
  } = useRenderConnection(access);

  const openConnect = useCallback(() => {
    toast.clearFailures();
    setConnectError("");
    setConnectOpen(true);
  }, [toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const openDisconnect = useCallback(() => {
    toast.clearFailures();
    setDisconnectError("");
    setConfirmingDisconnect(true);
  }, [toast]);

  const latestRun = load.kind === "ready" ? load.connection.latestRun : null;
  const testRows = useMemo(() => buildTestRows(latestRun), [latestRun]);

  if (load.kind === "loading") return <WorkspacePending view="render" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={RENDER_MARK} actions={null}>
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>Render is not available here</Heading>}
          description="The Render connector is unavailable in this workspace."
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={RENDER_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the Render connection</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={RENDER_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="Render"
          labelledBy={headingId}
          access={access}
          consequence="Render security tests cannot run until the server administrator sets up a read-only Render API key for this workspace."
        />
      </Page>
    );
  }

  const details = connection.connection;
  const { running, disconnected, schedule } = connection;
  const isConnected = details !== null && !disconnected;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? "Run again" : "Run now";

  async function submitConnect(request: RenderConnectRequest) {
    setConnectError("");
    const result = await connect(request, isConnected);
    if (shouldCloseRenderOverlay(result)) setConnectOpen(false);
    else setConnectError(renderOverlayError(result));
  }

  async function submitSchedule(hours: number, enabled: boolean, fromDialog: boolean) {
    setScheduleError("");
    const result = await saveSchedule({ intervalHours: hours, enabled }, fromDialog);
    if (shouldCloseRenderOverlay(result)) setEditingSchedule(false);
    else if (fromDialog) setScheduleError(renderOverlayError(result));
  }

  async function confirmDisconnect() {
    setDisconnectError("");
    const result = await disconnect();
    if (shouldCloseRenderOverlay(result)) setConfirmingDisconnect(false);
    else setDisconnectError(renderOverlayError(result));
  }

  const linksOut = [
    { label: "Open Setup check", href: views["setup-check"].href },
    { label: "Manage connectors", href: views.connectors.href },
  ];

  const headerActions = !isConnected ? (
    <>
      <Button
        label={disconnected ? "Reconnect Render" : "Connect Render"}
        variant="primary"
        isDisabled={busy !== ""}
        onClick={openConnect}
      />
      <PageHeaderMenu label="Render connection actions" items={linksOut} />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label="Enable schedule"
          variant="secondary"
          isDisabled={busy !== "" || running}
          onClick={openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={busy === "run" || running}
        isDisabled={busy !== "" || running}
        onClick={runNow}
      />
      <PageHeaderMenu
        label="Render connection actions"
        items={[
          { label: "Edit connection", isDisabled: busy !== "" || running, onClick: openConnect },
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: busy !== "" || running, onClick: openSchedule },
            {
              label: "Disable schedule",
              isDisabled: busy !== "",
              onClick: () => void submitSchedule(intervalHours, false, false),
            },
          ] : []),
          { type: "divider" as const },
          ...linksOut,
          { type: "divider" as const },
          {
            label: "Disconnect",
            variant: "destructive" as const,
            isDisabled: busy !== "",
            onClick: openDisconnect,
          },
        ]}
      />
    </>
  );

  const notice = (
    <PageNotice
      connection={connection}
      verifyFailed={verifyFailed}
      refreshFailure={refreshFailure}
    />
  );

  const facts = details ? (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Workspace">{details.targetName}</MetadataListItem>
        <MetadataListItem label="Schedule">
          {scheduleOn ? intervalText(schedule!.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : latestRun
              ? <DateText value={latestRun.finishedAt} withTime />
              : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {disconnected
            ? "Stopped"
            : connection.nextRunAt
              ? <DateText value={connection.nextRunAt} withTime />
              : "Not scheduled"}
        </MetadataListItem>
        <MetadataListItem label="Plan">{PLAN_LABELS[details.plan]}</MetadataListItem>
      </Facts>
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      <ConnectRenderDrawer
        isOpen={connectOpen}
        details={isConnected ? details : null}
        busy={busy === "connect"}
        error={connectError}
        onSave={(request) => void submitConnect(request)}
        onClose={() => { setConnectOpen(false); setConnectError(""); }}
      />

      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={busy === "schedule"}
          error={scheduleError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => void submitSchedule(hours, true, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={`Disconnect ${details?.targetName ?? "Render"}?`}
          description="The sealed Render API key is removed and scheduled runs stop. Earlier runs, checks and receipts stay readable and exportable. You can connect again later."
          actionLabel="Disconnect"
          actionVariant="destructive"
          isBusy={busy === "disconnect"}
          error={disconnectError || undefined}
          onConfirm={() => void confirmDisconnect()}
        />
      </OverlayPresence>
    </>
  );

  const testsDescription = !isConnected && latestRun === null
    ? "Connect a Render workspace to run automated security tests."
    : latestRun === null
      ? running
        ? "The first run is in progress. Results appear here when it finishes."
        : scheduleOn
          ? "No result yet. The first scheduled run records results for the Render workspace."
          : "No result yet. Run now, or enable the schedule, to collect evidence from Render."
      : running
        ? "A run is in progress. Results update here when it finishes."
        : "The latest result for each Render test. Open a test to inspect its history and rule versions.";

  return (
    <Page
      type="connection"
      mark={RENDER_MARK}
      status={<ConnectorHealthText state={isConnected ? connection.health : "not_configured"} />}
      actions={headerActions}
      notice={notice}
      facts={facts}
      overlays={overlays}
    >
      <Region
        title="Tests"
        meta={running ? <LifecycleText kind="connector_run" state="running" /> : `${testRows.length} tests`}
        description={testsDescription}
      >
        {!isConnected && latestRun === null ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title={disconnected ? "Reconnect Render" : "Connect Render"}
            description="Connect verifies the server's read-only Render API key and selects the Render workspace to collect evidence from."
          />
        ) : (
          <RenderTestsTable
            rows={testRows}
            finishedAt={latestRun?.finishedAt ?? null}
            running={running}
          />
        )}
      </Region>

      <Region
        title="Access"
        description={isConnected
          ? "Read-only permissions the scoped API key needs, and whether the latest run held each one. Open Compliance never calls secret endpoints, though Render bundles View webhooks into the Workspaces Read row."
          : "Grant only these specific Read rows rather than the Render Dashboard Read only preset. Open Compliance never calls secret endpoints, though Render bundles View webhooks into the Workspaces Read row."}
        actions={isConnected ? (
          <Button
            label="Verify connection"
            variant="secondary"
            isLoading={busy === "verify"}
            isDisabled={busy !== "" || running}
            onClick={verify}
          />
        ) : undefined}
      >
        {(details || connection.secretReference) && (
          <Facts placement="page">
            {details && (
              <MetadataListItem label="Connected by">
                <Person person={details.connectedBy} />
              </MetadataListItem>
            )}
            {details && (
              <MetadataListItem label="Connected">
                <DateText value={details.connectedAt} withTime />
              </MetadataListItem>
            )}
            {connection.secretReference && (
              <MetadataListItem label="Key file">
                <Identifier value={connection.secretReference} label="API key file path" isWhole />
              </MetadataListItem>
            )}
            {details?.orgId && (
              <MetadataListItem label="Organization">
                <Identifier value={details.orgId} label="Render organization ID" />
              </MetadataListItem>
            )}
          </Facts>
        )}
        {connection.scopes.length > 0 && (
          <Rows aria-label="Render access">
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
                  label={<Text weight="semibold">{scope.scope}</Text>}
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
        )}
      </Region>
    </Page>
  );
}
