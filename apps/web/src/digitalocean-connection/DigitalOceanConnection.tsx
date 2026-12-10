import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useId, useMemo, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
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
  countMissingPermissionTests,
  PLAN_LABELS,
  RUN_FAILURES,
  type FailureNotice,
} from "./catalog";
import ConnectDialog from "./ConnectDialog";
import DigitalOceanTestsTable from "./DigitalOceanTestsTable";
import type { DigitaloceanConnection, DigitaloceanTargetMismatch } from "./transport";
import { useDigitalOceanConnection } from "./useDigitalOceanConnection";

const DIGITALOCEAN_MARK = { kind: "connector", id: "digitalocean" } as const;
const SCHEDULE_SUBTITLE = "Scheduled runs read the connected DigitalOcean team at this interval, in UTC, until you turn the schedule off.";

type Load =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: DigitaloceanConnection };

/**
 * The one notice the page shows, most pressing first: refresh failure, disconnected state,
 * token target mismatch, verify failure, top-level run failure, or missing read scopes.
 */
function PageNotice({
  connection,
  refreshFailure,
  targetMismatch,
  verifyFailed,
  missingPermissionCount,
  onReconnect,
}: {
  connection: DigitaloceanConnection;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
  targetMismatch: DigitaloceanTargetMismatch | null;
  verifyFailed: FailureNotice | null;
  missingPermissionCount: number;
  onReconnect: () => void;
}): ReactNode {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="DigitalOcean data could not be refreshed"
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
        title="DigitalOcean is disconnected"
        description="Scheduled runs are stopped and earlier results stay. Reconnect DigitalOcean to run the tests again."
      />
    );
  }
  const mismatch = targetMismatch ?? connection.latestRun?.receipt.inputs.targetMismatch ?? null;
  if (mismatch) {
    return (
      <Banner
        status="error"
        role="alert"
        title="The token now resolves to a different DigitalOcean account"
        description="Collection stopped so evidence from another team is never mixed with this connection. Reconnect DigitalOcean to switch accounts."
        endContent={<Button label="Reconnect" variant="secondary" onClick={onReconnect} />}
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
  const failure = connection.latestRun?.failure ? RUN_FAILURES[connection.latestRun.failure] : null;
  if (failure) {
    return (
      <Banner
        status="error"
        role="alert"
        title={failure.title}
        description={failure.description}
      />
    );
  }
  if (missingPermissionCount > 0) {
    return (
      <Banner
        status="warning"
        role="status"
        title={`${missingPermissionCount} test${missingPermissionCount === 1 ? " is" : "s are"} missing read scopes`}
        description="Tests that need missing custom read-only scopes record insufficient evidence until the Personal Access Token includes the scopes listed under Access."
      />
    );
  }
  return undefined;
}

/** The DigitalOcean team connected to this workspace, its 32 posture tests, schedule, and read-only access. */
export default function DigitalOceanConnection({ access }: {
  access: WorkspaceAccess;
}) {
  const headingId = useId();
  const state = useDigitalOceanConnection(access);
  const { query, refresh } = state;

  const load: Load = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? (query.error instanceof ApiError && query.error.status === 404
        ? { kind: "unavailable" }
        : { kind: "error" })
      : { kind: "loading" };

  const latestRun = load.kind === "ready" ? load.connection.latestRun : null;
  const testRows = useMemo(() => buildTestRows(latestRun), [latestRun]);

  if (load.kind === "loading") return <WorkspacePending view="digitalocean" />;

  if (load.kind === "unavailable") {
    return (
      <Page type="connection" mark={DIGITALOCEAN_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="DigitalOcean"
          labelledBy={headingId}
          access={access}
          consequence="DigitalOcean posture tests are unavailable in this workspace."
        />
      </Page>
    );
  }

  if (load.kind === "error") {
    return (
      <Page type="connection" mark={DIGITALOCEAN_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load the DigitalOcean connection</Heading>}
          description="The connection and the latest results could not be read. Try again."
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      </Page>
    );
  }

  const { connection } = load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={DIGITALOCEAN_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="DigitalOcean"
          labelledBy={headingId}
          access={access}
          consequence="DigitalOcean posture tests cannot run until the server administrator configures a custom-scoped read-only Personal Access Token file for this workspace."
        />
      </Page>
    );
  }

  const details = connection.connection;
  const isConnected = details !== null && !connection.disconnected;
  const { running, disconnected, schedule } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? "Run again" : "Run now";
  const busy = state.connecting || state.verifying || state.runningNow || state.savingSchedule || state.disconnecting;

  const linksOut = [
    { label: "Open Setup check", href: views["setup-check"].href },
    { label: "Manage connectors", href: views.connectors.href },
  ];

  const headerActions = !isConnected ? (
    <>
      <Button
        label={disconnected ? "Reconnect DigitalOcean" : "Connect DigitalOcean"}
        variant="primary"
        isLoading={state.connecting}
        isDisabled={busy}
        onClick={() => state.openConnect(disconnected ? "reconnect" : "connect")}
      />
      <PageHeaderMenu label="DigitalOcean connection actions" items={linksOut} />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label="Enable schedule"
          variant="secondary"
          isDisabled={state.savingSchedule || disconnected}
          onClick={state.openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={state.runningNow || running}
        isDisabled={state.runningNow || running || disconnected}
        onClick={state.runNow}
      />
      <PageHeaderMenu
        label="DigitalOcean connection actions"
        items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: state.savingSchedule || disconnected, onClick: state.openSchedule },
            {
              label: "Disable schedule",
              isDisabled: state.savingSchedule,
              onClick: () => state.changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          {
            label: "Change plan",
            isDisabled: busy,
            onClick: () => state.openConnect("plan"),
          },
          { type: "divider" as const },
          ...linksOut,
          { type: "divider" as const },
          {
            label: "Disconnect",
            variant: "destructive" as const,
            isDisabled: state.disconnecting,
            onClick: state.openDisconnect,
          },
        ]}
      />
    </>
  );

  const missingPermissionCount = countMissingPermissionTests(latestRun);
  const notice = (
    <PageNotice
      connection={connection}
      refreshFailure={query.isRefetchError ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh } : null}
      targetMismatch={state.targetMismatch}
      verifyFailed={state.verifyFailed}
      missingPermissionCount={missingPermissionCount}
      onReconnect={() => state.openConnect("reconnect")}
    />
  );

  const connectionFacts: FactItem[] = details
    ? [
      {
        label: "Team",
        value: details.targetName || <MachineText>{details.targetId}</MachineText>,
      },
      {
        label: "Schedule",
        value: scheduleOn ? intervalText(intervalHours) : "Off",
      },
      {
        label: "Latest run",
        value: running ? (
          <LifecycleText kind="connector_run" state="running" />
        ) : latestRun ? (
          <DateText value={latestRun.finishedAt} withTime />
        ) : (
          "No run yet"
        ),
      },
      {
        label: "Next run",
        value: connection.nextRunAt ? (
          <DateText value={connection.nextRunAt} withTime />
        ) : disconnected ? (
          "Stopped"
        ) : (
          "Not scheduled"
        ),
      },
      {
        label: "Plan",
        value: PLAN_LABELS[details.plan],
      },
    ]
    : [];

  const facts = connectionFacts.length > 0 ? (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page" items={connectionFacts} />
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      <OverlayPresence value={state.connectMode}>
        {(activeMode) => (
          <ConnectDialog
            mode={activeMode}
            initialPlan={details?.plan ?? "standard"}
            secretReference={connection.secretReference}
            busy={state.connecting}
            error={state.connectError}
            onSave={state.submitConnect}
            onClose={state.closeConnect}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={state.editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={state.savingSchedule}
          error={state.scheduleError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => state.changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={state.closeSchedule}
        />
      </OverlayPresence>

      <OverlayPresence value={state.confirmingDisconnect}>
        <ConfirmDialog
          onClose={state.closeDisconnect}
          title={details?.targetName ? `Disconnect ${details.targetName}?` : "Disconnect DigitalOcean?"}
          description="The sealed Personal Access Token is deleted and scheduled runs stop. Earlier runs, checks, and receipts stay readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
          actionVariant="destructive"
          isBusy={state.disconnecting}
          error={state.disconnectError || undefined}
          onConfirm={state.confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  const accessFacts: FactItem[] = [
    ...(connection.secretReference
      ? [{
        label: "Token file",
        value: <Identifier value={connection.secretReference} label="token file path" isWhole />,
      }]
      : []),
    ...(details
      ? [
        { label: "Connected by", value: <Person person={details.connectedBy} /> },
        { label: "Connected", value: <DateText value={details.connectedAt} withTime /> },
      ]
      : []),
  ];

  const testsDescription = !isConnected && latestRun === null
    ? "Connect DigitalOcean to run all 32 automated security posture tests."
    : latestRun === null
      ? running
        ? "The first run is in progress. Results appear here when it finishes."
        : scheduleOn
          ? "No results yet. The first scheduled run records results for the connected team."
          : "No results yet. Run now, or enable the schedule, to record results for the connected team."
      : "Latest results for the connected team. Open a test to inspect its history and rule versions.";

  return (
    <Page
      type="connection"
      mark={DIGITALOCEAN_MARK}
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
            title={disconnected ? "Reconnect DigitalOcean" : "Connect DigitalOcean"}
            description="Connect verifies the server's custom-scoped read-only Personal Access Token against your DigitalOcean team and enables all 32 automated posture tests."
          />
        ) : (
          <DigitalOceanTestsTable
            rows={testRows}
            finishedAt={latestRun?.finishedAt ?? null}
            running={running}
          />
        )}
      </Region>

      <Region
        title="Access"
        description="Open Compliance reads DigitalOcean through a custom-scoped read-only Personal Access Token file on the server and writes nothing to your account."
        actions={isConnected ? (
          <Button
            label="Verify connection"
            variant="secondary"
            isLoading={state.verifying}
            isDisabled={state.verifying || state.runningNow || running}
            onClick={state.verify}
          />
        ) : undefined}
      >
        {accessFacts.length > 0 && <Facts placement="page" items={accessFacts} />}
        {connection.scopes.length > 0 && (
          <Rows aria-label="DigitalOcean scopes">
            {connection.scopes.map((scope) => (
              <ListItem
                key={scope.scope}
                label={<MachineText><BreakAtSeparators value={scope.scope} /></MachineText>}
                description={<Text color="secondary">{scope.purpose}</Text>}
              />
            ))}
          </Rows>
        )}
      </Region>
    </Page>
  );
}
