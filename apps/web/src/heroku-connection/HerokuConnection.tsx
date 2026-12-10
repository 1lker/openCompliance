import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useId } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError } from "../shared/apiError";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  MachineText,
  Page,
  PageHeaderMenu,
  Region,
  Rows,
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
  HerokuConnectDialog,
  HerokuParametersDrawer,
  type HerokuConnectDialogMode,
} from "./HerokuOverlays";
import { HerokuTestsTable } from "./HerokuTestsTable";
import {
  configuredParameterRows,
  HEROKU_TESTS,
  isSelectablePlan,
  PLAN_LABELS,
  RUN_FAILURE_MESSAGES,
  type NoticeMessage,
} from "./rules";
import type { HerokuConnection as Connection } from "./transport";
import { useHerokuConnection } from "./useHerokuConnection";

const HEROKU_MARK = { kind: "connector", id: "heroku" } as const;
const SCHEDULE_SUBTITLE = "Scheduled runs read the Heroku account at this interval, in UTC, until you turn the schedule off.";

/**
 * The one notice the page shows (DESIGN.md pattern 18), most pressing first:
 * a refresh failure that left prior results on screen, a disconnected connection,
 * a failed verification, a failed run, then an incomplete run.
 */
function PageNotice({
  connection,
  refreshFailure,
  verifyFailed,
}: {
  connection: Connection;
  refreshFailure: { loadedAt: string; retry: () => void } | null;
  verifyFailed: NoticeMessage | null;
}) {
  if (refreshFailure) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Heroku data could not be refreshed"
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
        title="Heroku is disconnected"
        description={(
          <>
            Scheduled runs are stopped and earlier results stay. Reconnect Heroku here or manage connectors on{" "}
            <Link href={views.connectors.href} hasUnderline>{views.connectors.label}</Link> to run tests again.
          </>
        )}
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
  const runFailure = connection.latestRun?.failure ? RUN_FAILURE_MESSAGES[connection.latestRun.failure] : null;
  if (runFailure) {
    return (
      <Banner
        status="error"
        role="alert"
        title={runFailure.title}
        description={runFailure.description}
      />
    );
  }
  if (connection.latestRun && !connection.latestRun.complete) {
    return (
      <Banner
        status="warning"
        role="status"
        title="Not every Heroku check could be read in full"
        description="Checks that hit a source limit or lacked an optional role permission recorded insufficient evidence."
      />
    );
  }
  return null;
}

/** The Heroku account this workspace reads through a read-only OAuth token file, its tests, parameters and access. */
export default function HerokuConnection({ access }: { access: WorkspaceAccess }) {
  const headingId = useId();
  const vm = useHerokuConnection(access);

  if (vm.load.kind === "loading") return <WorkspacePending view="heroku" />;
  if (vm.load.kind === "error") {
    const unavailable = vm.load.error instanceof ApiError && vm.load.error.status === 404;
    return (
      <Page type="connection" mark={HEROKU_MARK} actions={null}>
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>{unavailable ? "Heroku is not available" : "Could not load the Heroku connection"}</Heading>}
          description={unavailable
            ? "The Heroku connector is only available in a private workspace with shared sign-in."
            : "The connection and the latest results could not be read. Try again."}
          endContent={<Button label="Retry" onClick={vm.refresh} />}
        />
      </Page>
    );
  }

  const { connection } = vm.load;
  if (!connection.configured) {
    return (
      <Page type="connection" mark={HEROKU_MARK} headingId={headingId} actions={null}>
        <NotSetUp
          capability="Heroku"
          labelledBy={headingId}
          access={access}
          consequence="Heroku compliance tests cannot run until the server administrator configures a read-only Heroku OAuth token file for this workspace."
        />
      </Page>
    );
  }

  const connected = connection.connection;
  const { running, disconnected, schedule, latestRun } = connection;
  const scheduleOn = schedule?.enabled ?? false;
  const intervalHours = schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const runLabel = latestRun ? "Run again" : "Run now";
  const busy = vm.busy;

  const linksOut = [
    { label: "Open Setup check", href: views["setup-check"].href },
    { label: "Manage connectors", href: views.connectors.href },
  ];

  const headerActions = !connected ? (
    <>
      <Button
        label={disconnected ? "Reconnect Heroku" : "Connect Heroku"}
        variant="primary"
        isLoading={busy === "connect"}
        isDisabled={busy !== ""}
        onClick={vm.openConnect}
      />
      <PageHeaderMenu label="Heroku connection actions" items={linksOut} />
    </>
  ) : (
    <>
      {!scheduleOn && (
        <Button
          label="Enable schedule"
          variant="secondary"
          isDisabled={busy !== "" || disconnected}
          onClick={vm.openSchedule}
        />
      )}
      <Button
        label={runLabel}
        variant="secondary"
        isLoading={busy === "run" || running}
        isDisabled={busy !== "" || running || disconnected}
        onClick={vm.runNow}
      />
      <PageHeaderMenu
        label="Heroku connection actions"
        items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: busy !== "" || disconnected, onClick: vm.openSchedule },
            {
              label: "Disable schedule",
              isDisabled: busy !== "",
              onClick: () => vm.saveSchedule(intervalHours, false, false),
            },
            { type: "divider" as const },
          ] : []),
          ...(!disconnected ? [
            { label: "Change plan", isDisabled: busy !== "" || running, onClick: vm.openConnect },
            { type: "divider" as const },
          ] : []),
          ...linksOut,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: "Reconnect", isDisabled: busy !== "", onClick: vm.openConnect }]
            : [{
              label: "Disconnect",
              variant: "destructive" as const,
              isDisabled: busy !== "",
              onClick: vm.openDisconnect,
            }]),
        ]}
      />
    </>
  );

  const facts = connected ? (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
        <MetadataListItem label="Account">{connected.targetName}</MetadataListItem>
        <MetadataListItem label="Schedule">
          {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
        </MetadataListItem>
        <MetadataListItem label="Latest run">
          {running
            ? <LifecycleText kind="connector_run" state="running" />
            : latestRun
              ? <DateText value={latestRun.finishedAt} withTime />
              : "No run yet"}
        </MetadataListItem>
        <MetadataListItem label="Next run">
          {connection.nextRunAt
            ? <DateText value={connection.nextRunAt} withTime />
            : disconnected
              ? "Stopped"
              : "Not scheduled"}
        </MetadataListItem>
        <MetadataListItem label="Plan">{PLAN_LABELS[connected.plan]}</MetadataListItem>
      </Facts>
    </ContentStack>
  ) : undefined;

  const paramRows = connected ? configuredParameterRows(connected.parameters) : [];
  const testCount = latestRun ? Math.max(HEROKU_TESTS.length, latestRun.checks.length) : HEROKU_TESTS.length;
  const connectMode: HerokuConnectDialogMode = disconnected ? "reconnect" : connected ? "plan" : "connect";

  const overlays = (
    <>
      <OverlayPresence value={vm.connectOpen ? connectMode : null}>
        {(activeMode) => (
          <HerokuConnectDialog
            mode={activeMode}
            initialPlan={connected && isSelectablePlan(connected.plan) ? connected.plan : null}
            busy={busy === "connect"}
            error={vm.connectError}
            onConnect={(request) => vm.submitConnect(
              connected ? { ...request, parameters: connected.parameters } : request,
              activeMode,
            )}
            onClose={vm.closeConnect}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={vm.scheduleOpen}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={busy === "schedule"}
          error={vm.scheduleError}
          subtitle={SCHEDULE_SUBTITLE}
          onSave={(hours) => vm.saveSchedule(hours, true, true)}
          onClose={vm.closeSchedule}
        />
      </OverlayPresence>

      <OverlayPresence value={vm.parametersOpen && connected ? connected : null}>
        {(activeConnected) => (
          <HerokuParametersDrawer
            isOpen
            parameters={activeConnected.parameters}
            busy={busy === "parameters"}
            error={vm.parametersError}
            onSave={(next) => vm.saveParameters(intervalHours, scheduleOn, next)}
            onClose={vm.closeParameters}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={vm.disconnectOpen && connected ? connected : null}>
        {(activeConnected) => (
          <ConfirmDialog
            onClose={vm.closeDisconnect}
            title={`Disconnect ${activeConnected.targetName}?`}
            description="The sealed Heroku token is deleted and scheduled runs stop. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
            actionLabel="Disconnect"
            actionVariant="destructive"
            isBusy={busy === "disconnect"}
            error={vm.disconnectError || undefined}
            onConfirm={vm.confirmDisconnect}
          />
        )}
      </OverlayPresence>
    </>
  );

  const accessRegion = (
    <Region
      title="Access"
      description="Open Compliance reads Heroku through a server-side OAuth token file with strictly read-only scopes and writes nothing to Heroku."
      actions={connected && !disconnected ? (
        <Button
          label="Verify connection"
          variant="secondary"
          isLoading={busy === "verify"}
          isDisabled={busy !== "" || running}
          onClick={vm.verify}
        />
      ) : undefined}
    >
      {connected && (
        <Facts placement="page">
          <MetadataListItem label="Connected by">
            <Person person={connected.connectedBy} />
          </MetadataListItem>
          <MetadataListItem label="Connected on">
            <DateText value={connected.connectedAt} withTime />
          </MetadataListItem>
          <MetadataListItem label="Token source">Server token file</MetadataListItem>
        </Facts>
      )}
      {connection.scopes.length > 0 && (
        <Rows aria-label="Heroku access">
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
  );

  return (
    <Page
      type="connection"
      mark={HEROKU_MARK}
      status={<ConnectorHealthText state={connected && !disconnected ? connection.health : "not_configured"} />}
      actions={headerActions}
      notice={(
        <PageNotice
          connection={connection}
          refreshFailure={vm.refreshFailure}
          verifyFailed={vm.verifyFailed}
        />
      )}
      facts={facts}
      overlays={overlays}
    >
      {connected ? (
        <>
          <Region
            title="Tests"
            meta={running ? <LifecycleText kind="connector_run" state="running" /> : `${testCount} tests`}
            description={latestRun === null
              ? running
                ? "The first run is in progress. Results appear here when it finishes."
                : scheduleOn
                  ? "No result yet. Run now, or wait for the first scheduled run, to record results for this account."
                  : "No result yet. Run now, or enable the schedule, to record results for this account."
              : "Latest results for this Heroku account. Open a test to inspect its history and rule versions."}
          >
            <HerokuTestsTable
              results={latestRun?.checks ?? []}
              finishedAt={latestRun?.finishedAt ?? null}
              running={running}
            />
          </Region>

          <Region
            title="Rule parameters"
            description="Optional organisation thresholds and allowlists copied into every run receipt. Unset thresholds stay insufficient evidence."
            actions={(
              <Button
                label="Edit parameters"
                variant="secondary"
                isDisabled={busy !== "" || disconnected}
                onClick={vm.openParameters}
              />
            )}
          >
            {paramRows.length > 0 ? (
              <Rows aria-label="Heroku rule parameters">
                {paramRows.map((row) => (
                  <ListItem
                    key={row.key}
                    label={row.label}
                    description={row.value}
                  />
                ))}
              </Rows>
            ) : (
              <Text color="secondary">No rule parameters set yet. Choose Edit parameters to configure production apps, domains, or threshold bounds.</Text>
            )}
          </Region>

          {accessRegion}
        </>
      ) : (
        <>
          {latestRun ? (
            <Region
              title="Tests"
              meta={`${testCount} tests`}
              description="Earlier results recorded before Heroku was disconnected. Reconnect Heroku to run tests again."
            >
              <HerokuTestsTable
                results={latestRun.checks}
                finishedAt={latestRun.finishedAt}
                running={false}
              />
            </Region>
          ) : (
            <Region
              title="Tests"
              meta={`${testCount} tests`}
              description="Connect Heroku to verify the server token file and start running read-only compliance tests."
            >
              <EmptyState
                isCompact
                headingLevel={3}
                title={disconnected ? "Reconnect Heroku" : "Connect Heroku"}
                description="Connect verifies the read-only OAuth token file on the server, detects your Heroku plan, and seals the token so tests can run."
              />
            </Region>
          )}
          {accessRegion}
        </>
      )}
    </Page>
  );
}
