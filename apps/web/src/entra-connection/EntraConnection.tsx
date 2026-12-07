import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderActions, PageHeaderMenu, PageHeaderStatus, usePageHeadingId } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText } from "../ui/status/CoverageText";
import { views } from "../workspace-nav";
import { WorkspacePending } from "../WorkspaceFeedback";
import EntraNotice from "./EntraNotice";
import EntraPermissions from "./EntraPermissions";
import EntraResultRegion from "./EntraResultRegion";
import { notObservedReads } from "./notObserved";
import type { EntraConnection as Connection, EntraRun } from "./transport";
import { useEntraConnection } from "./useEntraConnection";

function LatestRun({ connection }: { connection: Connection }) {
  const run = connection.lastRun;
  if (!run) return <Text>No run yet</Text>;
  if (run.running) return <Text>Running since <DateText value={run.startedAt} withTime /></Text>;
  if (!run.finishedAt) {
    return (
      <VStack gap={0.5}>
        <Text>Started <DateText value={run.startedAt} withTime /></Text>
        <CoverageText coverage="not_assessed" detail="The run stopped before it finished. Run it again." />
      </VStack>
    );
  }
  return (
    <VStack gap={0.5}>
      <Text><DateText value={run.finishedAt} withTime /></Text>
      <RunCoverage coverage={run.coverage} />
    </VStack>
  );
}

/** A finished run's coverage is the coverage of the check it stored; a run that stored none assessed nothing. */
function RunCoverage({ coverage }: { coverage: EntraRun["coverage"] }) {
  switch (coverage) {
    case "complete":
      return <CoverageText coverage="covered" />;
    case "partial":
      return <CoverageText coverage="partial" detail="Not every part of the tenant could be read" />;
    case "unknown":
      return <CoverageText coverage="not_assessed" detail="Nothing was read from Microsoft Graph" />;
    default:
      return <CoverageText coverage="not_assessed" detail="The run recorded no result" />;
  }
}

function EntraFacts({ connection }: { connection: Connection }) {
  const { schedule } = connection;
  return (
    <section aria-label="Connection">
      <Panel>
        <ConnectionFacts>
          <MetadataListItem label="Tenant">
            {connection.tenantId ? <Identifier value={connection.tenantId} label="tenant ID" /> : "Not available"}
          </MetadataListItem>
          <MetadataListItem label="Schedule">
            {schedule?.enabled ? intervalText(schedule.intervalHours) : "Off"}
          </MetadataListItem>
          <MetadataListItem label="Latest run"><LatestRun connection={connection} /></MetadataListItem>
          <MetadataListItem label="Next run">
            {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
              : connection.disconnected ? "Stopped" : "Not scheduled"}
          </MetadataListItem>
          <MetadataListItem label="Accounts selected">
            {connection.selectedAccounts === 1 ? "1 account" : `${connection.selectedAccounts} accounts`}
          </MetadataListItem>
        </ConnectionFacts>
      </Panel>
    </section>
  );
}

function NotConfigured({ connection, access, headingId }: {
  connection: Connection;
  access: WorkspaceAccess;
  headingId: string | undefined;
}) {
  return (
    <VStack gap={5}>
      <NotSetUp
        capability="Microsoft Entra ID"
        labelledBy={headingId}
        consequence={`The ${connection.test.title} test does not run until the server has Microsoft Entra ID settings for this workspace.`}
        access={access}
      />
      <EntraPermissions
        permissions={connection.permissions}
        description="The app registration reads with these application permissions. Grant them, with admin consent, when the connection is set up."
      />
    </VStack>
  );
}

export default function EntraConnection({ access, onAccessChange }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const headingId = usePageHeadingId();
  const {
    viewState, starting, savingSchedule, togglingConnection, retry, runNow, saveSchedule, setConnectionState,
  } = useEntraConnection(access, onAccessChange);
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const toast = useActionToast();

  if (viewState.kind === "loading") return <WorkspacePending view="entra" />;

  if (viewState.kind === "unavailable") {
    return (
      <Banner
        status="warning"
        title="The Microsoft Entra ID connection is not available"
        description="Only an operator of this workspace can see the Microsoft Entra ID connection."
      />
    );
  }

  if (viewState.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title="Could not load the Microsoft Entra ID connection"
        description="Try again."
        endContent={<Button label="Retry" onClick={retry} />}
      />
    );
  }

  const { connection } = viewState;
  if (!connection.configured) return <NotConfigured connection={connection} access={access} headingId={headingId} />;

  const running = connection.lastRun?.running ?? false;
  const scheduleOn = connection.schedule?.enabled ?? false;
  const intervalHours = connection.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;

  function openSchedule() {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }

  async function submitSchedule(enabled: boolean, hours: number) {
    setScheduleError("");
    const error = await saveSchedule({ enabled, intervalHours: hours });
    if (!error) setEditingSchedule(false);
    // The dialog shows its own failure; Disable schedule has no form open, so a toast says it.
    else if (editingSchedule) setScheduleError(error);
    else toast.failed(error);
  }

  async function confirmDisconnect() {
    setDisconnectError("");
    const error = await setConnectionState(false);
    if (error) setDisconnectError(error);
    else setConfirmingDisconnect(false);
  }

  async function reconnect() {
    const error = await setConnectionState(true);
    if (error) toast.failed(error);
  }

  return (
    <VStack gap={6}>
      <PageHeaderStatus>
        <ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />
      </PageHeaderStatus>
      <PageHeaderActions>
        {!scheduleOn && (
          <Button label="Enable schedule" variant="secondary"
            isDisabled={savingSchedule || connection.disconnected} onClick={openSchedule} />
        )}
        <Button label={connection.lastRun ? "Run again" : "Run now"} variant="secondary" isLoading={starting || running}
          isDisabled={connection.disconnected || running || starting} onClick={() => void runNow()} />
        <PageHeaderMenu label="Microsoft Entra ID connection actions" items={[
          ...(scheduleOn ? [
            { label: "Edit schedule", isDisabled: savingSchedule || connection.disconnected, onClick: openSchedule },
            { label: "Disable schedule", isDisabled: savingSchedule, onClick: () => void submitSchedule(false, intervalHours) },
            { type: "divider" as const },
          ] : []),
          { label: "Open Setup check", href: views["setup-check"].href },
          { label: "Manage connectors", href: views.connectors.href },
          { type: "divider" as const },
          ...(connection.disconnected
            ? [{ label: "Reconnect", isDisabled: togglingConnection, onClick: () => void reconnect() }]
            : [{
              label: "Disconnect", variant: "destructive" as const, isDisabled: togglingConnection,
              onClick: () => {
                setDisconnectError("");
                setConfirmingDisconnect(true);
              },
            }]),
        ]} />
      </PageHeaderActions>

      <EntraNotice connection={connection} />
      <EntraFacts connection={connection} />
      <EntraResultRegion connection={connection} />
      <EntraPermissions
        permissions={connection.permissions}
        description="The app registration reads with these application permissions. Microsoft answers a missing permission and a missing licence the same way, so a refused read names both."
        notObserved={notObservedReads(connection.result)}
        clientId={connection.clientId}
        credentialSource={connection.credentialSource}
      />

      {editingSchedule && (
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle="Scheduled runs read the tenant at this interval, in UTC, until you turn the schedule off."
          onSave={(hours) => void submitSchedule(true, hours)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <AlertDialog
          isOpen
          onOpenChange={(open) => { if (!open && !togglingConnection) setConfirmingDisconnect(false); }}
          title="Disconnect Microsoft Entra ID?"
          description={[
            disconnectError,
            "No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later.",
          ].filter(Boolean).join(" ")}
          actionLabel="Disconnect"
          isActionLoading={togglingConnection}
          onAction={() => void confirmDisconnect()}
        />
      )}
    </VStack>
  );
}
