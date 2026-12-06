import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { NotSetUp } from "../ui/NotSetUp";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText } from "../ui/status/CoverageText";
import { WorkspacePending } from "../WorkspaceFeedback";
import EntraNotice from "./EntraNotice";
import EntraPermissions from "./EntraPermissions";
import EntraResultRegion from "./EntraResultRegion";
import EntraScheduleDialog from "./EntraScheduleDialog";
import { notObservedReads } from "./notObserved";
import type { EntraConnection as Connection, EntraCredentialSource, EntraRun } from "./transport";
import { useEntraConnection } from "./useEntraConnection";

const credentialLabels: Record<EntraCredentialSource, string> = {
  client_secret: "Client secret file",
  client_certificate: "Client certificate file",
};

function intervalText(hours: number) {
  return hours === 1 ? "Every hour" : `Every ${hours} hours`;
}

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

function ConnectionFacts({ connection }: { connection: Connection }) {
  return (
    <MetadataList orientation="horizontal">
      <MetadataListItem label="Connection">
        <ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />
      </MetadataListItem>
      {connection.tenantId && (
        <MetadataListItem label="Tenant">
          <Identifier value={connection.tenantId} label="tenant ID" />
        </MetadataListItem>
      )}
      {connection.clientId && (
        <MetadataListItem label="Application">
          <Identifier value={connection.clientId} label="application client ID" />
        </MetadataListItem>
      )}
      {connection.credentialSource && (
        <MetadataListItem label="Signs in with">{credentialLabels[connection.credentialSource]}</MetadataListItem>
      )}
      <MetadataListItem label="Accounts selected">
        {connection.selectedAccounts === 1 ? "1 account" : `${connection.selectedAccounts} accounts`}
      </MetadataListItem>
    </MetadataList>
  );
}

function ScheduleFacts({ connection }: { connection: Connection }) {
  const { schedule } = connection;
  return (
    <MetadataList orientation="horizontal">
      <MetadataListItem label="Schedule">
        {schedule === null ? "Not set up" : schedule.enabled ? intervalText(schedule.intervalHours) : "Off"}
      </MetadataListItem>
      <MetadataListItem label="Latest run"><LatestRun connection={connection} /></MetadataListItem>
      <MetadataListItem label="Next run">
        {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
          : connection.disconnected ? "Stopped" : "Not scheduled"}
      </MetadataListItem>
    </MetadataList>
  );
}

function NotConfigured({ connection, access }: { connection: Connection; access: WorkspaceAccess }) {
  return (
    <VStack gap={5}>
      <NotSetUp
        capability="Microsoft Entra ID connection"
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
  const { viewState, starting, savingSchedule, retry, runNow, saveSchedule } = useEntraConnection(access, onAccessChange);
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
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
  if (!connection.configured) return <NotConfigured connection={connection} access={access} />;

  const running = connection.lastRun?.running ?? false;
  const scheduleOn = connection.schedule?.enabled ?? false;
  const intervalHours = connection.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;

  function openSchedule() {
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
  return (
    <VStack gap={6}>
      <EntraNotice connection={connection} />

      <Region
        title="Connection"
        description="A read-only app registration reads who holds a directory role and how each selected account signs in. Open Compliance keeps no Microsoft token."
      >
        <Panel><ConnectionFacts connection={connection} /></Panel>
      </Region>

      <ActionRegion
        title="Schedule"
        description="Every scheduled run reads the tenant and records one result. A run that cannot read records insufficient evidence and the schedule keeps running."
        menu={scheduleOn ? (
          <MoreMenu label="Schedule actions" size="lg" alignment="end" items={[
            { label: "Edit schedule", isDisabled: savingSchedule || connection.disconnected, onClick: openSchedule },
            { label: "Disable schedule", isDisabled: savingSchedule, onClick: () => void submitSchedule(false, intervalHours) },
          ]} />
        ) : undefined}
        actions={scheduleOn ? undefined : (
          <Button label="Enable schedule" variant="secondary"
            isDisabled={savingSchedule || connection.disconnected} onClick={openSchedule} />
        )}
      >
        <Panel><ScheduleFacts connection={connection} /></Panel>
      </ActionRegion>

      {editingSchedule && (
        <EntraScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          onSave={(hours) => void submitSchedule(true, hours)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      <EntraResultRegion
        connection={connection}
        action={(
          <Button label={connection.lastRun ? "Run again" : "Run now"} variant="secondary" isLoading={starting}
            isDisabled={connection.disconnected || running} onClick={() => void runNow()} />
        )}
      />

      <EntraPermissions
        permissions={connection.permissions}
        description="The app registration reads with these application permissions. Microsoft answers a missing permission and a missing licence the same way, so a refused read names both."
        notObserved={notObservedReads(connection.result)}
      />
    </VStack>
  );
}
