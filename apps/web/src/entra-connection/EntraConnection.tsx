import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Page, PageHeaderMenu, TightStack } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText } from "../ui/status/CoverageText";
import { reasonText } from "../test-catalog/display";
import { views } from "../workspace-nav";
import { WorkspacePending } from "../WorkspaceFeedback";
import EntraNotice from "./EntraNotice";
import EntraPermissions from "./EntraPermissions";
import EntraResultRegion from "./EntraResultRegion";
import { useEntraRosterPanel } from "./EntraRosterRegion";
import { notObservedReads } from "./notObserved";
import type { EntraConnection as Connection, EntraResult, EntraRun } from "./transport";
import { useEntraConnection } from "./useEntraConnection";

const ENTRA_MARK = { kind: "connector", id: "entra" } as const;
const ENTRA_BREADCRUMBS = (
  <Breadcrumbs label="Connector navigation">
    <BreadcrumbItem href={views.connectors.href}>Connectors</BreadcrumbItem>
    <BreadcrumbItem isCurrent>Microsoft Entra ID</BreadcrumbItem>
  </Breadcrumbs>
);

function LatestRun({ connection }: { connection: Connection }) {
  const run = connection.lastRun;
  if (!run) return <Text>No run yet</Text>;
  if (run.running) return <Text>Running since <DateText value={run.startedAt} withTime /></Text>;
  if (!run.finishedAt) {
    return (
      <TightStack>
        <Text>Started <DateText value={run.startedAt} withTime /></Text>
        <CoverageText coverage="not_assessed" detail="The run stopped before it finished. Run it again." />
      </TightStack>
    );
  }
  return (
    <TightStack>
      <Text><DateText value={run.finishedAt} withTime /></Text>
      <RunCoverage
        coverage={run.coverage}
        coverageReasons={connection.result?.coverage === "partial" ? connection.result.coverageReasons : undefined}
      />
    </TightStack>
  );
}

/** A finished run's coverage is the coverage of the check it stored; a run that stored none assessed nothing. */
function RunCoverage({
  coverage,
  coverageReasons,
}: {
  coverage: EntraRun["coverage"];
  coverageReasons?: readonly EntraResult["coverageReasons"][number][];
}) {
  switch (coverage) {
    case "complete":
      return <CoverageText coverage="covered" />;
    case "partial": {
      const detail = coverageReasons && coverageReasons.length === 1 && coverageReasons[0] === "unconfirmed_roster"
        ? reasonText([...coverageReasons])
        : "Not every part of the tenant could be read";
      return <CoverageText coverage="partial" detail={detail} />;
    }
    case "unknown":
      return <CoverageText coverage="not_assessed" detail="Nothing was read from Microsoft Graph" />;
    default:
      return <CoverageText coverage="not_assessed" detail="The run recorded no result" />;
  }
}

function EntraFacts({ connection }: { connection: Connection }) {
  const { schedule } = connection;
  return (
    <ContentStack as="section" aria-label="Connection">
      <Facts placement="page">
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
      </Facts>
    </ContentStack>
  );
}

function NotConfigured({ connection, access, headingId }: {
  connection: Connection;
  access: WorkspaceAccess;
  headingId: string;
}) {
  return (
    <Page type="connection" mark={ENTRA_MARK} breadcrumbs={ENTRA_BREADCRUMBS} headingId={headingId} actions={null}>
      <NotSetUp
        capability="Microsoft Entra ID"
        labelledBy={headingId}
        consequence="Microsoft Entra ID tests do not run until the server has Microsoft Entra ID settings for this workspace."
        access={access}
      />
      <EntraPermissions
        permissions={connection.permissions}
        description="The app registration reads with these application permissions. Grant them, with admin consent, when the connection is set up."
      />
    </Page>
  );
}

export default function EntraConnection({ access }: {
  access: WorkspaceAccess;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const headingId = useId();
  const {
    viewState,
    catalogEntries,
    catalogState,
    dataFailure,
    starting,
    savingSchedule,
    togglingConnection,
    retry,
    runNow,
    saveSchedule,
    setConnectionState,
    rejectScope,
  } = useEntraConnection(access);
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const toast = useActionToast();
  const rosterPanel = useEntraRosterPanel(
    access,
    viewState.kind === "ready" && viewState.connection.configured ? viewState.connection : null,
    rejectScope,
  );

  if (viewState.kind === "loading") return <WorkspacePending view="entra" />;

  if (viewState.kind === "unavailable") {
    return (
      <Page type="connection" mark={ENTRA_MARK} breadcrumbs={ENTRA_BREADCRUMBS} actions={null}>
        <Banner
          status="warning"
          title="The Microsoft Entra ID connection is not available"
          description="Only an operator of this workspace can see the Microsoft Entra ID connection."
        />
      </Page>
    );
  }

  if (viewState.kind === "error") {
    return (
      <Page type="connection" mark={ENTRA_MARK} breadcrumbs={ENTRA_BREADCRUMBS} actions={null}>
        <Banner
          status="error"
          role="alert"
          title="Could not load the Microsoft Entra ID connection"
          description="Try again."
          endContent={<Button label="Retry" onClick={retry} />}
        />
      </Page>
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

  const headerActions = (
    <>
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
    </>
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
          onSave={(hours) => void submitSchedule(true, hours)}
          onClose={() => setEditingSchedule(false)}
        />
      )}

      {confirmingDisconnect && (
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title="Disconnect Microsoft Entra ID?"
          description="No new run starts, including scheduled runs. Every earlier run, check and receipt stays readable and exportable. You can reconnect later."
          actionLabel="Disconnect"
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={() => void confirmDisconnect()}
        />
      )}
    </>
  );

  return (
    <Page
      type="connection"
      mark={ENTRA_MARK}
      breadcrumbs={ENTRA_BREADCRUMBS}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<EntraNotice connection={connection} dataFailure={dataFailure} />}
      facts={<EntraFacts connection={connection} />}
      overlays={<>{overlays}{rosterPanel.overlays}</>}
    >
      {rosterPanel.region}
      <EntraResultRegion
        connection={connection}
        catalogEntries={catalogEntries}
        catalogState={catalogState}
      />
      <EntraPermissions
        permissions={connection.permissions}
        description="The app registration reads with these application permissions. Microsoft answers a missing permission and a missing licence the same way, so a refused read names both."
        notObserved={notObservedReads(connection.result)}
        clientId={connection.clientId}
        credentialSource={connection.credentialSource}
      />
    </Page>
  );
}
