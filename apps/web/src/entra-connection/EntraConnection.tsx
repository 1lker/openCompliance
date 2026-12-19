import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useId, useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Page, PageFailure, PageHeaderMenu, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { CoverageText } from "../ui/status/CoverageText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { EntraAccounts, EntraOtherHolders } from "./EntraAccounts";
import EntraNotice from "./EntraNotice";
import EntraPermissions from "./EntraPermissions";
import EntraResultRegion, { EntraAccountCounts } from "./EntraResultRegion";
import { useEntraRosterPanel } from "./EntraRosterRegion";
import { notObservedReads } from "./notObserved";
import type { EntraConnection as Connection, EntraRun } from "./transport";
import { useEntraConnection } from "./useEntraConnection";
import { ConnectorNotSetUp } from "../connectors/ConnectorNotSetUp";
import { PageUnavailable } from "../routes/ViewUnavailable";

const ENTRA_MARK = { kind: "connector", id: "entra" } as const;

function LatestRun({ connection }: { connection: Connection }) {
  const { t } = useTranslation("evidence-connectors");
  const run = connection.lastRun;
  if (!run) return <Text>{t("providers.common.noRunYet")}</Text>;
  if (run.running) return <Text>{t("providers.common.runningSince")} <DateText value={run.startedAt} withTime /></Text>;
  if (!run.finishedAt) {
    return (
      <TightStack>
        <Text>{t("providers.common.started")} <DateText value={run.startedAt} withTime /></Text>
        <CoverageText coverage="not_assessed" detail={t("providers.common.theRunStoppedBeforeItFinishedRunIt")} />
      </TightStack>
    );
  }
  return (
    <TightStack>
      <Text><DateText value={run.finishedAt} withTime /></Text>
      <RunCoverage coverage={run.coverage} />
    </TightStack>
  );
}

/** A finished run's coverage is the coverage of the check it stored; a run that stored none assessed nothing. */
function RunCoverage({ coverage }: { coverage: EntraRun["coverage"] }) {
  const { t } = useTranslation("evidence-connectors");
  switch (coverage) {
    case "complete":
      return <CoverageText coverage="covered" />;
    case "partial":
      return <CoverageText coverage="partial" />;
    case "unknown":
      return <CoverageText coverage="not_assessed" detail={t("providers.entra.nothingWasReadFromMicrosoftGraph")} />;
    default:
      return <CoverageText coverage="not_assessed" detail={t("providers.entra.theRunRecordedNoResult")} />;
  }
}

function EntraFacts({ connection }: { connection: Connection }) {
  const { t } = useTranslation("evidence-connectors");
  const { schedule } = connection;
  return (
    <ContentStack as="section" aria-label={t("providers.common.connection")}>
      <Facts placement="page">
        <MetadataListItem label={t("providers.common.tenant")}>
          {connection.tenantId ? <Identifier value={connection.tenantId} label={t("providers.common.tenantID")} /> : t("providers.common.notAvailable")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.schedule")}>
          {schedule?.enabled ? intervalText(schedule.intervalHours) : t("providers.common.off")}
        </MetadataListItem>
        <MetadataListItem label={t("providers.common.latestRun")}><LatestRun connection={connection} /></MetadataListItem>
        <MetadataListItem label={t("providers.common.nextRun")}>
          {connection.nextRunAt ? <DateText value={connection.nextRunAt} withTime />
            : connection.disconnected ? t("providers.common.stopped") : t("providers.common.notScheduled")}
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
  const { t } = useTranslation("evidence-connectors");
  return (
    <Page type="connection" mark={ENTRA_MARK} headingId={headingId} actions={null}>
      <ConnectorNotSetUp
        provider="entra"
        labelledBy={headingId}
        consequence={t("providers.entra.microsoftEntraIDTestsDoNotRunUntil")}
        access={access}
        permissions={(
          <EntraPermissions
            permissions={connection.permissions}
            description={t("providers.entra.theAppRegistrationReadsWithTheseApplicationPermissions")}
          />
        )}
      />
    </Page>
  );
}

export default function EntraConnection({ access }: {
  access: WorkspaceAccess;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const removal = useConnectionRemoval(access, "entra");
  const { t } = useTranslation("evidence-connectors");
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

  const credentials = useCredentialChange(access, "entra", viewState.kind === "ready" && viewState.connection.configured && !viewState.connection.disconnected);
  if (viewState.kind === "loading") return <WorkspacePending view="entra" />;

  if (viewState.kind === "unavailable") {
    return (
      <Page type="connection" mark={ENTRA_MARK} actions={null}>
        <PageUnavailable reason="role" />
      </Page>
    );
  }

  if (viewState.kind === "error") {
    return (
      <Page type="connection" mark={ENTRA_MARK} actions={null}>
        <PageFailure
          kind="load"
          title={t("providers.entra.couldNotLoadTheMicrosoftEntraIDConnection")}
          description={t("providers.common.tryAgain")}
          onRetry={retry}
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
        <Button label={t("providers.common.enableSchedule")} variant="secondary"
          isDisabled={savingSchedule || connection.disconnected} onClick={openSchedule} />
      )}
      <Button label={connection.lastRun ? t("providers.common.runAgain") : t("providers.common.runNow")} variant="secondary" isLoading={starting || running}
        isDisabled={connection.disconnected || running || starting} onClick={() => void runNow()} />
      <PageHeaderMenu label={t("providers.entra.microsoftEntraIDConnectionActions")} items={[
        ...(scheduleOn ? [
          { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || connection.disconnected, onClick: openSchedule },
          { label: t("providers.common.disableSchedule"), isDisabled: savingSchedule, onClick: () => void submitSchedule(false, intervalHours) },
          { type: "divider" as const },
        ] : []),
        ...credentials.items,
        { type: "divider" as const },
        ...(connection.disconnected
          ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: () => void reconnect() }]
          : [{
            label: t("providers.common.disconnect"), variant: "destructive" as const, isDisabled: togglingConnection,
            onClick: () => {
              setDisconnectError("");
              setConfirmingDisconnect(true);
            },
          }]),
        ...removal.items(connection.disconnected),
      ]} />
    </>
  );

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider="entra" access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={t("providers.entra.scheduledRunsReadTheTenantAtThisInterval")}
          onSave={(hours) => void submitSchedule(true, hours)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={t("providers.entra.disconnectMicrosoftEntraID")}
          description={t("providers.common.noNewRunStartsIncludingScheduledRunsEvery2")}
          actionLabel={t("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={() => void confirmDisconnect()}
        />
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="connection"
      mark={ENTRA_MARK}
      status={<ConnectorHealthText state={connection.disconnected ? "not_configured" : connection.health} />}
      actions={headerActions}
      notice={<EntraNotice connection={connection} dataFailure={dataFailure} />}
      facts={<EntraFacts connection={connection} />}
      overlays={<>{overlays}{rosterPanel.overlays}</>}
    >
      <EntraResultRegion
        connection={connection}
        catalogEntries={catalogEntries}
        catalogState={catalogState}
      />
      {rosterPanel.region}
      {connection.result?.evidence && (
        <>
          <EntraAccounts
            accounts={connection.result.evidence.accounts}
            lagHours={connection.registrationLagHours}
            summary={<EntraAccountCounts evidence={connection.result.evidence} />}
          />
          <EntraOtherHolders holders={connection.result.evidence.otherHolders} />
        </>
      )}
      <EntraPermissions
        permissions={connection.permissions}
        description={t("providers.entra.theAppRegistrationReadsWithTheseApplicationPermissions2")}
        notObserved={notObservedReads(connection.result)}
        clientId={connection.clientId}
        credentialSource={connection.credentialSource}
      />
    </Page>
  );
}
