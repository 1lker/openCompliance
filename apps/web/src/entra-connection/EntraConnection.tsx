import type { ConnectorActions } from "../connector-screen/ConnectorActions";
import ConnectorScreen from "../connector-screen/ConnectorScreen";
import { useTranslation } from "react-i18next";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import ScheduleDialog, { intervalText } from "../connectors/ScheduleDialog";
import { useCredentialChange } from "../connectors/connectionMenu";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, PageFailure, TightStack } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { CoverageText } from "../ui/status/CoverageText";
import { WorkspacePending } from "../WorkspaceFeedback";
import { EntraAccounts, EntraOtherHolders } from "./EntraAccounts";
import EntraNotice from "./EntraNotice";
import EntraPermissions from "./EntraPermissions";
import { EntraAccountCounts, entraTestRows } from "./EntraResultRegion";
import { useEntraRosterPanel } from "./EntraRosterRegion";
import { unreadPermissions } from "./notObserved";
import type { EntraConnection as Connection, EntraRun } from "./transport";
import { useEntraConnection } from "./useEntraConnection";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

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

export default function EntraConnection({ access }: {
  access: WorkspaceAccess;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const removal = useConnectionRemoval(access, "entra");
  const { t } = useTranslation("evidence-connectors");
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
      <ConnectorScreen provider="entra" denied />
    );
  }

  if (viewState.kind === "error") {
    return (
      <ConnectorScreen provider="entra" actions={null}>
        <PageFailure
          kind="load"
          title={t("providers.entra.couldNotLoadTheMicrosoftEntraIDConnection")}
          description={t("providers.common.tryAgain")}
          onRetry={retry}
        />
      </ConnectorScreen>
    );
  }

  const { connection } = viewState;
  if (!connection.configured) {
    return (
      <ConnectorScreen
        provider="entra"
        setup={{
          access,
          consequence: t("providers.entra.microsoftEntraIDTestsDoNotRunUntil"),
          permissions: (
            <EntraPermissions
              permissions={connection.permissions}
              description={t("providers.entra.theAppRegistrationReadsWithTheseApplicationPermissions")}
            />
          ),
        }}
      />
    );
  }

  const { unread, canFold } = unreadPermissions(connection, catalogEntries);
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
    // "" means the save was refused: the dialog closes, unless it holds the refusal with what was typed.
    if (error === "") stopUnlessDeferred(() => setEditingSchedule(false));
    else if (!error) setEditingSchedule(false);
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

  const headerActions: ConnectorActions = {
    label: t("providers.entra.microsoftEntraIDConnectionActions"),
    primary: {
      label: connection.lastRun ? t("providers.common.runAgain") : t("providers.common.runNow"),
      loading: starting || running,
      disabled: connection.disconnected || running || starting,
      start: () => void runNow(),
    },
    schedule: {
      enabled: scheduleOn,
      editDisabled: savingSchedule || connection.disconnected,
      disableDisabled: savingSchedule,
      edit: openSchedule,
      disable: () => void submitSchedule(false, intervalHours),
    },
    items: credentials.items,
    lifecycle: {
      disconnected: connection.disconnected,
      busy: togglingConnection,
      reconnect,
      confirmDisconnect: () => {
        setDisconnectError("");
        setConfirmingDisconnect(true);
      },
      removal: removal.items(connection.disconnected),
    },
  };

  const overlays = (
    <>
      {credentials.dialog}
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
    <ConnectorScreen
      provider="entra"
      health={connection.disconnected ? "not_configured" : connection.health}
      actions={headerActions}
      notice={<EntraNotice connection={connection} dataFailure={dataFailure} />}
      facts={<EntraFacts connection={connection} />}
      overlays={<>{overlays}{rosterPanel.overlays}</>}
      results={{
        rows: entraTestRows(connection, catalogEntries),
        connection: {
          disconnected: connection.disconnected,
          running,
          nextRunAt: connection.nextRunAt,
          latestRun: connection.lastRun && { failure: connection.lastRun.signInFailure },
        },
      }}
    >
      {catalogState === "loading" && (
        <RegionSkeleton label={t("providers.entra.loadingAdditionalMicrosoftEntraIDAndMicrosoft365")} />
      )}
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
      {/* The tests say which reads did not work, so the list waits for them and never folds a gap away. */}
      {catalogState !== "loading" && (
        <EntraPermissions
          permissions={connection.permissions}
          description={t("providers.entra.theAppRegistrationReadsWithTheseApplicationPermissions2")}
          unread={unread}
          isFolded={canFold}
          clientId={connection.clientId}
          credentialSource={connection.credentialSource}
        />
      )}
    </ConnectorScreen>
  );
}
