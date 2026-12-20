import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useConnectionRemoval } from "../connectors/useConnectionRemoval";
import { ConnectorConnect } from "../connectors/ConnectorConnect";
import { useCredentialChange } from "../connectors/connectionMenu";
import ScheduleDialog from "../connectors/ScheduleDialog";
import { setConnected, type ConnectorProvider } from "../connectors/transport";
import { DEFAULT_INTERVAL_HOURS } from "../github-schedule/ScheduleDrawer";
import { ApiError, isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { useIsNarrow } from "../ui/breakpoints";
import { Actions, PageHeaderMenu } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";

type ScheduleChange = { intervalHours: number; enabled: boolean };

type Labels = {
  started: string;
  busy: string;
  disconnected: string;
  paused: string;
  conflict: string;
  missing: string;
  failed: string;
  disconnectFailed: string;
  connected: string;
  reconnectFailed: string;
  menu: string;
  subtitle: string;
  confirm: string;
  hint: string;
  runAgain: string;
};

type Scheduled = {
  configured: boolean;
  disconnected: boolean;
  running: boolean;
  latestRun: unknown;
  schedule: ScheduleChange | null;
};

/** Keep provider-specific API decoders and wording while sharing the run, schedule and connection controls. */
export function useScheduledActions<C extends Scheduled>({
  provider, access, connection, run, schedule, writeConnection, refresh, scheduleErrorMessage, text, primaryRun = false,
}: {
  provider: ConnectorProvider;
  access: WorkspaceAccess;
  connection: C | undefined;
  run: (access: WorkspaceAccess) => Promise<C>;
  schedule: (access: WorkspaceAccess, intervalHours: number, enabled: boolean) => Promise<C>;
  writeConnection: (next: C) => void;
  refresh: () => void;
  scheduleErrorMessage: (error: unknown, enabled: boolean) => string;
  text: Labels;
  primaryRun?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const removal = useConnectionRemoval(access, provider);
  const credentials = useCredentialChange(access, provider, Boolean(connection?.configured && !connection.disconnected));
  const scheduleOn = connection?.schedule?.enabled ?? false;
  const intervalHours = connection?.schedule?.intervalHours ?? DEFAULT_INTERVAL_HOURS;
  const running = connection?.running ?? false;
  const disconnected = connection?.disconnected ?? false;
  const toast = useActionToast();
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const { mutate: startRun, isPending: starting } = useMutation({
    mutationFn: () => run(access),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: saveSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) =>
      schedule(access, intervalHours, enabled),
    onSuccess: (next) => writeConnection(next),
  });

  const { mutate: mutateConnection, isPending: togglingConnection } = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, provider, connected),
    onSuccess: () => refresh(),
  });

  const runNow = () => {
    toast.clearFailures();
    startRun(undefined, {
      onSuccess: () => toast.done(text.started),
      onError: (error) => {
        if (isAuthError(error)) return;
        if (error instanceof ApiError && error.status === 409) {
          const message = error.code === `${provider}_run_in_progress`
            ? text.busy
            : error.code === "connector_disconnected"
              ? text.disconnected
              : error.code === "collection_paused"
                ? text.paused
                : text.conflict;
          toast.failed(message);
          refresh();
        } else if (error instanceof ApiError && (error.status === 404 || error.code === "not_found")) {
          toast.failed(text.missing);
          refresh();
        } else {
          toast.failed(text.failed, { retry: runNow });
        }
      },
    });
  };

  const openSchedule = () => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  };

  const changeSchedule = (change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    saveSchedule(change, {
      onSuccess: () => {
        setEditingSchedule(false);
        toast.done(change.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = scheduleErrorMessage(error, change.enabled);
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        refresh();
      },
    });
  };

  const confirmDisconnect = () => {
    setDisconnectError("");
    mutateConnection(false, {
      onSuccess: () => {
        setConfirmingDisconnect(false);
        toast.done(text.disconnected);
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(text.disconnectFailed);
      },
    });
  };

  const reconnect = () => {
    mutateConnection(true, {
      onSuccess: () => toast.done(text.connected),
      onError: (error) => {
        if (isAuthError(error)) return;
        toast.failed(text.reconnectFailed);
      },
    });
  };

  const narrow = useIsNarrow();
  const emphasizeRun = primaryRun && !disconnected;
  const scheduleButton = !scheduleOn && (
    <Button
      label={t("providers.common.enableSchedule")}
      variant="secondary"
      isDisabled={savingSchedule || disconnected}
      onClick={openSchedule}
    />
  );
  const runButton = (
    <Button
      label={connection?.latestRun ? text.runAgain : t("providers.common.runNow")}
      variant={emphasizeRun ? "primary" : "secondary"}
      isLoading={starting || running}
      isDisabled={starting || running || disconnected}
      onClick={runNow}
    />
  );
  const headerActions = (
    <>
      {emphasizeRun && !narrow ? (
        <Actions align="end" aria-label={text.menu}>
          {runButton}
          {scheduleButton}
        </Actions>
      ) : (
        <>{scheduleButton}{runButton}</>
      )}
      <PageHeaderMenu
        label={text.menu}
        items={[
          ...(scheduleOn ? [
            { label: t("providers.common.editSchedule"), isDisabled: savingSchedule || disconnected, onClick: openSchedule },
            {
              label: t("providers.common.disableSchedule"),
              isDisabled: savingSchedule,
              onClick: () => changeSchedule({ intervalHours, enabled: false }, false),
            },
            { type: "divider" as const },
          ] : []),
          ...credentials.items,
          { type: "divider" as const },
          ...(disconnected
            ? [{ label: t("providers.common.reconnect"), isDisabled: togglingConnection, onClick: reconnect }]
            : [{
              label: t("providers.common.disconnect"),
              variant: "destructive" as const,
              isDisabled: togglingConnection,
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

  const overlays = (
    <>
      {credentials.isOpen && <ConnectorConnect provider={provider} access={access} onReplacementClose={credentials.close} />}
      {removal.dialog}
      <OverlayPresence value={editingSchedule}>
        <ScheduleDialog
          enabled={scheduleOn}
          intervalHours={intervalHours}
          busy={savingSchedule}
          error={scheduleError}
          subtitle={text.subtitle}
          onSave={(hours) => changeSchedule({ intervalHours: hours, enabled: true }, true)}
          onClose={() => setEditingSchedule(false)}
        />
      </OverlayPresence>

      <OverlayPresence value={confirmingDisconnect}>
        <ConfirmDialog
          onClose={() => setConfirmingDisconnect(false)}
          title={text.confirm}
          description={text.hint}
          actionLabel={t("providers.common.disconnect")}
          isBusy={togglingConnection}
          error={disconnectError || undefined}
          onConfirm={confirmDisconnect}
        />
      </OverlayPresence>
    </>
  );

  return { headerActions, overlays };
}
