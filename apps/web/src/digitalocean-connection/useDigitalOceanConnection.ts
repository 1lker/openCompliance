import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { readAgainAfterKeyDeleted } from "../connectors/connectorSettings";
import { ApiError, isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import {
  connectErrorMessage,
  disconnectErrorMessage,
  runErrorMessage,
  scheduleErrorMessage,
  verifyFailureNotice,
  type FailureNotice,
} from "./catalog";
import type { ConnectDialogMode } from "./ConnectDialog";
import { digitaloceanConnectionKeys, digitaloceanConnectionQuery } from "./queries";
import {
  connectDigitalocean,
  disconnectDigitalocean,
  extractTargetMismatch,
  runDigitaloceanTests,
  scheduleDigitaloceanTests,
  verifyDigitaloceanConnection,
  type DigitaloceanConnection,
  type DigitaloceanConnectRequest,
  type DigitaloceanPlan,
  type DigitaloceanTargetMismatch,
} from "./transport";

type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Owns DigitalOcean connection queries, mutations, and dialog/notice state. */
export function useDigitalOceanConnection(access: WorkspaceAccess) {
  const { t } = useTranslation("evidence-connectors");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const [connectMode, setConnectMode] = useState<ConnectDialogMode | null>(null);
  const [connectError, setConnectError] = useState("");
  const [editingSchedule, setEditingSchedule] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [confirmingDisconnect, setConfirmingDisconnect] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");
  const [verifyFailed, setVerifyFailed] = useState<FailureNotice | null>(null);
  const [targetMismatch, setTargetMismatch] = useState<DigitaloceanTargetMismatch | null>(null);

  const query = useQuery(digitaloceanConnectionQuery(access));

  const setConnection = useCallback(
    (connection: DigitaloceanConnection) => {
      queryClient.setQueryData(digitaloceanConnectionKeys.connection(access), connection);
    },
    [access, queryClient],
  );

  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: digitaloceanConnectionKeys.connection(access), exact: true }),
    [access, queryClient],
  );

  const { mutate: mutateConnect, isPending: connecting } = useMutation({
    mutationFn: (request: DigitaloceanConnectRequest) => connectDigitalocean(access, request),
  });

  const { mutate: mutateVerify, isPending: verifying } = useMutation({
    mutationFn: () => verifyDigitaloceanConnection(access),
  });

  const { mutate: mutateRun, isPending: runningNow } = useMutation({
    mutationFn: () => runDigitaloceanTests(access),
  });

  const { mutate: mutateSchedule, isPending: savingSchedule } = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) =>
      scheduleDigitaloceanTests(access, intervalHours, enabled),
  });

  const { mutate: mutateDisconnect, isPending: disconnecting } = useMutation({
    mutationFn: () => disconnectDigitalocean(access),
  });

  const openConnect = useCallback((mode: ConnectDialogMode) => {
    toast.clearFailures();
    setConnectError("");
    setConnectMode(mode);
  }, [toast]);

  const closeConnect = useCallback(() => {
    setConnectMode(null);
    setConnectError("");
  }, []);

  const submitConnect = useCallback((plan: DigitaloceanPlan) => {
    const mode = connectMode ?? "connect";
    const existing = query.data?.connection;
    const request: DigitaloceanConnectRequest = existing
      ? { plan, parameters: existing.parameters }
      : { plan };
    setConnectError("");
    mutateConnect(request, {
      onSuccess: (connection) => {
        setConnection(connection);
        setConnectMode(null);
        setVerifyFailed(null);
        setTargetMismatch(null);
        toast.done(mode === "plan" ? t("providers.digitalocean.planSaved") : mode === "reconnect" ? t("providers.digitalocean.digitaloceanReconnected") : t("providers.digitalocean.digitaloceanConnected"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setConnectError(connectErrorMessage(error));
        if (error instanceof ApiError && error.status === 404) refresh();
      },
    });
  }, [connectMode, mutateConnect, query.data?.connection, refresh, setConnection, toast]);

  const verify = useCallback(() => {
    setVerifyFailed(null);
    setTargetMismatch(null);
    mutateVerify(undefined, {
      onSuccess: (connection) => {
        setConnection(connection);
        toast.done(t("providers.digitalocean.digitaloceanConnectionVerified"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const mismatch = extractTargetMismatch(error);
        if (mismatch) {
          setTargetMismatch(mismatch);
        } else {
          setVerifyFailed(verifyFailureNotice(error));
        }
        refresh();
      },
    });
  }, [mutateVerify, refresh, setConnection, toast]);

  const runNow = useCallback(function runNow() {
    setVerifyFailed(null);
    mutateRun(undefined, {
      onSuccess: (connection) => {
        setConnection(connection);
        setTargetMismatch(null);
        toast.done(t("providers.digitalocean.digitaloceanTestsRan"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const mismatch = extractTargetMismatch(error);
        if (mismatch) {
          setTargetMismatch(mismatch);
          refresh();
          return;
        }
        if (error instanceof ApiError && (error.status === 409 || error.status === 404)) {
          toast.failed(runErrorMessage(error));
          refresh();
        } else {
          toast.failed(runErrorMessage(error), { retry: runNow });
        }
      },
    });
  }, [mutateRun, refresh, setConnection, toast]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setEditingSchedule(true);
  }, [toast]);

  const closeSchedule = useCallback(() => {
    setEditingSchedule(false);
    setScheduleError("");
  }, []);

  const changeSchedule = useCallback((change: ScheduleChange, fromDialog: boolean) => {
    setScheduleError("");
    mutateSchedule(change, {
      onSuccess: (connection) => {
        setConnection(connection);
        setEditingSchedule(false);
        toast.done(change.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        const message = scheduleErrorMessage(error);
        if (fromDialog) setScheduleError(message);
        else toast.failed(message);
        if (error instanceof ApiError && (error.status === 409 || error.status === 404)) refresh();
      },
    });
  }, [mutateSchedule, refresh, setConnection, toast]);

  const openDisconnect = useCallback(() => {
    toast.clearFailures();
    setDisconnectError("");
    setConfirmingDisconnect(true);
  }, [toast]);

  const closeDisconnect = useCallback(() => {
    setConfirmingDisconnect(false);
    setDisconnectError("");
  }, []);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    mutateDisconnect(undefined, {
      onSuccess: (connection) => {
        setConnection(connection);
        setConfirmingDisconnect(false);
        setVerifyFailed(null);
        setTargetMismatch(null);
        toast.done(t("providers.digitalocean.digitaloceanIsDisconnected2"));
        readAgainAfterKeyDeleted(queryClient, access, "digitalocean");
      },
      onError: (error) => {
        if (isAuthError(error)) return;
        setDisconnectError(disconnectErrorMessage(error));
        if (error instanceof ApiError && error.status === 404) refresh();
      },
    });
  }, [access, mutateDisconnect, queryClient, refresh, setConnection, toast]);

  return {
    query,
    refresh,
    connectMode,
    connectError,
    connecting,
    openConnect,
    closeConnect,
    submitConnect,
    verifying,
    verify,
    verifyFailed,
    targetMismatch,
    runningNow,
    runNow,
    editingSchedule,
    scheduleError,
    savingSchedule,
    openSchedule,
    closeSchedule,
    changeSchedule,
    confirmingDisconnect,
    disconnectError,
    disconnecting,
    openDisconnect,
    closeDisconnect,
    confirmDisconnect,
  };
}
