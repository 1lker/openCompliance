import { connectorText } from "../connectors/connectorText";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useActionToast } from "../ui/feedback";
import { herokuConnectionKeys, herokuConnectionQuery } from "./queries";
import {
  connectErrorMessage,
  disconnectErrorMessage,
  isAccessFailure,
  parametersErrorMessage,
  runErrorMessage,
  scheduleErrorMessage,
  verifyFailureNotice,
  type NoticeMessage,
} from "./rules";
import {
  connectHeroku,
  disconnectHeroku,
  runHerokuTests,
  scheduleHerokuTests,
  verifyHerokuConnection,
  type HerokuConnection,
  type HerokuConnectRequest,
  type HerokuParameters,
  type HerokuScheduleRequest,
} from "./transport";

export type HerokuLoadState =
  | { kind: "loading" }
  | { kind: "error"; error: unknown }
  | { kind: "ready"; connection: HerokuConnection };

export type HerokuBusyAction = "" | "connect" | "verify" | "run" | "schedule" | "parameters" | "disconnect";

export function useHerokuConnection(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const queryKey = herokuConnectionKeys.connection(access);

  const [connectOpen, setConnectOpen] = useState(false);
  const [connectError, setConnectError] = useState("");
  const [verifyFailed, setVerifyFailed] = useState<NoticeMessage | null>(null);
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const [scheduleError, setScheduleError] = useState("");
  const [parametersOpen, setParametersOpen] = useState(false);
  const [parametersError, setParametersError] = useState("");
  const [disconnectOpen, setDisconnectOpen] = useState(false);
  const [disconnectError, setDisconnectError] = useState("");

  const query = useQuery(herokuConnectionQuery(access));
  const load: HerokuLoadState = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? { kind: "error", error: query.error }
      : { kind: "loading" };

  const setConnection = useCallback(
    (next: HerokuConnection) => {
      queryClient.setQueryData(queryKey, next);
    },
    [queryClient, queryKey],
  );

  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey, exact: true }),
    [queryClient, queryKey],
  );

  const connectMutation = useMutation({
    mutationFn: (request: HerokuConnectRequest) => connectHeroku(access, request),
  });
  const verifyMutation = useMutation({
    mutationFn: () => verifyHerokuConnection(access),
  });
  const runMutation = useMutation({
    mutationFn: () => runHerokuTests(access),
  });
  const scheduleMutation = useMutation({
    mutationFn: (request: HerokuScheduleRequest) => scheduleHerokuTests(access, request),
  });
  const parametersMutation = useMutation({
    mutationFn: (request: HerokuScheduleRequest) => scheduleHerokuTests(access, request),
  });
  const disconnectMutation = useMutation({
    mutationFn: () => disconnectHeroku(access),
  });

  const busy: HerokuBusyAction = connectMutation.isPending
    ? "connect"
    : verifyMutation.isPending
      ? "verify"
      : runMutation.isPending
        ? "run"
        : scheduleMutation.isPending
          ? "schedule"
          : parametersMutation.isPending
            ? "parameters"
            : disconnectMutation.isPending
              ? "disconnect"
              : "";

  const openConnect = useCallback(() => {
    toast.clearFailures();
    setConnectError("");
    setConnectOpen(true);
  }, [toast]);

  const closeConnect = useCallback(() => {
    setConnectOpen(false);
    setConnectError("");
  }, []);

  const submitConnect = useCallback(
    (request: HerokuConnectRequest, mode: "connect" | "reconnect" | "plan" = "connect") => {
      setConnectError("");
      connectMutation.mutate(request, {
        onSuccess: (next) => {
          setConnection(next);
          setVerifyFailed(null);
          setConnectOpen(false);
          toast.done(mode === "plan" ? connectorText("providers.heroku.planSaved") : mode === "reconnect" ? connectorText("providers.heroku.herokuReconnected") : connectorText("providers.heroku.herokuConnected"));
        },
        onError: (error) => {
          if (isAccessFailure(error)) return;
          setConnectError(connectErrorMessage(error));
        },
      });
    },
    [connectMutation, setConnection, toast],
  );

  const verify = useCallback(() => {
    setVerifyFailed(null);
    verifyMutation.mutate(undefined, {
      onSuccess: (next) => {
        setConnection(next);
        toast.done(connectorText("providers.heroku.herokuConnectionVerified"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        setVerifyFailed(verifyFailureNotice(error));
        refresh();
      },
    });
  }, [verifyMutation, setConnection, toast, refresh]);

  const runNow = useCallback(function runNow() {
    runMutation.mutate(undefined, {
      onSuccess: (next) => {
        setConnection(next);
        setVerifyFailed(null);
        toast.done(connectorText("providers.heroku.herokuTestsRan"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const { message, retryable, shouldRefresh } = runErrorMessage(error);
        toast.failed(message, retryable ? { retry: runNow } : undefined);
        if (shouldRefresh) refresh();
      },
    });
  }, [runMutation, setConnection, toast, refresh]);

  const openSchedule = useCallback(() => {
    toast.clearFailures();
    setScheduleError("");
    setScheduleOpen(true);
  }, [toast]);

  const closeSchedule = useCallback(() => {
    setScheduleOpen(false);
    setScheduleError("");
  }, []);

  const saveSchedule = useCallback(
    (intervalHours: number, enabled: boolean, fromDialog: boolean) => {
      setScheduleError("");
      scheduleMutation.mutate(
        { intervalHours, enabled },
        {
          onSuccess: (next) => {
            setConnection(next);
            setScheduleOpen(false);
            toast.done(enabled ? connectorText("providers.common.scheduleSaved") : connectorText("providers.common.scheduleTurnedOff"));
          },
          onError: (error) => {
            if (isAccessFailure(error)) return;
            const { message, shouldRefresh } = scheduleErrorMessage(error);
            if (fromDialog) setScheduleError(message);
            else toast.failed(message);
            if (shouldRefresh) refresh();
          },
        },
      );
    },
    [scheduleMutation, setConnection, toast, refresh],
  );

  const openParameters = useCallback(() => {
    toast.clearFailures();
    setParametersError("");
    setParametersOpen(true);
  }, [toast]);

  const closeParameters = useCallback(() => {
    setParametersOpen(false);
    setParametersError("");
  }, []);

  const saveParameters = useCallback(
    (intervalHours: number, enabled: boolean, parameters: HerokuParameters) => {
      setParametersError("");
      parametersMutation.mutate(
        { intervalHours, enabled, parameters },
        {
          onSuccess: (next) => {
            setConnection(next);
            setParametersOpen(false);
            toast.done(connectorText("providers.heroku.parametersSaved"));
          },
          onError: (error) => {
            if (isAccessFailure(error)) return;
            const { message, shouldRefresh } = parametersErrorMessage(error);
            setParametersError(message);
            if (shouldRefresh) refresh();
          },
        },
      );
    },
    [parametersMutation, setConnection, toast, refresh],
  );

  const openDisconnect = useCallback(() => {
    toast.clearFailures();
    setDisconnectError("");
    setDisconnectOpen(true);
  }, [toast]);

  const closeDisconnect = useCallback(() => {
    setDisconnectOpen(false);
    setDisconnectError("");
  }, []);

  const confirmDisconnect = useCallback(() => {
    setDisconnectError("");
    disconnectMutation.mutate(undefined, {
      onSuccess: (next) => {
        setConnection(next);
        setVerifyFailed(null);
        setDisconnectOpen(false);
        toast.done(connectorText("providers.heroku.herokuIsDisconnected2"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const { message, shouldRefresh } = disconnectErrorMessage(error);
        setDisconnectError(message);
        if (shouldRefresh) refresh();
      },
    });
  }, [disconnectMutation, setConnection, toast, refresh]);

  const refreshFailure = query.isRefetchError && query.dataUpdatedAt > 0
    ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh }
    : null;

  return {
    load,
    busy,
    refresh,
    refreshFailure,
    verifyFailed,
    connectOpen,
    connectError,
    openConnect,
    closeConnect,
    submitConnect,
    verify,
    runNow,
    scheduleOpen,
    scheduleError,
    openSchedule,
    closeSchedule,
    saveSchedule,
    parametersOpen,
    parametersError,
    openParameters,
    closeParameters,
    saveParameters,
    disconnectOpen,
    disconnectError,
    openDisconnect,
    closeDisconnect,
    confirmDisconnect,
  };
}
