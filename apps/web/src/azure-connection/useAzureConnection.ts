import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { setConnected } from "../connectors/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { azureConnectionKeys } from "./queries";
import {
  loadAzureConnection,
  runAzureTests,
  saveAzureSchedule,
  verifyAzureConnection,
  type AzureConnection,
  type AzureSchedule,
  type AzureVerification,
} from "./transport";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";

export type AzureViewState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: AzureConnection };

export type AzureVerificationState =
  | { kind: "idle" | "checking" | "error" }
  | { kind: "ready"; result: AzureVerification };

export function useAzureConnection(access: WorkspaceAccess) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const queryKey = azureConnectionKeys.connection(access);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const [unavailable, setUnavailable] = useState(false);
  const [verification, setVerification] = useState<AzureVerificationState>({ kind: "idle" });
  const lifetime = useRef<AbortController | null>(null);
  const busy = useRef(false);
  const toast = useActionToast();

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadAzureConnection(access, withRequestTimeout(signal)),
    enabled: !unavailable,
  });
  const verifyMutation = useMutation({ mutationFn: () => verifyAzureConnection(access) });
  const runMutation = useMutation({ mutationFn: () => runAzureTests(access) });
  const scheduleMutation = useMutation({
    mutationFn: ({ schedule, signal }: { schedule: AzureSchedule; signal: AbortSignal }) =>
      saveAzureSchedule(access, schedule, withRequestTimeout(signal)),
    onSuccess: (connection) => queryClient.setQueryData(keyRef.current, connection),
  });
  const connectionMutation = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "azure", connected),
  });

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [access]);

  /** A refused scope ends the screen; 401 and 403 go through the shared query scope handler. */
  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    closeAfterRefusal(failure, () => {
      lifetime.current?.abort();
      setUnavailable(true);
      void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
      queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    });
    return true;
  }, [queryClient]);

  const failure = query.error;
  useLayoutEffect(() => {
    if (failure) rejectScope(failure);
  }, [failure, rejectScope]);

  /** The server derives health, runs and the next run from every action; read the connection again. */
  const refresh = useCallback(
    () => queryClient.invalidateQueries({ queryKey: keyRef.current, exact: true }),
    [queryClient],
  );

  const data = unavailable ? undefined : query.data;
  const viewState: AzureViewState = unavailable
    ? { kind: "unavailable" }
    : data
      ? { kind: "ready", connection: data }
      : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  const retry = useCallback(() => {
    void query.refetch();
  }, [query]);

  const verify = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy.current) return;
    busy.current = true;
    setVerification({ kind: "checking" });
    try {
      const result = await verifyMutation.mutateAsync();
      if (signal.aborted) return;
      setVerification({ kind: "ready", result });
      await refresh();
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      setVerification({ kind: "error" });
    } finally {
      busy.current = false;
    }
  }, [refresh, rejectScope, verifyMutation]);

  const runNow = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy.current) return;
    busy.current = true;
    try {
      await runMutation.mutateAsync();
      if (signal.aborted) return;
      toast.done(t("providers.azure.runStartedResultsAppearHereWhenItFinishes"));
      await refresh();
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 409) {
        toast.failed(t("providers.azure.aRunIsAlreadyInProgressOrThe"));
        await refresh();
      } else {
        toast.failed(t("providers.common.theRunCouldNotStartTryAgain"));
      }
    } finally {
      busy.current = false;
    }
  }, [refresh, rejectScope, runMutation, toast]);

  /** Saves the schedule. Resolves to an error message for the form, undefined once saved, or "" when the save was refused or is no longer current. */
  const saveSchedule = useCallback(async (schedule: AzureSchedule): Promise<string | undefined> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return "";
    // Another action is still running, such as a run being started: nothing was saved, so the form stays and says so.
    if (busy.current) return t("providers.common.theScheduleCouldNotBeSavedTryAgain");
    busy.current = true;
    try {
      await scheduleMutation.mutateAsync({ schedule, signal });
      if (!signal.aborted) toast.done(schedule.enabled ? t("providers.common.scheduleSaved") : t("providers.common.scheduleTurnedOff"));
      return undefined;
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return "";
      if (failure instanceof ApiError && failure.status === 409) {
        await refresh();
        return t("providers.azure.azureIsDisconnectedReconnectItOnConnectorsTo");
      }
      return t("providers.common.theScheduleCouldNotBeSavedTryAgain");
    } finally {
      busy.current = false;
    }
  }, [refresh, rejectScope, scheduleMutation, toast]);

  /** Disconnects or reconnects the connector through the shared connector inventory. */
  const setConnectionState = useCallback(async (connected: boolean): Promise<string | undefined> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy.current) return undefined;
    busy.current = true;
    try {
      await connectionMutation.mutateAsync(connected);
      if (signal.aborted) return undefined;
      toast.done(connected ? t("providers.azure.azureIsConnectedAgain") : t("providers.azure.azureIsDisconnected"));
      await refresh();
      return undefined;
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return undefined;
      return connected
        ? t("providers.azure.azureCouldNotBeReconnectedTryAgain")
        : t("providers.azure.azureCouldNotBeDisconnectedTryAgain");
    } finally {
      busy.current = false;
    }
  }, [connectionMutation, refresh, rejectScope, toast]);

  return {
    viewState,
    verification,
    starting: runMutation.isPending,
    savingSchedule: scheduleMutation.isPending,
    togglingConnection: connectionMutation.isPending,
    retry,
    verify,
    runNow,
    saveSchedule,
    setConnectionState,
  };
}
