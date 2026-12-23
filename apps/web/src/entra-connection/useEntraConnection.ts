import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { setConnected } from "../connectors/transport";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import type { TestCatalogEntry } from "../test-catalog/transport";
import { useActionToast } from "../ui/feedback";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { entraConnectionKeys, entraRunRefetchInterval, entraTestsQuery } from "./queries";
import {
  loadEntraConnection,
  runEntraTest,
  saveEntraSchedule,
  type EntraConnection,
  type EntraScheduleRequest,
} from "./transport";

export type EntraViewState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: EntraConnection };

export type EntraCatalogState = "loading" | "error" | "ready";

export type EntraDataFailure = {
  connectionRefetchFailed: boolean;
  connectionLoadedAt: string | null;
  testsLoadFailed: boolean;
  testsRefetchFailed: boolean;
  testsLoadedAt: string | null;
  retrying: boolean;
  retry: () => void;
};

export function useEntraConnection(access: WorkspaceAccess) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const queryKey = entraConnectionKeys.connection(access);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const testsKey = entraConnectionKeys.tests(access);
  const testsKeyRef = useRef(testsKey);
  testsKeyRef.current = testsKey;
  const scopeId = sessionScopeKey(access).join("\0");
  const activeScopeRef = useRef({ scopeId, connectionKey: queryKey, testsKey });
  const [unavailable, setUnavailable] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const busy = useRef(false);
  const toast = useActionToast();

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadEntraConnection(access, withRequestTimeout(signal)),
    enabled: !unavailable,
    refetchInterval: (current) => entraRunRefetchInterval(current.state.data),
  });
  const data = unavailable ? undefined : query.data;
  const configured = !unavailable && Boolean(data?.configured);
  const testsQuery = useQuery(entraTestsQuery(access, configured));

  const runMutation = useMutation({ mutationFn: () => runEntraTest(access) });
  const scheduleMutation = useMutation({
    mutationFn: ({ schedule, signal }: { schedule: EntraScheduleRequest; signal: AbortSignal }) =>
      saveEntraSchedule(access, schedule, withRequestTimeout(signal)),
    onSuccess: (connection) => queryClient.setQueryData(keyRef.current, connection),
  });
  const connectionMutation = useMutation({
    mutationFn: (connected: boolean) => setConnected(access, "entra", connected),
  });

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [access]);

  useLayoutEffect(() => {
    const previous = activeScopeRef.current;
    if (previous.scopeId !== scopeId) {
      void queryClient.cancelQueries({ queryKey: previous.connectionKey, exact: true });
      queryClient.removeQueries({ queryKey: previous.connectionKey, exact: true });
      void queryClient.cancelQueries({ queryKey: previous.testsKey, exact: true });
      queryClient.removeQueries({ queryKey: previous.testsKey, exact: true });
      setUnavailable(false);
      activeScopeRef.current = { scopeId, connectionKey: keyRef.current, testsKey: testsKeyRef.current };
    }
  }, [queryClient, scopeId]);

  /**
   * A refused scope ends the screen; 401 and 403 go through the shared query scope handler. A refused save in an open
   * roster drawer holds the refusal with what was typed, and the screen stays behind it.
   */
  const withdraw = useCallback(() => {
    lifetime.current?.abort();
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    void queryClient.cancelQueries({ queryKey: testsKeyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: testsKeyRef.current, exact: true });
  }, [queryClient]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    if (isAuthError(failure)) stopUnlessDeferred(withdraw);
    else withdraw();
    return true;
  }, [withdraw]);

  /** A refused read (the query cache already told the session) withdraws the screen, also behind an open drawer. */
  const rejectRead = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    withdraw();
    return true;
  }, [withdraw]);

  const failure = query.error;
  const testsFailure = testsQuery.error;
  useLayoutEffect(() => {
    if (failure && rejectRead(failure)) return;
    if (testsFailure) rejectRead(testsFailure);
  }, [failure, testsFailure, rejectRead]);

  // Refresh the catalog when a polled run finishes so additional Entra ID and Microsoft 365 checks pick up fresh results.
  const isRunning = data?.lastRun?.running ?? false;
  const wasRunning = useRef(false);
  useEffect(() => {
    if (wasRunning.current && !isRunning && configured) {
      void queryClient.invalidateQueries({ queryKey: testsKeyRef.current, exact: true });
    }
    wasRunning.current = isRunning;
  }, [configured, isRunning, queryClient]);

  /** The server derives health, runs and the next run from every action; read the connection and tests again. */
  const refresh = useCallback(
    async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: keyRef.current, exact: true }),
        queryClient.invalidateQueries({ queryKey: testsKeyRef.current, exact: true }),
      ]);
    },
    [queryClient],
  );

  const viewState: EntraViewState = unavailable
    ? { kind: "unavailable" }
    : data
      ? { kind: "ready", connection: data }
      : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  // TanStack Query resets status to "pending" (isError=false) while refetching an initial error with no data.
  // Keep testsLoadFailed active during that retry so the page Banner and Retry stay mounted and retain focus.
  const testsLoadRetrying =
    configured && !testsQuery.data && testsQuery.isFetching && testsQuery.errorUpdateCount > 0;
  const testsLoadFailed = configured && !testsQuery.data && (testsQuery.isError || testsLoadRetrying);

  const catalogEntries: TestCatalogEntry[] | undefined =
    unavailable || !configured ? undefined : testsQuery.data?.entries;
  const catalogState: EntraCatalogState = !configured
    ? "ready"
    : testsQuery.data
      ? "ready"
      : testsLoadFailed
        ? "error"
        : "loading";

  const { refetch: refetchConnection } = query;
  const { refetch: refetchTests } = testsQuery;
  const retry = useCallback(() => {
    void refetchConnection();
  }, [refetchConnection]);

  const connectionRefetchFailed = Boolean(data) && query.isRefetchError;
  const testsRefetchFailed = configured && Boolean(testsQuery.data) && testsQuery.isRefetchError;
  const retrying =
    (connectionRefetchFailed && query.isFetching)
    || ((testsLoadFailed || testsRefetchFailed) && testsQuery.isFetching);
  const retryFailed = useCallback(() => {
    if (connectionRefetchFailed && !query.isFetching) void refetchConnection();
    if ((testsLoadFailed || testsRefetchFailed) && !testsQuery.isFetching) void refetchTests();
  }, [
    connectionRefetchFailed,
    query.isFetching,
    refetchConnection,
    refetchTests,
    testsLoadFailed,
    testsQuery.isFetching,
    testsRefetchFailed,
  ]);
  const dataFailure: EntraDataFailure | null =
    !unavailable && (connectionRefetchFailed || testsLoadFailed || testsRefetchFailed)
      ? {
        connectionRefetchFailed,
        connectionLoadedAt: query.dataUpdatedAt > 0 ? new Date(query.dataUpdatedAt).toISOString() : null,
        testsLoadFailed,
        testsRefetchFailed,
        testsLoadedAt: testsQuery.dataUpdatedAt > 0 ? new Date(testsQuery.dataUpdatedAt).toISOString() : null,
        retrying,
        retry: retryFailed,
      }
      : null;

  const runNow = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy.current) return;
    busy.current = true;
    try {
      await runMutation.mutateAsync();
      if (signal.aborted) return;
      toast.done(t("providers.entra.runStartedTheResultAppearsHereWhenIt"));
      await refresh();
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 409) {
        toast.failed(failure.code === "entra_run_in_progress"
          ? t("providers.common.aRunIsAlreadyInProgress")
          : t("providers.entra.microsoftEntraIDIsDisconnectedReconnectItOn"));
        await refresh();
      } else {
        toast.failed(t("providers.common.theRunCouldNotStartTryAgain"), { retry: () => void runNow() });
      }
    } finally {
      busy.current = false;
    }
  }, [refresh, rejectScope, runMutation, toast]);

  /** Saves the schedule. Resolves to an error message for the form, undefined once saved, or "" when the save was refused or is no longer current. */
  const saveSchedule = useCallback(async (schedule: EntraScheduleRequest): Promise<string | undefined> => {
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
        return t("providers.entra.microsoftEntraIDIsDisconnectedReconnectItOn2");
      }
      return schedule.enabled ? t("providers.common.theScheduleCouldNotBeSavedTryAgain") : t("providers.entra.theScheduleCouldNotBeDisabledTryAgain");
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
      toast.done(connected ? t("providers.entra.microsoftEntraIDIsConnectedAgain") : t("providers.entra.microsoftEntraIDIsDisconnected"));
      await refresh();
      return undefined;
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return undefined;
      return connected
        ? t("providers.entra.microsoftEntraIDCouldNotBeReconnectedTry")
        : t("providers.entra.microsoftEntraIDCouldNotBeDisconnectedTry");
    } finally {
      busy.current = false;
    }
  }, [connectionMutation, refresh, rejectScope, toast]);

  return {
    viewState,
    catalogEntries,
    catalogState,
    dataFailure,
    starting: runMutation.isPending,
    savingSchedule: scheduleMutation.isPending,
    togglingConnection: connectionMutation.isPending,
    retry,
    runNow,
    saveSchedule,
    setConnectionState,
    rejectScope,
  };
}
