import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { shouldRetry } from "../data/queryClient";
import { bounded, isScopeFailure } from "../program-scope/useScopeRecords";
import { useActionToast } from "../ui/feedback";
import { entraConnectionKeys, entraRunRefetchInterval } from "./queries";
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

export function useEntraConnection(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const queryKey = entraConnectionKeys.connection(access);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const [unavailable, setUnavailable] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const busy = useRef(false);
  const toast = useActionToast();

  const query = useQuery({
    queryKey,
    queryFn: ({ signal }) => loadEntraConnection(access, bounded(signal)),
    enabled: !unavailable,
    refetchInterval: (current) => entraRunRefetchInterval(current.state.data),
    retry: (failureCount, failure) => !isScopeFailure(failure) && shouldRetry(failureCount, failure),
  });
  const runMutation = useMutation({ mutationFn: () => runEntraTest(access) });
  const scheduleMutation = useMutation({
    mutationFn: ({ schedule, signal }: { schedule: EntraScheduleRequest; signal: AbortSignal }) =>
      saveEntraSchedule(access, schedule, bounded(signal)),
    onSuccess: (connection) => queryClient.setQueryData(keyRef.current, connection),
  });

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, [access]);

  /** A refused scope ends the screen; a sign-in or role change goes back to the workspace. */
  const rejectScope = useCallback((failure: unknown) => {
    if (!isScopeFailure(failure)) return false;
    lifetime.current?.abort();
    setUnavailable(true);
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    queryClient.removeQueries({ queryKey: keyRef.current, exact: true });
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
    return true;
  }, [onAccessChange, queryClient]);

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
  const viewState: EntraViewState = unavailable
    ? { kind: "unavailable" }
    : data
      ? { kind: "ready", connection: data }
      : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  const retry = useCallback(() => {
    void query.refetch();
  }, [query]);

  const runNow = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy.current) return;
    busy.current = true;
    try {
      await runMutation.mutateAsync();
      if (signal.aborted) return;
      toast.done("Run started. The result appears here when it finishes.");
      await refresh();
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      if (failure instanceof ControlApiError && failure.status === 409) {
        toast.failed(failure.code === "entra_run_in_progress"
          ? "A run is already in progress."
          : "Microsoft Entra ID is disconnected. Reconnect it on Connectors to run the test.");
        await refresh();
      } else {
        toast.failed("The run could not start. Try again.", { retry: () => void runNow() });
      }
    } finally {
      busy.current = false;
    }
  }, [refresh, rejectScope, runMutation, toast]);

  /** Saves the schedule. Resolves to an error message for the form, or undefined once saved. */
  const saveSchedule = useCallback(async (schedule: EntraScheduleRequest): Promise<string | undefined> => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy.current) return undefined;
    busy.current = true;
    try {
      await scheduleMutation.mutateAsync({ schedule, signal });
      if (!signal.aborted) toast.done(schedule.enabled ? "Schedule saved." : "Schedule disabled.");
      return undefined;
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return undefined;
      if (failure instanceof ApiError && failure.status === 409) {
        await refresh();
        return "Microsoft Entra ID is disconnected. Reconnect it on Connectors to schedule runs.";
      }
      return schedule.enabled ? "The schedule could not be saved. Try again." : "The schedule could not be disabled. Try again.";
    } finally {
      busy.current = false;
    }
  }, [refresh, rejectScope, scheduleMutation, toast]);

  return {
    viewState,
    starting: runMutation.isPending,
    savingSchedule: scheduleMutation.isPending,
    retry,
    runNow,
    saveSchedule,
  };
}
