import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { collectionRefusals } from "../connectors/CollectionNotice";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { googleCloudConnectionQuery, googleCloudKeys } from "./queries";
import {
  runNow,
  saveSchedule,
  verifyConnection,
  type GoogleCloudConnection,
  type GoogleCloudVerification,
} from "./transport";

export type ConnectionState =
  | { kind: "loading" }
  | { kind: "ready"; connection: GoogleCloudConnection; loadedAt: string; refreshFailed: boolean }
  | { kind: "error" };

export type Action = "idle" | "verifying" | "running" | "schedule";

export type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Reads the Google Cloud connection and runs Verify connection, Run now and the schedule for an operator. */
export function useGoogleCloudConnection(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const key = useMemo(() => googleCloudKeys.connection(access), [access]);
  const [verification, setVerification] = useState<GoogleCloudVerification | null>(null);
  const [scheduleError, setScheduleError] = useState("");
  const connection = useQuery(googleCloudConnectionQuery(access));

  useEffect(() => {
    if (connection.error instanceof ControlScopeError) onAccessChange();
  }, [connection.error, onAccessChange]);

  const refresh = useCallback(() => void queryClient.invalidateQueries({ queryKey: key, exact: true }), [queryClient, key]);

  const { mutate: mutateVerify, isPending: verifying } = useMutation({
    mutationFn: () => verifyConnection(access),
    // Clear the earlier verify's whole result, so a verify in flight or one that fails shows none of it.
    onMutate: () => setVerification(null),
    onSuccess: (result) => {
      setVerification(result);
      if (result.credential === "accepted") toast.done("Connection verified");
      return queryClient.invalidateQueries({ queryKey: key, exact: true });
    },
  });
  const verify = useCallback(function verify() {
    mutateVerify(undefined, {
      onError: (error) => {
        if (error instanceof ControlScopeError) onAccessChange();
        else if (apiErrorCode(error) === "connector_disconnected") toast.failed(collectionRefusals.get("connector_disconnected")!);
        else toast.failed("Connection not verified", { retry: verify });
      },
    });
  }, [mutateVerify, onAccessChange, toast]);

  const { mutate: mutateRun, isPending: running } = useMutation({
    mutationFn: () => runNow(access),
    onSuccess: () => {
      toast.done("Run started");
      return queryClient.invalidateQueries({ queryKey: key, exact: true });
    },
  });
  const run = useCallback(function run() {
    mutateRun(undefined, {
      onError: (error) => {
        if (error instanceof ControlScopeError) onAccessChange();
        else if (apiErrorCode(error) === "connector_disconnected") toast.failed(collectionRefusals.get("connector_disconnected")!);
        else if (error instanceof ApiError && error.status === 409) toast.failed("A run is already in progress");
        else toast.failed("Run not started", { retry: run });
      },
    });
  }, [mutateRun, onAccessChange, toast]);

  const { mutateAsync: mutateSchedule, isPending: scheduling } = useMutation({
    mutationFn: (next: ScheduleChange) => saveSchedule(access, next),
    onSuccess: (saved) => {
      queryClient.setQueryData(key, saved);
      toast.done(saved.schedule?.enabled ? "Schedule saved" : "Schedule disabled");
    },
  });
  const changeSchedule = useCallback(async (next: ScheduleChange, fromDialog = true) => {
    setScheduleError("");
    try {
      await mutateSchedule(next);
      return true;
    } catch (error) {
      if (error instanceof ControlScopeError) onAccessChange();
      else if (fromDialog) setScheduleError("The schedule could not be saved. Try again.");
      else toast.failed("The schedule could not be saved. Try again.");
      return false;
    }
  }, [mutateSchedule, onAccessChange, toast]);

  const state: ConnectionState = connection.data
    ? {
      kind: "ready",
      connection: connection.data,
      loadedAt: new Date(connection.dataUpdatedAt).toISOString(),
      refreshFailed: connection.isError,
    }
    : connection.isError ? { kind: "error" } : { kind: "loading" };
  const action: Action = verifying ? "verifying" : running ? "running" : scheduling ? "schedule" : "idle";

  return { state, action, verification, scheduleError, refresh, verify, run, changeSchedule };
}
