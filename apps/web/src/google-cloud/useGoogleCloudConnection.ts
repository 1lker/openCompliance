import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { collectionRefusals } from "../connectors/CollectionNotice";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { googleCloudConnectionQuery, googleCloudKeys } from "./queries";
import {
  readAgain,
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

export type Action = "idle" | "verifying" | "running" | "schedule" | "reading_again";

export type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Reads the Google Cloud connection and runs Verify connection, Run now and the schedule for an operator. */
export function useGoogleCloudConnection(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const { t } = useTranslation("evidence-connectors");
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
      if (result.credential === "accepted") toast.done(t("providers.googleCloud.connectionVerified2"));
      return queryClient.invalidateQueries({ queryKey: key, exact: true });
    },
  });
  const verify = useCallback(function verify() {
    mutateVerify(undefined, {
      onError: (error) => {
        if (error instanceof ControlScopeError) onAccessChange();
        else if (apiErrorCode(error) === "connector_disconnected") toast.failed(collectionRefusals.get("connector_disconnected")!);
        else toast.failed(t("providers.googleCloud.connectionNotVerified"), { retry: verify });
      },
    });
  }, [mutateVerify, onAccessChange, toast]);

  const { mutate: mutateRun, isPending: running } = useMutation({
    mutationFn: () => runNow(access),
    onSuccess: () => {
      toast.done(t("providers.common.runStarted"));
      return queryClient.invalidateQueries({ queryKey: key, exact: true });
    },
  });
  const run = useCallback(function run() {
    mutateRun(undefined, {
      onError: (error) => {
        if (error instanceof ControlScopeError) onAccessChange();
        else if (apiErrorCode(error) === "connector_disconnected") toast.failed(collectionRefusals.get("connector_disconnected")!);
        else if (error instanceof ApiError && error.status === 409) toast.failed(t("providers.common.aRunIsAlreadyInProgress2"));
        else toast.failed(t("providers.googleCloud.runNotStarted"), { retry: run });
      },
    });
  }, [mutateRun, onAccessChange, toast]);

  const { mutateAsync: mutateSchedule, isPending: scheduling } = useMutation({
    mutationFn: (next: ScheduleChange) => saveSchedule(access, next),
    onSuccess: (saved) => {
      queryClient.setQueryData(key, saved);
      toast.done(saved.schedule?.enabled ? t("providers.common.scheduleSaved") : t("providers.googleCloud.scheduleDisabled2"));
    },
  });
  const changeSchedule = useCallback(async (next: ScheduleChange, fromDialog = true) => {
    setScheduleError("");
    try {
      await mutateSchedule(next);
      return true;
    } catch (error) {
      if (error instanceof ControlScopeError) onAccessChange();
      else if (fromDialog) setScheduleError(t("providers.common.theScheduleCouldNotBeSavedTryAgain"));
      else toast.failed(t("providers.common.theScheduleCouldNotBeSavedTryAgain"));
      return false;
    }
  }, [mutateSchedule, onAccessChange, toast]);

  const { mutate: mutateReadAgain, isPending: readingAgain } = useMutation({
    mutationFn: (resource: string) => readAgain(access, resource),
    onSuccess: (saved) => {
      queryClient.setQueryData(key, saved);
      // The last verification did not check this project, so it no longer speaks for all of them.
      setVerification(null);
      toast.done(t("providers.googleCloud.leftOut.readAgainDone"));
    },
  });
  const readResourceAgain = useCallback(function read(resource: string) {
    mutateReadAgain(resource, {
      onError: (error) => {
        if (error instanceof ControlScopeError) onAccessChange();
        else if (isAuthError(error)) return;
        // Someone else had it read again already: the page shows it once refreshed.
        else if (apiErrorCode(error) === "not_found") refresh();
        else toast.failed(t("providers.googleCloud.leftOut.readAgainFailed"), { retry: () => read(resource) });
      },
    });
  }, [mutateReadAgain, onAccessChange, refresh, toast]);

  /** Shows the connection a write answered with. */
  const show = useCallback((saved: GoogleCloudConnection) => queryClient.setQueryData(key, saved), [queryClient, key]);

  const state: ConnectionState = connection.data
    ? {
      kind: "ready",
      connection: connection.data,
      loadedAt: new Date(connection.dataUpdatedAt).toISOString(),
      refreshFailed: connection.isError,
    }
    : connection.isError ? { kind: "error" } : { kind: "loading" };
  const action: Action = verifying ? "verifying" : running ? "running" : scheduling ? "schedule" : readingAgain ? "reading_again" : "idle";

  return { state, action, verification, scheduleError, refresh, verify, run, changeSchedule, readResourceAgain, show };
}
