import { connectorText } from "../connectors/connectorText";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { readAgainAfterKeyDeleted } from "../connectors/connectorSettings";
import { ApiError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { renderFailureResult, type RenderActionResult } from "./actionResult";
import { renderConnectionKeys, renderConnectionQuery } from "./queries";
import {
  connectErrorMessage,
  disconnectErrorMessage,
  isAccessFailure,
  runErrorMessage,
  scheduleErrorMessage,
  verifyFailureNotice,
  type RenderNoticeFailure,
} from "./rules";
import {
  connectRender,
  disconnectRender,
  runRenderTests,
  scheduleRenderTests,
  verifyRenderConnection,
  type RenderConnection,
  type RenderConnectRequest,
} from "./transport";

export type RenderViewLoad =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: RenderConnection };

export type RenderBusyAction = "" | "connect" | "verify" | "run" | "schedule" | "disconnect";

type ScheduleChange = { intervalHours: number; enabled: boolean };

/** Owns the Render connection query, mutations, cache updates, and action feedback. */
export function useRenderConnection(access: WorkspaceAccess) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [verifyFailed, setVerifyFailed] = useState<RenderNoticeFailure | null>(null);

  const query = useQuery(renderConnectionQuery(access));
  const load: RenderViewLoad = query.data
    ? { kind: "ready", connection: query.data }
    : query.isError && !query.isFetching
      ? query.error instanceof ApiError && query.error.status === 404
        ? { kind: "unavailable" }
        : { kind: "error" }
      : { kind: "loading" };

  const setConnection = useCallback(
    (connection: RenderConnection) => {
      queryClient.setQueryData(renderConnectionKeys.connection(access), connection);
    },
    [access, queryClient],
  );

  const refresh = useCallback(
    () => void queryClient.invalidateQueries({ queryKey: renderConnectionKeys.connection(access), exact: true }),
    [access, queryClient],
  );

  const connectMutation = useMutation({
    mutationFn: (request: RenderConnectRequest) => connectRender(access, request),
    onSuccess: setConnection,
  });

  const verifyMutation = useMutation({
    mutationFn: () => verifyRenderConnection(access),
    onSuccess: setConnection,
  });

  const runMutation = useMutation({
    mutationFn: () => runRenderTests(access),
    onSuccess: setConnection,
  });

  const scheduleMutation = useMutation({
    mutationFn: ({ intervalHours, enabled }: ScheduleChange) => scheduleRenderTests(access, intervalHours, enabled),
    onSuccess: setConnection,
  });

  const disconnectMutation = useMutation({
    mutationFn: () => disconnectRender(access),
    onSuccess: (connection) => {
      setConnection(connection);
      readAgainAfterKeyDeleted(queryClient, access, "render");
    },
  });

  const busy: RenderBusyAction = connectMutation.isPending
    ? "connect"
    : verifyMutation.isPending
      ? "verify"
      : runMutation.isPending
        ? "run"
        : scheduleMutation.isPending
          ? "schedule"
          : disconnectMutation.isPending
            ? "disconnect"
            : "";

  const connect = useCallback(async (
    request: RenderConnectRequest,
    editing: boolean,
  ): Promise<RenderActionResult> => {
    try {
      await connectMutation.mutateAsync(request);
      setVerifyFailed(null);
      toast.done(editing ? connectorText("providers.render.renderConnectionUpdated") : connectorText("providers.render.renderConnected"));
      return { kind: "ok" };
    } catch (error) {
      return renderFailureResult(error, (failure) => {
        if (failure instanceof ApiError && failure.status === 404) refresh();
        return connectErrorMessage(failure);
      });
    }
  }, [connectMutation, refresh, toast]);

  const verify = useCallback(() => {
    setVerifyFailed(null);
    verifyMutation.mutate(undefined, {
      onSuccess: () => {
        toast.done(connectorText("providers.render.renderConnectionVerified"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        setVerifyFailed(verifyFailureNotice(error));
        refresh();
      },
    });
  }, [refresh, toast, verifyMutation]);

  const runNow = useCallback(function runNow() {
    setVerifyFailed(null);
    runMutation.mutate(undefined, {
      onSuccess: (next) => {
        toast.done(next.running ? connectorText("providers.common.runStarted") : connectorText("providers.render.renderTestsRan"));
      },
      onError: (error) => {
        if (isAccessFailure(error)) return;
        const outcome = runErrorMessage(error);
        if (outcome.shouldRefresh) refresh();
        if (outcome.retryable) toast.failed(outcome.message, { retry: runNow });
        else toast.failed(outcome.message);
      },
    });
  }, [refresh, runMutation, toast]);

  const saveSchedule = useCallback(async (
    change: ScheduleChange,
    fromDialog: boolean,
  ): Promise<RenderActionResult> => {
    try {
      await scheduleMutation.mutateAsync(change);
      toast.done(change.enabled ? connectorText("providers.common.scheduleSaved") : connectorText("providers.common.scheduleTurnedOff"));
      return { kind: "ok" };
    } catch (error) {
      return renderFailureResult(error, (failure) => {
        const outcome = scheduleErrorMessage(failure);
        if (outcome.shouldRefresh) refresh();
        if (!fromDialog) toast.failed(outcome.message);
        return outcome.message;
      });
    }
  }, [refresh, scheduleMutation, toast]);

  const disconnect = useCallback(async (): Promise<RenderActionResult> => {
    try {
      await disconnectMutation.mutateAsync();
      setVerifyFailed(null);
      toast.done(connectorText("providers.render.renderDisconnected"));
      return { kind: "ok" };
    } catch (error) {
      return renderFailureResult(error, (failure) => {
        const outcome = disconnectErrorMessage(failure);
        if (outcome.shouldRefresh) refresh();
        return outcome.message;
      });
    }
  }, [disconnectMutation, refresh, toast]);

  return {
    load,
    busy,
    verifyFailed,
    refreshFailure: query.isRefetchError
      ? { loadedAt: new Date(query.dataUpdatedAt).toISOString(), retry: refresh }
      : null,
    refresh,
    connect,
    verify,
    runNow,
    saveSchedule,
    disconnect,
  };
}
