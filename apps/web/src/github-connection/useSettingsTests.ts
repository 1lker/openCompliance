import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { VERIFICATION_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { githubConnectionKeys } from "./queries";
import type { RepositoryScope } from "./repositories";
import { readSettingsTests, runSettingsTests, setDependabotFeed, type SettingsReport } from "./testResults";

export type SettingsTestsState =
  | { kind: "loading" | "error" | "unavailable" }
  | { kind: "ready"; report: SettingsReport };

export interface SettingsTests {
  state: SettingsTestsState;
  running: boolean;
  /** When the results shown were read, while a later read failed. */
  staleSince: number | null;
  reloading: boolean;
  reload: () => void;
  run: () => Promise<void>;
  saveDependabotFeed: (enabled: boolean) => Promise<void>;
}

const runRefusals = () => new Map<string, string>([
  ["connector_disconnected", connectorText("providers.github.githubIsDisconnectedReconnectItOnConnectorsTo2")],
  ["connector_repository_not_selected", connectorText("providers.github.selectARepositoryToRunTheTests")],
]);

/**
 * The latest settings test results. Access refusals go to the page; a missing connection leaves the section
 * unavailable; any other failure keeps the last results and says so.
 */
export function useSettingsTests(
  scope: RepositoryScope,
  signal: AbortSignal,
  onAccessFailure: (failure: unknown) => boolean,
  /** A run answered. What it changed is still to be read, and its pull requests may still be collected. */
  onAnswered?: (succeeded: boolean) => void,
): SettingsTests {
  const { t } = useTranslation("evidence-connectors");
  const { workspaceId, memberId } = scope;
  const access: WorkspaceAccess = { workspaceId, memberId, role: "operator" };
  const queryClient = useQueryClient();
  const queryKey = githubConnectionKeys.settingsTests(access);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const accessFailure = useRef(onAccessFailure);
  const answered = useRef(onAnswered);
  const pending = useRef(false);
  const toast = useActionToast();

  useLayoutEffect(() => {
    accessFailure.current = onAccessFailure;
    answered.current = onAnswered;
  });

  const query = useQuery({
    queryKey,
    queryFn: ({ signal: querySignal }) => readSettingsTests(scope, withRequestTimeout(AbortSignal.any([signal, querySignal]))),
  });
  const runMutation = useMutation({
    mutationFn: () => runSettingsTests(scope, withRequestTimeout(signal, VERIFICATION_TIMEOUT_MS)),
    onSuccess: (report) => queryClient.setQueryData(keyRef.current, report),
  });

  const failure = query.error;
  useLayoutEffect(() => {
    if (failure && !signal.aborted) accessFailure.current(failure);
  }, [failure, signal]);

  const state: SettingsTestsState = query.data
    ? { kind: "ready", report: query.data }
    : failure instanceof ApiError && failure.status === 404
      ? { kind: "unavailable" }
      : query.isError && !query.isFetching ? { kind: "error" } : { kind: "loading" };

  async function run() {
    if (pending.current || signal.aborted) return;
    pending.current = true;
    try {
      await runMutation.mutateAsync();
      if (signal.aborted) return;
      answered.current?.(true);
    } catch (failure) {
      if (signal.aborted || accessFailure.current(failure)) return;
      const code = apiErrorCode(failure);
      toast.failed((code && runRefusals().get(code)) || t("providers.github.couldNotRunTheTestsTryAgain"));
      answered.current?.(false);
    } finally {
      pending.current = false;
    }
  }

  async function saveDependabotFeed(enabled: boolean) {
    const key = keyRef.current;
    const dependabotFeed = await setDependabotFeed(scope, enabled, withRequestTimeout(signal));
    queryClient.setQueryData<SettingsReport>(key, (report) => report && { ...report, dependabotFeed });
  }

  return {
    state,
    running: runMutation.isPending,
    staleSince: query.data && query.isError ? query.dataUpdatedAt : null,
    reloading: query.isFetching,
    reload: () => void query.refetch(),
    run,
    saveDependabotFeed,
  };
}
