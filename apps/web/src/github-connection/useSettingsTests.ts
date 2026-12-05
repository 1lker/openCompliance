import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useLayoutEffect, useRef } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { shouldRetry } from "../data/queryClient";
import { bounded } from "../program-scope/useScopeRecords";
import { useActionToast } from "../ui/feedback";
import { githubConnectionKeys } from "./queries";
import type { RepositoryScope } from "./repositories";
import { readSettingsTests, runSettingsTests, type SettingsReport } from "./testResults";
import { VERIFICATION_TIMEOUT_MS } from "./verification";

export type SettingsTestsState =
  | { kind: "loading" | "error" | "unavailable" }
  | { kind: "ready"; report: SettingsReport };

export interface SettingsTests {
  state: SettingsTestsState;
  running: boolean;
  reload: () => void;
  run: () => Promise<void>;
}

const runRefusals = new Map<string, string>([
  ["connector_disconnected", "GitHub is disconnected. Reconnect it on Connectors to run the tests."],
  ["connector_repository_not_selected", "Select a repository to run the tests."],
]);

/** An access refusal or a missing connection: retrying cannot change the answer. */
function isRefusal(failure: unknown) {
  return failure instanceof ApiError && [401, 403, 404].includes(failure.status);
}

/**
 * The latest settings test results. Access refusals go to the page; a missing connection leaves the section
 * unavailable; any other failure keeps the last results and says so.
 */
export function useSettingsTests(
  scope: RepositoryScope,
  signal: AbortSignal,
  onAccessFailure: (failure: unknown) => boolean,
): SettingsTests {
  const { workspaceId, memberId } = scope;
  const access: WorkspaceAccess = { workspaceId, memberId, role: "operator" };
  const queryClient = useQueryClient();
  const queryKey = githubConnectionKeys.settingsTests(access);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const accessFailure = useRef(onAccessFailure);
  const pending = useRef(false);
  const toast = useActionToast();

  useLayoutEffect(() => {
    accessFailure.current = onAccessFailure;
  });

  const query = useQuery({
    queryKey,
    queryFn: ({ signal: querySignal }) => readSettingsTests(scope, bounded(AbortSignal.any([signal, querySignal]))),
    retry: (failureCount, failure) => !isRefusal(failure) && shouldRetry(failureCount, failure),
  });
  const runMutation = useMutation({
    mutationFn: () => runSettingsTests(scope, AbortSignal.any([signal, AbortSignal.timeout(VERIFICATION_TIMEOUT_MS)])),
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
      toast.done("Tests ran.");
    } catch (failure) {
      if (signal.aborted || accessFailure.current(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      toast.failed((code && runRefusals.get(code)) || "Could not run the tests. Try again.");
    } finally {
      pending.current = false;
    }
  }

  return { state, running: runMutation.isPending, reload: () => void query.refetch(), run };
}
