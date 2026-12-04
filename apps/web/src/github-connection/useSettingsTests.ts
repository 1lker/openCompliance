import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError } from "../api";
import { ControlApiError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { useActionToast } from "../ui/feedback";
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

/**
 * The latest settings test results. Access refusals go to the page; a missing connection leaves the section
 * unavailable; any other failure keeps the last results and says so.
 */
export function useSettingsTests(
  scope: RepositoryScope,
  signal: AbortSignal,
  onAccessFailure: (failure: unknown) => boolean,
): SettingsTests {
  const [state, setState] = useState<SettingsTestsState>({ kind: "loading" });
  const [running, setRunning] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const pending = useRef(false);
  const accessFailure = useRef(onAccessFailure);
  const toast = useActionToast();
  const { workspaceId, memberId } = scope;

  useLayoutEffect(() => {
    accessFailure.current = onAccessFailure;
  });

  useEffect(() => {
    const controller = new AbortController();
    const requestSignal = AbortSignal.any([signal, controller.signal]);
    setState((current) => (current.kind === "ready" ? current : { kind: "loading" }));
    readSettingsTests({ workspaceId, memberId }, bounded(requestSignal)).then(
      (report) => {
        if (!requestSignal.aborted) setState({ kind: "ready", report });
      },
      (failure: unknown) => {
        if (requestSignal.aborted || accessFailure.current(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) setState({ kind: "unavailable" });
        else setState((current) => (current.kind === "ready" ? current : { kind: "error" }));
      },
    );
    return () => controller.abort();
  }, [attempt, memberId, signal, workspaceId]);

  async function run() {
    if (pending.current || signal.aborted) return;
    pending.current = true;
    setRunning(true);
    try {
      const report = await runSettingsTests(
        { workspaceId, memberId },
        AbortSignal.any([signal, AbortSignal.timeout(VERIFICATION_TIMEOUT_MS)]),
      );
      if (signal.aborted) return;
      setState({ kind: "ready", report });
      toast.done("Tests ran.");
    } catch (failure) {
      if (signal.aborted || accessFailure.current(failure)) return;
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      toast.failed((code && runRefusals.get(code)) || "Could not run the tests. Try again.");
    } finally {
      pending.current = false;
      setRunning(false);
    }
  }

  return { state, running, reload: () => setAttempt((value) => value + 1), run };
}
