import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { useActionToast } from "../ui/feedback";
import {
  loadAzureConnection,
  runAzureTests,
  verifyAzureConnection,
  type AzureConnection,
  type AzureVerification,
} from "./transport";

export type AzureViewState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "error" }
  | { kind: "ready"; connection: AzureConnection };

export type AzureVerificationState =
  | { kind: "idle" | "checking" | "error" }
  | { kind: "ready"; result: AzureVerification };

export function useAzureConnection(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [viewState, setViewState] = useState<AzureViewState>({ kind: "loading" });
  const [verification, setVerification] = useState<AzureVerificationState>({ kind: "idle" });
  const [starting, setStarting] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const busy = useRef(false);
  const toast = useActionToast();

  /** A refused scope ends the screen; a sign-in or role change goes back to the workspace. */
  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError)
      && !(failure instanceof ApiError && [401, 403, 404].includes(failure.status))) return false;
    lifetime.current?.abort();
    setViewState({ kind: "unavailable" });
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  const load = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    try {
      const connection = await loadAzureConnection(access, bounded(signal));
      if (!signal.aborted) setViewState({ kind: "ready", connection });
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      setViewState((current) => (current.kind === "ready" ? current : { kind: "error" }));
    }
  }, [access, rejectScope]);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load();
    return () => controller.abort();
  }, [load]);

  const retry = useCallback(() => {
    setViewState({ kind: "loading" });
    void load();
  }, [load]);

  const verify = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy.current) return;
    busy.current = true;
    setVerification({ kind: "checking" });
    try {
      const result = await verifyAzureConnection(access);
      if (signal.aborted) return;
      setVerification({ kind: "ready", result });
      await load();
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      setVerification({ kind: "error" });
    } finally {
      busy.current = false;
    }
  }, [access, load, rejectScope]);

  const runNow = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busy.current) return;
    busy.current = true;
    setStarting(true);
    try {
      await runAzureTests(access);
      if (signal.aborted) return;
      toast.done("Run started. Results appear here when it finishes.");
      await load();
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 409) {
        toast.failed("A run is already in progress or the connector is disconnected.");
        await load();
      } else {
        toast.failed("The run could not start. Try again.");
      }
    } finally {
      busy.current = false;
      setStarting(false);
    }
  }, [access, load, rejectScope, toast]);

  return { viewState, verification, starting, retry, verify, runNow };
}
