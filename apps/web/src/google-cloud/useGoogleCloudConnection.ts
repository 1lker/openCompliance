import { useCallback, useEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { useActionToast } from "../ui/feedback";
import { readConnection, runNow, verifyConnection, type GoogleCloudConnection, type GoogleCloudVerification } from "./transport";

export type ConnectionState =
  | { kind: "loading" }
  | { kind: "ready"; connection: GoogleCloudConnection; loadedAt: string; refreshFailed: boolean }
  | { kind: "error" };

export type Action = "idle" | "verifying" | "running";

/** Reads the Google Cloud connection and runs Verify connection and Run now for an operator. */
export function useGoogleCloudConnection(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [state, setState] = useState<ConnectionState>({ kind: "loading" });
  const [action, setAction] = useState<Action>("idle");
  const [verification, setVerification] = useState<GoogleCloudVerification | null>(null);
  const toast = useActionToast();
  const controller = useRef<AbortController | null>(null);

  const load = useCallback(async () => {
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    try {
      const connection = await readConnection(access, current.signal);
      if (current.signal.aborted) return;
      setState({ kind: "ready", connection, loadedAt: new Date().toISOString(), refreshFailed: false });
    } catch (error) {
      if (current.signal.aborted) return;
      if (error instanceof ControlScopeError || (error instanceof ControlApiError && error.status === 401)) {
        onAccessChange();
        return;
      }
      setState((previous) => previous.kind === "ready" ? { ...previous, refreshFailed: true } : { kind: "error" });
    }
  }, [access, onAccessChange]);

  useEffect(() => {
    void load();
    return () => controller.current?.abort();
  }, [load]);

  const verify = useCallback(async () => {
    setAction("verifying");
    try {
      const result = await verifyConnection(access);
      setVerification(result);
      toast.done("Connection verified");
      await load();
    } catch {
      toast.failed("Connection not verified", { retry: () => void verify() });
    } finally {
      setAction("idle");
    }
  }, [access, load, toast]);

  const run = useCallback(async () => {
    setAction("running");
    try {
      await runNow(access);
      toast.done("Run started");
      await load();
    } catch (error) {
      if (error instanceof ControlApiError && error.status === 409) toast.failed("A run is already in progress");
      else toast.failed("Run not started", { retry: () => void run() });
    } finally {
      setAction("idle");
    }
  }, [access, load, toast]);

  return { state, action, verification, refresh: load, verify, run };
}
