import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../external-findings/helpers";
import { RemediationApiError } from "../remediation/transport";
import {
  assignTask, loadCheckTasks, loadDueDates, sendBackTaskFix, verifyTaskFix,
  type DueDateDefaults, type RemediationTask, type Severity,
} from "./transport";
import { useActionToast } from "../ui/feedback";

export type TaskState =
  | { phase: "loading" }
  | { phase: "ready"; tasks: RemediationTask[] }
  | { phase: "error"; tasks?: RemediationTask[] };

/** Why a write was refused, in the words the drawer shows next to its submit button. */
export type WriteFailure =
  | "conflict" | "due_date_fixed" | "severity_fixed" | "invalid_due_date" | "due_reason_required" | "invalid_owner"
  | "failed";

/** What the operator chose in the drawer; a due date other than the default carries a reason. */
export type Assignment = { ownerMemberId: string; severity: Severity; dueOn?: string; dueReason?: string };

export function failureOf(error: unknown): WriteFailure {
  if (!(error instanceof RemediationApiError)) return "failed";
  if (error.code === "due_date_fixed") return "due_date_fixed";
  if (error.code === "severity_fixed") return "severity_fixed";
  if (error.code === "invalid_due_date") return "invalid_due_date";
  if (error.code === "due_reason_required") return "due_reason_required";
  if (error.code === "invalid_remediation_owner") return "invalid_owner";
  return error.status === 409 ? "conflict" : "failed";
}

/** Loads the remediation tasks of a failed connector check's subject and records owner and due date. */
export function useConnectorRemediation({ access, checkId, onAccessChange }: {
  access: WorkspaceAccess;
  checkId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [state, setState] = useState<TaskState>({ phase: "loading" });
  const lifetime = useRef<AbortController | null>(null);
  const assignRequest = useRef<{ key: string; id: string } | null>(null);
  const toast = useActionToast();

  const authFailure = useCallback((error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) {
      onAccessChange(error);
      return true;
    }
    return false;
  }, [onAccessChange]);

  const load = useCallback(async () => {
    const controller = new AbortController();
    lifetime.current?.abort();
    lifetime.current = controller;
    setState((current) => (current.phase === "ready" ? current : { phase: "loading" }));
    try {
      const tasks = await loadCheckTasks(checkId, controller.signal);
      if (!controller.signal.aborted) setState({ phase: "ready", tasks });
    } catch (error) {
      if (controller.signal.aborted || authFailure(error)) return;
      setState((current) => ({ phase: "error", tasks: current.phase === "ready" ? current.tasks : undefined }));
    }
  }, [authFailure, checkId]);

  useEffect(() => {
    void load();
    return () => lifetime.current?.abort();
  }, [load]);

  /** The default due date of each severity for this failed check; null when it cannot be read. */
  const dueDates = useCallback(async (signal: AbortSignal): Promise<DueDateDefaults | null> => {
    try {
      return await loadDueDates("connector_check", checkId, signal);
    } catch (error) {
      authFailure(error);
      return null;
    }
  }, [authFailure, checkId]);

  const assign = useCallback(async (choice: Assignment): Promise<WriteFailure | null> => {
    const key = JSON.stringify([checkId, choice.ownerMemberId, choice.severity, choice.dueOn, choice.dueReason]);
    if (assignRequest.current?.key !== key) assignRequest.current = { key, id: createRequestId() };
    try {
      const task = await assignTask(access, {
        requestId: assignRequest.current.id, sourceKind: "connector_check", sourceId: checkId, ...choice,
      });
      assignRequest.current = null;
      setState((current) => {
        const others = current.phase === "loading" ? [] : (current.tasks ?? []).filter((item) => item.id !== task.id);
        return { phase: "ready", tasks: [task, ...others] };
      });
      toast.done("Owner assigned.");
      return null;
    } catch (error) {
      if (authFailure(error)) return "failed";
      return failureOf(error);
    }
  }, [access, authFailure, checkId, toast]);

  const [verifying, setVerifying] = useState(false);
  const verifyRequest = useRef<AbortController | null>(null);
  // A verification still in flight when the check or the session changes answers nothing here.
  useEffect(() => () => verifyRequest.current?.abort(), [access.workspaceId, access.memberId, checkId]);
  /** Verifies a fixed task's fix. A task that no longer waits for verification, or is gone, is read again. */
  const verify = useCallback(async (taskId: string) => {
    verifyRequest.current?.abort();
    const controller = new AbortController();
    verifyRequest.current = controller;
    setVerifying(true);
    try {
      const task = await verifyTaskFix(access, taskId, controller.signal);
      if (controller.signal.aborted) return;
      setState((current) => ({
        phase: "ready",
        tasks: current.phase === "loading" ? [task] : (current.tasks ?? []).map((item) => (item.id === task.id ? task : item)),
      }));
      toast.done("Fix verified. The task is closed.");
    } catch (error) {
      if (controller.signal.aborted || authFailure(error)) return;
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) void load();
      else toast.failed("Could not verify the fix. Try again.");
    } finally {
      if (!controller.signal.aborted) setVerifying(false);
    }
  }, [access, authFailure, load, toast]);

  const [sendingBack, setSendingBack] = useState(false);
  const sendBackRequest = useRef<AbortController | null>(null);
  useEffect(() => () => sendBackRequest.current?.abort(), [access.workspaceId, access.memberId, checkId]);
  /** Sends a fixed task's fix back to its assignee with a reason; refreshes on 404/409 so stale actions clear. */
  const sendBack = useCallback(async (taskId: string, reason: string): Promise<"sent" | "closed" | "failed"> => {
    sendBackRequest.current?.abort();
    const controller = new AbortController();
    sendBackRequest.current = controller;
    setSendingBack(true);
    try {
      const task = await sendBackTaskFix(access, taskId, reason, controller.signal);
      if (controller.signal.aborted) return "closed";
      setState((current) => ({
        phase: "ready",
        tasks: current.phase === "loading" ? [task] : (current.tasks ?? []).map((item) => (item.id === task.id ? task : item)),
      }));
      toast.done("Fix sent back. The task returned to its assignee.");
      return "sent";
    } catch (error) {
      if (controller.signal.aborted || authFailure(error)) return "closed";
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) {
        void load();
        return "closed";
      }
      return "failed";
    } finally {
      if (!controller.signal.aborted) setSendingBack(false);
    }
  }, [access, authFailure, load, toast]);

  return { state, reload: load, assign, dueDates, verify, verifying, sendBack, sendingBack };
}
