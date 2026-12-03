import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../external-findings/helpers";
import { RemediationApiError } from "../remediation/transport";
import { assignTask, loadCheckTask, recordProof, type RemediationTask } from "./transport";

export type TaskState =
  | { phase: "loading" }
  | { phase: "ready"; task: RemediationTask | null }
  | { phase: "error"; task?: RemediationTask | null };

/** Why a write was refused, in the words the drawer shows next to its submit button. */
export type WriteFailure = "conflict" | "due_date_fixed" | "invalid_due_date" | "invalid_owner" | "invalid_proof" | "failed";

function failureOf(error: unknown): WriteFailure {
  if (!(error instanceof RemediationApiError)) return "failed";
  if (error.code === "due_date_fixed") return "due_date_fixed";
  if (error.code === "invalid_due_date") return "invalid_due_date";
  if (error.code === "invalid_remediation_owner") return "invalid_owner";
  if (error.code === "invalid_remediation_proof") return "invalid_proof";
  return error.status === 409 ? "conflict" : "failed";
}

/** Loads the task of one failed connector check and records owner, due date and proof. */
export function useConnectorRemediation({ access, checkId, onAccessChange }: {
  access: WorkspaceAccess;
  checkId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [state, setState] = useState<TaskState>({ phase: "loading" });
  const lifetime = useRef<AbortController | null>(null);
  const assignRequest = useRef<{ key: string; id: string } | null>(null);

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
      const task = await loadCheckTask(checkId, controller.signal);
      if (!controller.signal.aborted) setState({ phase: "ready", task });
    } catch (error) {
      if (controller.signal.aborted || authFailure(error)) return;
      setState((current) => ({ phase: "error", task: current.phase === "ready" ? current.task : undefined }));
    }
  }, [authFailure, checkId]);

  useEffect(() => {
    void load();
    return () => lifetime.current?.abort();
  }, [load]);

  const assign = useCallback(async (ownerMemberId: string, dueOn: string): Promise<WriteFailure | null> => {
    const key = JSON.stringify([checkId, ownerMemberId, dueOn]);
    if (assignRequest.current?.key !== key) assignRequest.current = { key, id: createRequestId() };
    try {
      const task = await assignTask(access, { requestId: assignRequest.current.id, checkId, ownerMemberId, dueOn });
      assignRequest.current = null;
      setState({ phase: "ready", task });
      return null;
    } catch (error) {
      if (authFailure(error)) return "failed";
      return failureOf(error);
    }
  }, [access, authFailure, checkId]);

  const prove = useCallback(async (taskId: string, proofCheckId: string): Promise<WriteFailure | null> => {
    try {
      const task = await recordProof(access, taskId, proofCheckId);
      setState({ phase: "ready", task });
      return null;
    } catch (error) {
      if (authFailure(error)) return "failed";
      return failureOf(error);
    }
  }, [access, authFailure]);

  return { state, reload: load, assign, prove };
}
