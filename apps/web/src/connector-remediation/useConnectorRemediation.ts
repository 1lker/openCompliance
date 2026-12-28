import { useTranslation } from "react-i18next";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import {
  assignTask, closeTask, connectorRemediationKeys, loadCheckTasks, loadDueDates, sendBackTaskFix, verifyTaskFix,
  type DueDateDefaults, type RemediationTask, type Severity,
} from "./transport";
import { useActionToast } from "../ui/feedback";

export type TaskState =
  | { phase: "loading" }
  | { phase: "ready"; tasks: RemediationTask[] }
  | { phase: "error"; tasks?: RemediationTask[] };

/** Why a write was refused, in the words the drawer shows next to its submit button. */
export type WriteFailure =
  | "conflict" | "changed" | "due_date_fixed" | "severity_fixed" | "invalid_due_date" | "due_reason_required" | "invalid_owner"
  | "failed";

/**
 * What the operator chose in the drawer; a due date other than the default carries a reason. `expectedOwnerMemberId` is
 * the owner they saw, empty for none: the server refuses to take the task from anybody else.
 */
export type Assignment = {
  ownerMemberId: string; expectedOwnerMemberId: string; severity?: Severity; dueOn?: string; dueReason?: string;
};

/** Whether a save only gave an open task another owner: a new task always names its due date. */
export const changesOwnerOnly = (choice: Assignment) => choice.dueOn === undefined;

/** The task that still waits for its fix among those a source opened; null when nothing can be given to another owner. */
export function openTaskOf<T extends Pick<RemediationTask, "status">>(tasks: readonly T[]): T | null {
  return tasks.find((task) => task.status === "open") ?? null;
}

/**
 * The tasks with the check's own first. A task on an earlier failure of the test can be open beside it; one an auditor's
 * disposition opened closes by its own rules, so it keeps its place.
 */
export function ownTaskFirst<T extends Pick<RemediationTask, "checkId" | "sourceKind">>(tasks: readonly T[], checkId: string | undefined): T[] {
  const isOwn = (task: T) => task.checkId === checkId && task.sourceKind !== "review_disposition";
  return [...tasks.filter(isOwn), ...tasks.filter((task) => !isOwn(task))];
}

export function failureOf(error: unknown): WriteFailure {
  if (!(error instanceof ApiError)) return "failed";
  if (error.code === "revision_changed") return "changed";
  if (error.code === "due_date_fixed") return "due_date_fixed";
  if (error.code === "severity_fixed") return "severity_fixed";
  if (error.code === "invalid_due_date") return "invalid_due_date";
  if (error.code === "due_reason_required") return "due_reason_required";
  if (error.code === "invalid_remediation_owner") return "invalid_owner";
  return error.status === 409 ? "conflict" : "failed";
}

/** Why a source gives no default due dates: it takes no task any more, or they could not be read. */
export type DueDatesFailure = "nothing_to_assign" | "failed";

/** The server refuses the due dates of a source that takes no task, such as a failed result a newer one replaced. */
export function dueDatesFailureOf(error: unknown): DueDatesFailure {
  return error instanceof ApiError && error.code === "remediation_not_eligible" ? "nothing_to_assign" : "failed";
}

/** Loads the remediation tasks of a failed connector check's subject and records owner and due date. */
export function useConnectorRemediation({ access, checkId, onAccessChange, enabled = true, showToast = true }: {
  access: WorkspaceAccess;
  checkId: string;
  onAccessChange: (error?: ApiError) => void;
  enabled?: boolean;
  showToast?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const taskKey = useMemo(
    () => connectorRemediationKeys.check(access, checkId),
    [access, checkId],
  );
  const taskKeyRef = useRef(taskKey);
  taskKeyRef.current = taskKey;
  const scopeToken = enabled ? JSON.stringify(taskKey) : "";

  const initialStateForScope = (): TaskState => {
    if (!enabled) return { phase: "loading" };
    const cached = queryClient.getQueryData<RemediationTask[]>(taskKey);
    return cached ? { phase: "ready", tasks: cached } : { phase: "loading" };
  };

  const [activeScope, setActiveScope] = useState(scopeToken);
  const [state, setState] = useState<TaskState>(initialStateForScope);
  /** Whether the check can take a new task now, undefined until the server has said so. */
  const [takesTask, setTakesTask] = useState<boolean>();
  const lifetime = useRef<AbortController | null>(null);
  const assignRequest = useRef<{ key: string; id: string } | null>(null);
  const toast = useActionToast();

  const scopeChanged = activeScope !== scopeToken;
  const effectiveState = scopeChanged ? initialStateForScope() : state;
  if (scopeChanged) {
    setActiveScope(scopeToken);
    setState(effectiveState);
    setTakesTask(undefined);
  }

  const authFailure = useCallback((error: unknown) => {
    if (isAuthError(error)) {
      queryClient.removeQueries({ queryKey: taskKeyRef.current, exact: true });
      onAccessChange(error);
      return true;
    }
    return false;
  }, [onAccessChange, queryClient]);

  const load = useCallback(async () => {
    const controller = new AbortController();
    lifetime.current?.abort();
    lifetime.current = controller;
    const cached = queryClient.getQueryData<RemediationTask[]>(taskKeyRef.current);
    setState((current) => (
      current.phase === "ready"
        ? current
        : cached
          ? { phase: "ready", tasks: cached }
          : { phase: "loading" }
    ));
    try {
      const { tasks, takesTask: takesNew } = await loadCheckTasks(checkId, controller.signal);
      if (!controller.signal.aborted) {
        queryClient.setQueryData<RemediationTask[]>(taskKeyRef.current, tasks);
        setState({ phase: "ready", tasks });
        setTakesTask(takesNew);
      }
    } catch (error) {
      if (controller.signal.aborted || authFailure(error)) return;
      setState((current) => ({ phase: "error", tasks: current.phase === "ready" ? current.tasks : undefined }));
    }
  }, [authFailure, checkId, queryClient]);

  useEffect(() => {
    if (!enabled) {
      lifetime.current?.abort();
      return;
    }
    assignRequest.current = null;
    void load();
    return () => lifetime.current?.abort();
  }, [enabled, load, scopeToken]);

  /** The default due date of each severity for this failed check, or why it gives none. */
  const dueDates = useCallback(async (signal: AbortSignal): Promise<DueDateDefaults | DueDatesFailure> => {
    try {
      return await loadDueDates("connector_check", checkId, signal);
    } catch (error) {
      authFailure(error);
      return dueDatesFailureOf(error);
    }
  }, [authFailure, checkId]);

  const assign = useCallback(async (choice: Assignment): Promise<WriteFailure | null> => {
    const key = JSON.stringify([checkId, choice.ownerMemberId, choice.expectedOwnerMemberId, choice.severity, choice.dueOn, choice.dueReason]);
    if (assignRequest.current?.key !== key) assignRequest.current = { key, id: createRequestId() };
    try {
      const task = await assignTask(access, {
        requestId: assignRequest.current.id, sourceKind: "connector_check", sourceId: checkId, ...choice,
      });
      assignRequest.current = null;
      queryClient.setQueryData<RemediationTask[]>(taskKeyRef.current, (current) => [
        task,
        ...(current ?? []).filter((item) => item.id !== task.id),
      ]);
      setState((current) => {
        const others = current.phase === "loading" ? [] : (current.tasks ?? []).filter((item) => item.id !== task.id);
        return { phase: "ready", tasks: [task, ...others] };
      });
      if (showToast) toast.done(changesOwnerOnly(choice) ? t("security-operations:remediation.ownerChanged") : t("connectors.ownerAssigned"));
      return null;
    } catch (error) {
      if (authFailure(error)) return "failed";
      return failureOf(error);
    }
  }, [access, authFailure, checkId, queryClient, showToast, toast]);

  /** The check's open task as it is now, read for a form whose save was refused; undefined when it cannot be read. */
  const readOpenTask = useCallback(async (): Promise<RemediationTask | null | undefined> => {
    try {
      return openTaskOf(ownTaskFirst((await loadCheckTasks(checkId)).tasks, checkId));
    } catch (error) {
      authFailure(error);
      return undefined;
    }
  }, [authFailure, checkId]);

  const changeOwner = useCallback(async (
    ownerMemberId: string,
    /** The owner on screen, empty for none: the server refuses to take the task from anybody else. */
    expectedOwnerMemberId: string,
    severity: Severity | null | undefined,
    requestId: string,
  ) => {
    const task = await assignTask(access, {
      requestId,
      sourceKind: "connector_check",
      sourceId: checkId,
      ownerMemberId,
      expectedOwnerMemberId,
      ...(severity ? { severity } : {}),
    });
    queryClient.setQueryData<RemediationTask[]>(taskKeyRef.current, (current) => [
      task,
      ...(current ?? []).filter((item) => item.id !== task.id),
    ]);
    setState((current) => {
      const others = current.phase === "loading" ? [] : (current.tasks ?? []).filter((item) => item.id !== task.id);
      return { phase: "ready", tasks: [task, ...others] };
    });
  }, [access, checkId, queryClient]);

  const [verifying, setVerifying] = useState(false);
  const verifyRequest = useRef<AbortController | null>(null);
  // A verification still in flight when the check or the session changes answers nothing here.
  useEffect(() => () => verifyRequest.current?.abort(), [access.workspaceId, access.memberId, checkId]);
  /** Verifies a fixed task's fix. A task that no longer waits for verification, or is gone, is read again. */
  const verify = useCallback(async (shown: RemediationTask) => {
    verifyRequest.current?.abort();
    const controller = new AbortController();
    verifyRequest.current = controller;
    setVerifying(true);
    try {
      const task = await verifyTaskFix(access, shown, controller.signal);
      if (controller.signal.aborted) return;
      queryClient.setQueryData<RemediationTask[]>(taskKeyRef.current, (current) => (
        current ? current.map((item) => (item.id === task.id ? task : item)) : [task]
      ));
      setState((current) => {
        const nextTasks = current.phase === "loading"
          ? [task]
          : (current.tasks ?? []).map((item) => (item.id === task.id ? task : item));
        return { phase: "ready", tasks: nextTasks };
      });
      toast.done(t("connectors.fixVerified"));
    } catch (error) {
      if (controller.signal.aborted || authFailure(error)) return;
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) {
        if (error.code === "revision_changed") toast.failed(t("security-operations:remediation.fixChanged"));
        void load();
      } else toast.failed(t("connectors.couldNotVerifyTheFixTryAgain"));
    } finally {
      if (!controller.signal.aborted) setVerifying(false);
    }
  }, [access, authFailure, load, queryClient, toast]);

  const [sendingBack, setSendingBack] = useState(false);
  const sendBackRequest = useRef<AbortController | null>(null);
  useEffect(() => () => sendBackRequest.current?.abort(), [access.workspaceId, access.memberId, checkId]);
  /**
   * Sends a fixed task's fix back to its assignee with a reason; refreshes on 404/409 so stale actions clear. "outdated"
   * means that the fix was replaced: the caller keeps the typed reason and reads the task again when its dialog closes.
   */
  const sendBack = useCallback(async (
    shown: RemediationTask, reason: string,
  ): Promise<"sent" | "closed" | "outdated" | "failed"> => {
    sendBackRequest.current?.abort();
    const controller = new AbortController();
    sendBackRequest.current = controller;
    setSendingBack(true);
    try {
      const task = await sendBackTaskFix(access, shown, reason, controller.signal);
      if (controller.signal.aborted) return "closed";
      queryClient.setQueryData<RemediationTask[]>(taskKeyRef.current, (current) => (
        current ? current.map((item) => (item.id === task.id ? task : item)) : [task]
      ));
      setState((current) => {
        const nextTasks = current.phase === "loading"
          ? [task]
          : (current.tasks ?? []).map((item) => (item.id === task.id ? task : item));
        return { phase: "ready", tasks: nextTasks };
      });
      toast.done(t("connectors.fixSentBack"));
      return "sent";
    } catch (error) {
      if (controller.signal.aborted || authFailure(error)) return "closed";
      if (error instanceof ApiError && error.code === "revision_changed") return "outdated";
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) {
        void load();
        return "closed";
      }
      return "failed";
    } finally {
      if (!controller.signal.aborted) setSendingBack(false);
    }
  }, [access, authFailure, load, queryClient, toast]);

  const [closing, setClosing] = useState(false);
  const closeRequest = useRef<AbortController | null>(null);
  useEffect(() => () => closeRequest.current?.abort(), [access.workspaceId, access.memberId, checkId]);
  /** Closes a retrospective task by decision with a required note; refreshes on 404/409 so stale actions clear. */
  const closeByDecision = useCallback(async (taskId: string, note: string): Promise<"closed" | "conflict" | "failed"> => {
    closeRequest.current?.abort();
    const controller = new AbortController();
    closeRequest.current = controller;
    setClosing(true);
    try {
      const task = await closeTask(access, taskId, note, controller.signal);
      if (controller.signal.aborted) return "conflict";
      queryClient.setQueryData<RemediationTask[]>(taskKeyRef.current, (current) => (
        current ? current.map((item) => (item.id === task.id ? task : item)) : [task]
      ));
      setState((current) => {
        const nextTasks = current.phase === "loading"
          ? [task]
          : (current.tasks ?? []).map((item) => (item.id === task.id ? task : item));
        return { phase: "ready", tasks: nextTasks };
      });
      toast.done(t("connectors.taskClosedByDecision"));
      return "closed";
    } catch (error) {
      if (controller.signal.aborted || authFailure(error)) return "conflict";
      if (error instanceof ApiError && (error.status === 404 || error.status === 409)) {
        void load();
        return "conflict";
      }
      return "failed";
    } finally {
      if (!controller.signal.aborted) setClosing(false);
    }
  }, [access, authFailure, load, queryClient, toast]);

  return {
    state: effectiveState,
    takesTask: scopeChanged ? undefined : takesTask,
    reload: load,
    assign,
    readOpenTask,
    changeOwner,
    dueDates,
    verify,
    verifying,
    sendBack,
    sendingBack,
    closeByDecision,
    closing,
  };
}

export type ConnectorRemediationController = ReturnType<typeof useConnectorRemediation>;
