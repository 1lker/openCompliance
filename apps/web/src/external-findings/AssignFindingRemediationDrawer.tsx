import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import { useCallback, useEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import AssignTaskDrawer, { type AssignableTask, type AssignCopy } from "../connector-remediation/AssignTaskDrawer";
import { changesOwnerOnly, dueDatesFailureOf, failureOf, openTaskOf, type Assignment, type WriteFailure } from "../connector-remediation/useConnectorRemediation";
import {
  assignFindingRemediation,
  loadFindingDueDates,
  loadFindingRemediationTasks,
  type RemediationTaskRecord,
} from "../remediation/remediationTransport";
import { isAuthError, type ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import type { PersonRecord } from "../ui/Person";

/**
 * Where a finding's default due date counts from: its original report's assessment date, or the day the finding
 * was recorded while no report confirms it yet (the server's own rule).
 */
function severityDescription(isConfirmed: boolean): string {
  return isConfirmed
    ? auditText("dueFromAssessment")
    : auditText("dueFromRecord");
}

/**
 * The Assign remediation drawer of an external finding, from its record or from a work queue: it names the finding,
 * starts with the finding's remediation owner as the task's owner, and opens (or reassigns) the remediation task.
 */
export function AssignFindingRemediationDrawer({
  access,
  findingId,
  findingTitle,
  remediationOwner,
  isConfirmed,
  task,
  onClose,
  onAssigned,
  onOutdated,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  findingId: string;
  findingTitle: string;
  /** The remediation owner the finding names; filled in as a new task's owner. */
  remediationOwner: PersonRecord | null;
  /** Whether a report has confirmed the finding, which decides where the default due date counts from. */
  isConfirmed: boolean;
  /** The open task whose owner changes, or null to open one. */
  task: AssignableTask | null;
  onClose: () => void;
  /** `ownerChanged` when the save only gave an open task another owner. */
  onAssigned: (saved: RemediationTaskRecord, ownerChanged: boolean) => void;
  /** Closed after a refused save, so the page that opened it shows an older task. */
  onOutdated?: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("audit-review");
  const requestRef = useRef<{ key: string; id: string } | null>(null);
  const mountedRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    mountedRef.current = controller;
    return () => controller.abort();
  }, []);

  const loadDueDates = useCallback(async (signal: AbortSignal) => {
    try {
      return await loadFindingDueDates(findingId, signal);
    } catch (failure) {
      if (isAuthError(failure)) onAccessChange(failure);
      return dueDatesFailureOf(failure);
    }
  }, [findingId, onAccessChange]);

  const assign = useCallback(async (choice: Assignment): Promise<WriteFailure | null> => {
    const signal = mountedRef.current?.signal;
    if (!signal || signal.aborted) return "failed";
    const key = JSON.stringify([findingId, choice.ownerMemberId, choice.expectedOwnerMemberId, choice.severity, choice.dueOn, choice.dueReason]);
    if (requestRef.current?.key !== key) requestRef.current = { key, id: createRequestId("req") };
    try {
      const saved = await assignFindingRemediation(
        access,
        { requestId: requestRef.current.id, findingId, ...choice },
        withRequestTimeout(signal),
      );
      if (signal.aborted) return null;
      requestRef.current = null;
      onAssigned(saved, changesOwnerOnly(choice));
      return null;
    } catch (failure) {
      if (signal.aborted) return null;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return "failed";
      }
      return failureOf(failure);
    }
  }, [access, findingId, onAccessChange, onAssigned]);

  const readOpenTask = useCallback(async () => {
    try {
      const tasks = await loadFindingRemediationTasks(findingId, withRequestTimeout(mountedRef.current?.signal));
      return tasks ? openTaskOf(tasks) : undefined;
    } catch (failure) {
      if (isAuthError(failure)) onAccessChange(failure);
      return undefined;
    }
  }, [findingId, onAccessChange]);

  const copy: AssignCopy = {
    openTitle: t("assignRemediation"),
    subtitle: findingTitle,
    severityDescription: severityDescription(isConfirmed),
    ownerSees: t("ownerSeesFinding"),
  };

  return (
    <AssignTaskDrawer
      isOpen
      access={access}
      task={task}
      suggestedOwner={remediationOwner}
      onClose={onClose}
      onAssign={assign}
      readOpenTask={readOpenTask}
      onOutdated={onOutdated}
      loadDueDates={loadDueDates}
      onAccessChange={onAccessChange}
      copy={copy}
    />
  );
}
