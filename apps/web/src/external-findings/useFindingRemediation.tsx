import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import type { Classification } from "../evidence-documents/transport";
import {
  loadFindingRemediationTasks,
  recordRemediationFix,
  sendBackRemediationFix,
  verifyRemediationFix,
  type RemediationTaskRecord,
} from "../remediation/remediationTransport";
import { SendBackFixDialog } from "../remediation/SendBackFixDialog";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { reachesSection } from "../workspace-session/capabilities";
import { AssignFindingRemediationDrawer } from "./AssignFindingRemediationDrawer";
import { findingStatus } from "./helpers";
import { RecordFixDrawer } from "./RecordFixDrawer";
import type { FindingDetails, Report } from "./transport";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";

/** Query keys of external findings' remediation tasks, all scoped to the signed-in session. */
export const findingRemediationKeys = {
  all: (access: WorkspaceAccess) => ["external-findings", ...sessionScopeKey(access), "remediation"] as const,
  tasks: (access: WorkspaceAccess, findingId: string) => [...findingRemediationKeys.all(access), findingId] as const,
};

export type FindingRemediationState =
  | { kind: "off" }
  | { kind: "loading" }
  | { kind: "error" }
  | { kind: "ready"; tasks: RemediationTaskRecord[] };

export interface FindingRemediation {
  state: FindingRemediationState;
  /** The task the finding's remediation is about: the open one, else the newest; null when none was opened. */
  task: RemediationTaskRecord | null | undefined;
  /** The member recorded the fix and another member with program management verifies it. */
  blockedBySod: boolean;
  /** Nobody has a task to fix it: none was opened, or a retest after the verified fix found the problem still open. */
  needsTask: boolean;
  isOpen: boolean;
  isVerified: boolean;
  sentBackAt: string | null;
  canAssign: boolean;
  isResolved: boolean;
  /** The state's one primary step: Assign remediation, Record fix or Verify fix. */
  primary?: ReactNode;
  /** Send back and Replace fix, beside the Remediation region's heading. */
  secondary?: ReactNode;
  /** The Remediation region's "..." menu (Change owner). */
  menu?: ReactNode;
  actionError: string;
  /** True while one of the remediation drawers or dialogs is open, so a peek steps aside. */
  hasOpenOverlay: boolean;
  overlays: ReactNode;
  reload: () => void;
}

export interface UseFindingRemediationOptions {
  access: WorkspaceAccess;
  /** The finding on screen, once its details are loaded; null keeps the remediation unread. */
  details: FindingDetails | null;
  latestReport?: Report;
  onAccessChange: (error?: ApiError) => void;
}

/**
 * One read of an external finding's remediation tasks for its record page and its peek (IAN-421, IAN-422, IAN-839),
 * the state's one primary step, and the drawers that act on the task. Program management verifies or sends back a
 * recorded fix with separation of duties enforced; the assignee records or replaces the fix document.
 */
export function useFindingRemediation({
  access,
  details,
  latestReport,
  onAccessChange,
}: UseFindingRemediationOptions): FindingRemediation {
  const { t } = useTranslation("audit-review");
  const toast = useActionToast();
  const queryClient = useQueryClient();
  const findingId = details?.id ?? null;
  const enabled = findingId !== null && access.role === "operator" && access.workspaceId !== "demo";
  const queryKey = findingRemediationKeys.tasks(access, findingId ?? "");
  const query = useQuery({
    queryKey,
    queryFn: async ({ signal }) => (await loadFindingRemediationTasks(findingId ?? "", withRequestTimeout(signal))) ?? [],
    enabled,
  });

  const [assignOpen, setAssignOpen] = useState(false);
  const [fixOpen, setFixOpen] = useState(false);
  const [fixBusy, setFixBusy] = useState(false);
  const [fixError, setFixError] = useState("");
  const [verifying, setVerifying] = useState(false);
  /** The task as it was when its send back dialog opened, so the reason is given on the fix that was read. */
  const [sendBackTask, setSendBackTask] = useState<RemediationTaskRecord | null>(null);
  const [fixOutdated, setFixOutdated] = useState(false);
  const [sendBackBusy, setSendBackBusy] = useState(false);
  const [sendBackError, setSendBackError] = useState("");
  const [actionError, setActionError] = useState("");
  const mountedControllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    mountedControllerRef.current = controller;
    setAssignOpen(false);
    setFixOpen(false);
    setFixBusy(false);
    setFixError("");
    setVerifying(false);
    setSendBackTask(null);
    setFixOutdated(false);
    setSendBackBusy(false);
    setSendBackError("");
    setActionError("");
    return () => controller.abort();
  }, [findingId]);

  const reload = useCallback(() => {
    if (!findingId) return;
    void queryClient.invalidateQueries({ queryKey: findingRemediationKeys.tasks(access, findingId), exact: true });
  }, [access, findingId, queryClient]);

  const updateTask = useCallback((updated: RemediationTaskRecord) => {
    if (!findingId) return;
    queryClient.setQueryData<RemediationTaskRecord[]>(findingRemediationKeys.tasks(access, findingId), (current) => {
      if (!current) return [updated];
      return current.some((item) => item.id === updated.id)
        ? current.map((item) => (item.id === updated.id ? updated : item))
        : [updated, ...current];
    });
  }, [access, findingId, queryClient]);

  const state: FindingRemediationState = !enabled
    ? { kind: "off" }
    : query.data
      ? { kind: "ready", tasks: query.data }
      : query.isError
        ? { kind: "error" }
        : { kind: "loading" };
  const tasks = state.kind === "ready" ? state.tasks : undefined;
  const task = tasks ? tasks.find((item) => item.status !== "verified") ?? tasks[0] ?? null : undefined;
  const status = details ? findingStatus(details, latestReport ? [latestReport] : details.reports) : undefined;
  const isConfirmed = status !== undefined && status !== "awaiting_report";
  const isResolved = status === "resolved";

  const manages = access.role === "operator" && reachesSection(access, "verifyRemediation");
  const canAssign = access.role === "operator" && reachesSection(access, "assignRemediation");
  const isAssignee = task != null && task.owner?.id === access.memberId;
  const isFixer = task?.fixedBy?.id === access.memberId;
  const isOpen = task?.status === "open";
  const isFixed = task?.status === "fixed";
  const isVerified = task?.status === "verified";
  // A fix sent back reopens the task; the reason stays in its history.
  const lastEvent = task ? task.history[task.history.length - 1] : undefined;
  const sentBackAt = lastEvent?.kind === "returned" ? lastEvent.recordedAt : null;

  // Separation of duties: the member who recorded the fix cannot verify it while another member manages the program.
  const canVerify = Boolean(task && isFixed && manages && (!isFixer || task.fixerMayVerify));
  const blockedBySod = Boolean(task && isFixed && manages && isFixer && !task.fixerMayVerify);
  const canSendBack = Boolean(task && isFixed && manages);
  const canRecordFix = Boolean(task && (isOpen || isFixed) && isAssignee);
  // A retest recorded after the verified fix that finds the problem still open needs a new task; an inconclusive one
  // does not. Reports come newest first, so the first that says either way is the one that counts.
  const lastConclusive = [...(latestReport ? [latestReport] : []), ...(details?.reports ?? [])]
    .find((report) => report.outcome !== "inconclusive");
  const failedRetest = Boolean(isVerified && task?.verifiedAt && lastConclusive?.outcome === "still_open"
    && Date.parse(lastConclusive.recordedAt) > Date.parse(task.verifiedAt));
  const needsTask = !task || failedRetest;
  const canOpenOrReassign = Boolean(canAssign && (needsTask ? !isResolved : isOpen));
  const canAssignButton = Boolean(canOpenOrReassign && (needsTask || task?.unowned));
  const canChangeOwner = Boolean(canOpenOrReassign && !needsTask && !task?.unowned);

  const handleAssigned = useCallback((saved: RemediationTaskRecord, ownerChanged: boolean) => {
    updateTask(saved);
    toast.done(ownerChanged ? auditText("ownerChanged") : auditText("remediationAssignedToast"));
  }, [toast, updateTask]);

  async function handleVerify() {
    const mountedSignal = mountedControllerRef.current?.signal;
    if (!task || verifying || !mountedSignal || mountedSignal.aborted) return;
    setVerifying(true);
    setActionError("");
    try {
      const updated = await verifyRemediationFix(access, task, withRequestTimeout(mountedSignal));
      if (mountedSignal.aborted) return;
      updateTask(updated);
      toast.done(t("fixVerified"));
    } catch (failure) {
      if (mountedSignal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        setActionError(failure.code === "remediation_self_verification"
          ? t("anotherVerifierRequired")
          : t("theRemediationTaskChangedRefreshedTheCurrentState"));
        reload();
        return;
      }
      setActionError(t("couldNotVerifyTheFixTryAgain"));
    } finally {
      if (!mountedSignal.aborted) setVerifying(false);
    }
  }

  async function handleSendBack(reason: string) {
    const mountedSignal = mountedControllerRef.current?.signal;
    if (!sendBackTask || sendBackBusy || !mountedSignal || mountedSignal.aborted) return;
    setSendBackBusy(true);
    setSendBackError("");
    try {
      const updated = await sendBackRemediationFix(access, sendBackTask, reason, withRequestTimeout(mountedSignal));
      if (mountedSignal.aborted) return;
      setSendBackTask(null);
      updateTask(updated);
      toast.done(t("fixSentBackToTheAssignee"));
    } catch (failure) {
      if (mountedSignal.aborted) return;
      if (isAuthError(failure)) {
        // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
        refuseUnlessDeferred(onAccessChange, failure, () => setSendBackTask(null));
        return;
      }
      if (failure instanceof ApiError && failure.code === "revision_changed") {
        // The typed reason stays in the open dialog; closing it reads the newer fix.
        setFixOutdated(true);
        setSendBackError(t("shell-home:savedChanges.decideAgain"));
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        setSendBackTask(null);
        setSendBackError("");
        setActionError(t("theRemediationTaskChangedAndCanNoLonger"));
        reload();
        return;
      }
      setSendBackError(t("couldNotSendTheFixBackTryAgain"));
    } finally {
      if (!mountedSignal.aborted) setSendBackBusy(false);
    }
  }

  async function handleRecordFix(input: {
    file: File;
    title: string;
    classification: Classification;
    requestId: string;
  }) {
    const mountedSignal = mountedControllerRef.current?.signal;
    if (!task || fixBusy || !mountedSignal || mountedSignal.aborted) return;
    setFixBusy(true);
    setFixError("");
    try {
      const updated = await recordRemediationFix(access, task.id, input, mountedSignal);
      if (mountedSignal.aborted) return;
      setFixOpen(false);
      updateTask(updated);
      toast.done(isFixed ? t("fixDocumentReplacedWaitingForVerification") : t("fixRecordedWaitingForVerification"));
    } catch (failure) {
      if (mountedSignal.aborted) return;
      if (isAuthError(failure)) {
        // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
        refuseUnlessDeferred(onAccessChange, failure, () => setFixOpen(false));
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        setFixOpen(false);
        setFixError("");
        setActionError(t("thisTaskNoLongerAcceptsAFixDocument"));
        reload();
        return;
      }
      setFixError(t("couldNotRecordTheFixTryAgain"));
    } finally {
      if (!mountedSignal.aborted) setFixBusy(false);
    }
  }

  const ready = tasks !== undefined;
  const openFix = () => {
    setFixError("");
    setFixOpen(true);
  };
  // One primary step: verify the recorded fix, record the fix, or assign the task.
  const primary = !ready ? undefined : canVerify ? (
    <Button
      label={t("verifyFix")}
      variant="primary"
      isLoading={verifying}
      isDisabled={verifying}
      onClick={() => void handleVerify()}
    />
  ) : canRecordFix && !isFixed ? (
    <Button label={t("recordFix")} variant="primary" onClick={openFix} />
  ) : canAssignButton ? (
    <Button
      label={task && !needsTask ? t("assignOwner") : t("assignRemediation")}
      variant="primary"
      onClick={() => setAssignOpen(true)}
    />
  ) : undefined;

  const secondary = ready && (canSendBack || (canRecordFix && isFixed)) ? (
    <>
      {canSendBack && (
        <Button
          label={t("sendBack")}
          variant="secondary"
          isDisabled={verifying}
          onClick={() => {
            setSendBackError("");
            setSendBackTask(task ?? null);
          }}
        />
      )}
      {canRecordFix && isFixed && (
        <Button label={t("replaceFix")} variant="secondary" isDisabled={verifying} onClick={openFix} />
      )}
    </>
  ) : undefined;

  const menu = ready && canChangeOwner ? (
    <MoreMenu
      label={t("moreActionsForRemediation")}
      alignment="end"
      items={[{ id: "change-owner", label: t("changeOwner"), onClick: () => setAssignOpen(true) }]}
    />
  ) : undefined;

  const overlays = details && enabled ? (
    <>
      <OverlayPresence value={canAssign && assignOpen ? { task: isOpen ? task ?? null : null } : null}>
        {(active) => (
          <AssignFindingRemediationDrawer
            access={access}
            findingId={details.id}
            findingTitle={details.title}
            remediationOwner={details.remediationOwner ?? null}
            isConfirmed={isConfirmed}
            task={active.task}
            onClose={() => setAssignOpen(false)}
            onAssigned={handleAssigned}
            onOutdated={reload}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canRecordFix && fixOpen ? (isFixed ? "replace" : "record") : null}>
        {(mode) => (
          <RecordFixDrawer
            isOpen
            isReplacing={mode === "replace"}
            fileLimits={details.reportFileLimits ?? null}
            busy={fixBusy}
            error={fixError}
            onSubmit={(input) => void handleRecordFix(input)}
            onClose={() => setFixOpen(false)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canSendBack && sendBackTask ? sendBackTask.title : null}>
        {(activeTitle) => (
          <SendBackFixDialog
            isOpen
            taskTitle={activeTitle || undefined}
            busy={sendBackBusy}
            error={sendBackError}
            onSubmit={(reason) => void handleSendBack(reason)}
            onClose={() => {
              setSendBackTask(null);
              if (fixOutdated) {
                setFixOutdated(false);
                reload();
              }
            }}
          />
        )}
      </OverlayPresence>
    </>
  ) : null;

  return {
    state,
    task,
    blockedBySod,
    needsTask,
    isOpen,
    isVerified,
    sentBackAt,
    canAssign,
    isResolved,
    primary,
    secondary,
    menu,
    actionError,
    hasOpenOverlay: enabled && ((canAssign && assignOpen) || (canRecordFix && fixOpen) || (canSendBack && sendBackTask !== null)),
    overlays,
    reload,
  };
}
