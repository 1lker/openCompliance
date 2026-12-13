import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { SEVERITY_LABEL } from "../connector-remediation/AssignTaskDrawer";
import type { Classification, DocumentLimits } from "../evidence-documents/transport";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { RemediationHistoryList } from "../remediation/RemediationHistoryList";
import {
  loadFindingRemediationTasks,
  recordRemediationFix,
  sendBackRemediationFix,
  verifyRemediationFix,
  type RemediationTaskRecord,
} from "../remediation/remediationTransport";
import { SendBackFixDialog } from "../remediation/SendBackFixDialog";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, PageFailure, Region, TightStack } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, type PersonRecord } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { reachesSection } from "../workspace-session/capabilities";
import { AssignFindingRemediationDrawer } from "./AssignFindingRemediationDrawer";
import { RecordFixDrawer } from "./RecordFixDrawer";

type LoadState =
  | { kind: "loading" }
  | { kind: "error" }
  | { kind: "ready"; tasks: RemediationTaskRecord[] };

export interface FindingRemediationSectionProps {
  findingId: string;
  findingTitle: string;
  /** The remediation owner the finding names, filled in when a task is assigned. */
  remediationOwner: PersonRecord | null;
  /** Whether a report has confirmed the finding. */
  isConfirmed: boolean;
  isResolved: boolean;
  /** The workspace's document limits, or null when private storage is not set up. */
  fileLimits: DocumentLimits | null;
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}

/**
 * External finding remediation section (IAN-421 & IAN-422): shows task facts and history, lets
 * assignees record or replace a fix document, and lets program management verify or send back a
 * recorded fix with separation of duties enforced.
 */
export function FindingRemediationSection({
  findingId,
  findingTitle,
  remediationOwner,
  isConfirmed,
  isResolved,
  fileLimits,
  access,
  onAccessChange,
}: FindingRemediationSectionProps) {
  const toast = useActionToast();
  const [state, setState] = useState<LoadState>({ kind: "loading" });
  const [assignOpen, setAssignOpen] = useState(false);
  const [fixOpen, setFixOpen] = useState(false);
  const [fixBusy, setFixBusy] = useState(false);
  const [fixError, setFixError] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [sendBackOpen, setSendBackOpen] = useState(false);
  const [sendBackBusy, setSendBackBusy] = useState(false);
  const [sendBackError, setSendBackError] = useState("");
  const [actionError, setActionError] = useState("");

  const loadControllerRef = useRef<AbortController | null>(null);
  const mountedControllerRef = useRef<AbortController | null>(null);

  const load = useCallback((options?: { reset?: boolean; preserveActionError?: boolean }) => {
    loadControllerRef.current?.abort();
    const controller = new AbortController();
    loadControllerRef.current = controller;
    setState((current) => (!options?.reset && current.kind === "ready" ? current : { kind: "loading" }));
    if (!options?.preserveActionError) {
      setActionError("");
    }
    void loadFindingRemediationTasks(findingId, withRequestTimeout(controller.signal)).then(
      (tasks) => {
        if (controller.signal.aborted) return;
        setState({ kind: "ready", tasks: tasks ?? [] });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAccessChange(failure);
          return;
        }
        setState({ kind: "error" });
      },
    );
  }, [findingId, onAccessChange]);

  useEffect(() => {
    const controller = new AbortController();
    mountedControllerRef.current = controller;
    setAssignOpen(false);
    setFixOpen(false);
    setFixBusy(false);
    setFixError("");
    setVerifying(false);
    setSendBackOpen(false);
    setSendBackBusy(false);
    setSendBackError("");
    load({ reset: true });
    return () => {
      controller.abort();
      loadControllerRef.current?.abort();
    };
  }, [findingId, load]);

  const tasks = state.kind === "ready" ? state.tasks : undefined;
  const task = tasks ? tasks.find((item) => item.status !== "verified") ?? tasks[0] ?? null : undefined;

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
  const canOpenOrReassign = Boolean(canAssign && (!task ? !isResolved : isOpen));
  const canAssignButton = Boolean(canOpenOrReassign && (!task || task.unowned));
  const canChangeOwner = Boolean(canOpenOrReassign && task && !task.unowned);

  const updateTask = useCallback((updated: RemediationTaskRecord) => {
    setState((current) => {
      if (current.kind !== "ready") return { kind: "ready", tasks: [updated] };
      const exists = current.tasks.some((item) => item.id === updated.id);
      return {
        kind: "ready",
        tasks: exists
          ? current.tasks.map((item) => (item.id === updated.id ? updated : item))
          : [updated, ...current.tasks],
      };
    });
  }, []);

  const handleAssigned = useCallback((saved: RemediationTaskRecord) => {
    updateTask(saved);
    toast.done(task ? "Owner changed." : "Remediation assigned.");
  }, [task, toast, updateTask]);

  async function handleVerify() {
    const mountedSignal = mountedControllerRef.current?.signal;
    if (!task || verifying || !mountedSignal || mountedSignal.aborted) return;
    setVerifying(true);
    setActionError("");
    try {
      const updated = await verifyRemediationFix(
        access,
        task.id,
        withRequestTimeout(mountedSignal),
      );
      if (mountedSignal.aborted) return;
      updateTask(updated);
      toast.done("Fix verified.");
    } catch (failure) {
      if (mountedSignal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        if (failure.code === "remediation_self_verification") {
          setActionError("You recorded this fix, so another member with program management must verify it.");
        } else {
          setActionError("The remediation task changed. Refreshed the current state.");
        }
        load({ preserveActionError: true });
        return;
      }
      setActionError("Could not verify the fix. Try again.");
    } finally {
      if (!mountedSignal.aborted) {
        setVerifying(false);
      }
    }
  }

  async function handleSendBack(reason: string) {
    const mountedSignal = mountedControllerRef.current?.signal;
    if (!task || sendBackBusy || !mountedSignal || mountedSignal.aborted) return;
    setSendBackBusy(true);
    setSendBackError("");
    try {
      const updated = await sendBackRemediationFix(
        access,
        task.id,
        reason,
        withRequestTimeout(mountedSignal),
      );
      if (mountedSignal.aborted) return;
      setSendBackOpen(false);
      updateTask(updated);
      toast.done("Fix sent back to the assignee.");
    } catch (failure) {
      if (mountedSignal.aborted) return;
      if (isAuthError(failure)) {
        setSendBackOpen(false);
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        setSendBackOpen(false);
        setSendBackError("");
        setActionError("The remediation task changed and can no longer be sent back. Refreshed the current state.");
        load({ preserveActionError: true });
        return;
      }
      setSendBackError("Could not send the fix back. Try again.");
    } finally {
      if (!mountedSignal.aborted) {
        setSendBackBusy(false);
      }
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
      toast.done(isFixed ? "Fix document replaced. Waiting for verification." : "Fix recorded. Waiting for verification.");
    } catch (failure) {
      if (mountedSignal.aborted) return;
      if (isAuthError(failure)) {
        setFixOpen(false);
        onAccessChange(failure);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        setFixOpen(false);
        setFixError("");
        setActionError("This task no longer accepts a fix document. Refreshed the current state.");
        load({ preserveActionError: true });
        return;
      }
      setFixError("Could not record the fix. Try again.");
    } finally {
      if (!mountedSignal.aborted) {
        setFixBusy(false);
      }
    }
  }

  // One primary step: assign the task, record its fix, or verify the recorded fix. Send back and Replace fix stay
  // visible beside it as secondary choices.
  const hasActionButtons = tasks !== undefined && (canVerify || canSendBack || canRecordFix || canAssignButton);
  const sectionActions = hasActionButtons ? (
    <>
      {canSendBack && (
        <Button
          label="Send back"
          variant="secondary"
          isDisabled={verifying}
          onClick={() => {
            setSendBackError("");
            setSendBackOpen(true);
          }}
        />
      )}
      {canRecordFix && (
        <Button
          label={isFixed ? "Replace fix" : "Record fix"}
          variant={isFixed ? "secondary" : "primary"}
          isDisabled={verifying}
          onClick={() => {
            setFixError("");
            setFixOpen(true);
          }}
        />
      )}
      {canVerify && (
        <Button
          label="Verify fix"
          variant="primary"
          isLoading={verifying}
          isDisabled={verifying}
          onClick={() => void handleVerify()}
        />
      )}
      {canAssignButton && (
        <Button
          label={task ? "Assign owner" : "Assign remediation"}
          variant="primary"
          onClick={() => setAssignOpen(true)}
        />
      )}
    </>
  ) : undefined;

  const sectionMenu = tasks !== undefined && canChangeOwner ? (
    <MoreMenu
      label="More actions for remediation"
      alignment="end"
      items={[
        { id: "change-owner", label: "Change owner", onClick: () => setAssignOpen(true) },
      ]}
    />
  ) : undefined;

  return (
    <ContentStack>
      <Region
        title="Remediation"
        actions={sectionActions}
        menu={sectionMenu}
      >
        {actionError && <Banner status="error" role="alert" title={actionError} />}

        {state.kind === "loading" && (
          <RegionSkeleton label="Loading remediation" rows={2} />
        )}

        {state.kind === "error" && (
          <PageFailure
            kind="load"
            title="Could not load remediation task"
            description="The remediation task could not be retrieved. Try again."
            onRetry={() => load()}
          />
        )}

        {state.kind === "ready" && task === null && (
          <EmptyState
            isCompact
            title="No remediation task yet"
            description={canAssign && !isResolved
              ? "Assign a remediation task to track the fix document and verification."
              : "No remediation task has been opened for this finding."}
            headingLevel={3}
          />
        )}

        {task && (
          <ContentStack>
            {blockedBySod && (
              <Text color="secondary">
                You recorded this fix, so another member with program management verifies it.
              </Text>
            )}

            <Facts placement="page">
              <MetadataListItem label="Status">
                {isOpen && sentBackAt ? (
                  <TightStack>
                    <RemediationStatusText status={task.status} />
                    <Text type="supporting" color="secondary">Fix sent back <DateText value={sentBackAt} /></Text>
                  </TightStack>
                ) : (
                  <RemediationStatusText status={task.status} />
                )}
              </MetadataListItem>
              {isOpen && (
                <MetadataListItem label="Owner">
                  <TightStack>
                    <Person person={task.owner} operator={!task.unowned} />
                    {task.unowned && task.owner && <LifecycleText kind="remediation" state="needs_owner" />}
                  </TightStack>
                </MetadataListItem>
              )}
              {!isOpen && task.fixedAt && (
                <MetadataListItem label="Fixed by">
                  <TaskActor person={task.fixedBy} at={task.fixedAt} />
                </MetadataListItem>
              )}
              {task.fixDocument && (
                <MetadataListItem label="Fix document">
                  <FixDocumentFact document={task.fixDocument} access={access} />
                </MetadataListItem>
              )}
              {!isVerified && (
                <MetadataListItem label="Due">
                  <TightStack>
                    <DueText date={task.dueOn} state={task.overdue ? "overdue" : "none"} />
                    {task.dueReason && task.defaultDueOn && (
                      <Text type="supporting" color="secondary">
                        Default <DateText value={task.defaultDueOn} />. {task.dueReason}
                      </Text>
                    )}
                  </TightStack>
                </MetadataListItem>
              )}
              {isOpen && task.severity && (
                <MetadataListItem label="Severity">
                  <Text>{SEVERITY_LABEL[task.severity]}</Text>
                </MetadataListItem>
              )}
              {isVerified && (
                <MetadataListItem label="Verified by">
                  <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />
                </MetadataListItem>
              )}
            </Facts>

            {task.history.length > 0 && (
              <>
                <Divider />
                <Region title="Task history" headingId="finding-remediation-history-heading" level={3}>
                  <RemediationHistoryList
                    history={task.history}
                    access={access}
                    ariaLabelledBy="finding-remediation-history-heading"
                    showDueReason
                    assignedLabel="Remediation assigned"
                  />
                </Region>
              </>
            )}
          </ContentStack>
        )}
      </Region>

      <OverlayPresence value={canAssign && assignOpen ? { task: isOpen ? task ?? null : null } : null}>
        {(active) => (
          <AssignFindingRemediationDrawer
            access={access}
            findingId={findingId}
            findingTitle={findingTitle}
            remediationOwner={remediationOwner}
            isConfirmed={isConfirmed}
            task={active.task}
            onClose={() => setAssignOpen(false)}
            onAssigned={handleAssigned}
            onAccessChange={onAccessChange}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canRecordFix && fixOpen ? (isFixed ? "replace" : "record") : null}>
        {(mode) => (
          <RecordFixDrawer
            isOpen
            isReplacing={mode === "replace"}
            fileLimits={fileLimits}
            busy={fixBusy}
            error={fixError}
            onSubmit={(input) => void handleRecordFix(input)}
            onClose={() => setFixOpen(false)}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={canSendBack && sendBackOpen ? (task?.title ?? "") : null}>
        {(activeTitle) => (
          <SendBackFixDialog
            isOpen
            taskTitle={activeTitle || undefined}
            busy={sendBackBusy}
            error={sendBackError}
            onSubmit={(reason) => void handleSendBack(reason)}
            onClose={() => setSendBackOpen(false)}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}
