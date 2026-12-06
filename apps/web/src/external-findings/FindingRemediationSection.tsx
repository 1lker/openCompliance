import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import AssignTaskDrawer, { SEVERITY_LABEL, type AssignCopy } from "../connector-remediation/AssignTaskDrawer";
import { failureOf, type Assignment, type WriteFailure } from "../connector-remediation/useConnectorRemediation";
import type { Classification } from "../evidence-documents/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { RemediationHistoryList } from "../remediation/RemediationHistoryList";
import {
  assignFindingRemediation,
  loadFindingDueDates,
  loadFindingRemediationTasks,
  recordRemediationFix,
  RemediationApiError,
  sendBackRemediationFix,
  verifyRemediationFix,
  type RemediationTaskRecord,
} from "../remediation/remediationTransport";
import { SendBackFixDialog } from "../remediation/SendBackFixDialog";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { reachesSection } from "../workspace-session/capabilities";
import { createRequestId } from "./helpers";
import { RecordFixDrawer } from "./RecordFixDrawer";

type LoadState =
  | { kind: "loading" }
  | { kind: "error" }
  | { kind: "ready"; tasks: RemediationTaskRecord[] };

const FINDING_ASSIGN_COPY: AssignCopy = {
  openTitle: "Assign remediation",
  subtitle: "The assignee records a fix document, and program management verifies it.",
  severityDescription: "Sets the default due date, counted from the finding's first confirmed report.",
};

export interface FindingRemediationSectionProps {
  findingId: string;
  isResolved: boolean;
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
  isResolved,
  access,
  onAccessChange,
}: FindingRemediationSectionProps) {
  const toast = useActionToast();
  const narrow = useIsNarrow();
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

  const assignRequestRef = useRef<{ key: string; id: string } | null>(null);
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
    void loadFindingRemediationTasks(findingId, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])).then(
      (tasks) => {
        if (controller.signal.aborted) return;
        setState({ kind: "ready", tasks: tasks ?? [] });
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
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
    assignRequestRef.current = null;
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

  const handleDueDates = useCallback(async (signal: AbortSignal) => {
    try {
      return await loadFindingDueDates(findingId, signal);
    } catch (failure) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
      }
      return null;
    }
  }, [findingId, onAccessChange]);

  const handleAssign = useCallback(async (choice: Assignment): Promise<WriteFailure | null> => {
    const mountedSignal = mountedControllerRef.current?.signal;
    if (!mountedSignal || mountedSignal.aborted) return "failed";
    const key = JSON.stringify([findingId, choice.ownerMemberId, choice.severity, choice.dueOn, choice.dueReason]);
    if (assignRequestRef.current?.key !== key) {
      assignRequestRef.current = { key, id: createRequestId() };
    }
    try {
      const saved = await assignFindingRemediation(
        access,
        {
          requestId: assignRequestRef.current.id,
          findingId,
          ...choice,
        },
        AbortSignal.any([mountedSignal, AbortSignal.timeout(10_000)]),
      );
      if (mountedSignal.aborted) return null;
      assignRequestRef.current = null;
      updateTask(saved);
      toast.done(task ? "Owner changed." : "Remediation assigned.");
      return null;
    } catch (failure) {
      if (mountedSignal.aborted) return null;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return "failed";
      }
      return failureOf(failure);
    }
  }, [access, findingId, onAccessChange, task, toast, updateTask]);

  async function handleVerify() {
    const mountedSignal = mountedControllerRef.current?.signal;
    if (!task || verifying || !mountedSignal || mountedSignal.aborted) return;
    setVerifying(true);
    setActionError("");
    try {
      const updated = await verifyRemediationFix(
        access,
        task.id,
        AbortSignal.any([mountedSignal, AbortSignal.timeout(10_000)]),
      );
      if (mountedSignal.aborted) return;
      updateTask(updated);
      toast.done("Fix verified.");
    } catch (failure) {
      if (mountedSignal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAccessChange(failure);
        return;
      }
      if (failure instanceof RemediationApiError && failure.status === 409) {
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
        AbortSignal.any([mountedSignal, AbortSignal.timeout(10_000)]),
      );
      if (mountedSignal.aborted) return;
      setSendBackOpen(false);
      updateTask(updated);
      toast.done("Fix sent back to the assignee.");
    } catch (failure) {
      if (mountedSignal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setSendBackOpen(false);
        onAccessChange(failure);
        return;
      }
      if (failure instanceof RemediationApiError && failure.status === 409) {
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
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setFixOpen(false);
        onAccessChange(failure);
        return;
      }
      if (failure instanceof RemediationApiError && failure.status === 409) {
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

  const actionWidth = narrow ? "100%" : undefined;
  const hasActionButtons = tasks !== undefined && (canVerify || canSendBack || canRecordFix || canAssignButton);
  const sectionActions = hasActionButtons ? (
    <>
      {canVerify && (
        <Button
          label="Verify fix"
          variant="secondary"
          width={actionWidth}
          isLoading={verifying}
          isDisabled={verifying}
          onClick={() => void handleVerify()}
        />
      )}
      {canSendBack && (
        <Button
          label="Send back"
          variant="secondary"
          width={actionWidth}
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
          variant="secondary"
          width={actionWidth}
          isDisabled={verifying}
          onClick={() => {
            setFixError("");
            setFixOpen(true);
          }}
        />
      )}
      {canAssignButton && (
        <Button
          label={task ? "Assign owner" : "Assign remediation"}
          variant="secondary"
          width={actionWidth}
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
    <VStack gap={5}>
      <ActionRegion
        title="Remediation"
        description="The assignee records a fix document, and program management verifies it or sends it back with a reason."
        actions={sectionActions}
        menu={sectionMenu}
      >
        {actionError && <Banner status="error" role="alert" title={actionError} />}

        {state.kind === "loading" && (
          <VStack gap={2} aria-busy="true" aria-label="Loading remediation">
            <Skeleton width="40%" height="var(--spacing-5)" radius={1} />
            <Skeleton width="75%" height="var(--spacing-5)" radius={1} />
          </VStack>
        )}

        {state.kind === "error" && (
          <Banner
            status="error"
            role="alert"
            title="Could not load remediation task"
            description="The remediation task could not be retrieved. Try again."
            endContent={<Button label="Retry" variant="secondary" onClick={() => load()} />}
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
          <VStack gap={4}>
            {blockedBySod && (
              <Text type="supporting" color="secondary">
                You recorded this fix, so another member with program management verifies it.
              </Text>
            )}

            <Panel layout="padded">
              <MetadataList label={{ position: "top" }} orientation="horizontal" columns="multi">
                <MetadataListItem label="Status">
                  <RemediationStatusText status={task.status} />
                </MetadataListItem>
                {isOpen && (
                  <MetadataListItem label="Owner">
                    <VStack gap={1}>
                      <Person person={task.owner} operator={!task.unowned} />
                      {task.unowned && task.owner && <LifecycleText kind="remediation" state="needs_owner" />}
                    </VStack>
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
                    <VStack gap={0.5}>
                      <DueText date={task.dueOn} state={task.overdue ? "overdue" : "none"} />
                      {task.dueReason && task.defaultDueOn && (
                        <Text type="supporting" color="secondary">
                          Default <DateText value={task.defaultDueOn} />. {task.dueReason}
                        </Text>
                      )}
                    </VStack>
                  </MetadataListItem>
                )}
                {isOpen && task.severity && (
                  <MetadataListItem label="Severity">
                    <Text type="body">{SEVERITY_LABEL[task.severity]}</Text>
                  </MetadataListItem>
                )}
                {isVerified && (
                  <MetadataListItem label="Verified by">
                    <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />
                  </MetadataListItem>
                )}
              </MetadataList>
            </Panel>

            {task.history.length > 0 && (
              <Region title="Task history" headingId="finding-remediation-history-heading" level={3}>
                <RemediationHistoryList
                  history={task.history}
                  access={access}
                  ariaLabelledBy="finding-remediation-history-heading"
                  showDueReason
                  assignedLabel="Remediation assigned"
                />
              </Region>
            )}
          </VStack>
        )}
      </ActionRegion>

      {canAssign && (
        <AssignTaskDrawer
          isOpen={assignOpen}
          access={access}
          task={isOpen ? task ?? null : null}
          onClose={() => setAssignOpen(false)}
          onAssign={handleAssign}
          loadDueDates={handleDueDates}
          onAccessChange={onAccessChange}
          copy={FINDING_ASSIGN_COPY}
        />
      )}

      {canRecordFix && (
        <RecordFixDrawer
          isOpen={fixOpen}
          isReplacing={Boolean(isFixed)}
          busy={fixBusy}
          error={fixError}
          onSubmit={(input) => void handleRecordFix(input)}
          onClose={() => setFixOpen(false)}
        />
      )}

      {canSendBack && sendBackOpen && (
        <SendBackFixDialog
          isOpen
          taskTitle={task?.title}
          busy={sendBackBusy}
          error={sendBackError}
          onSubmit={(reason) => void handleSendBack(reason)}
          onClose={() => setSendBackOpen(false)}
        />
      )}
    </VStack>
  );
}
