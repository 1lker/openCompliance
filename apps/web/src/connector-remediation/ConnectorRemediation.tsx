import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Check, WorkspaceAccess } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { RemediationHistoryList } from "../remediation/RemediationHistoryList";
import { SendBackFixDialog } from "../remediation/SendBackFixDialog";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, Facts, InlineRow, PageFailure, TightStack } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { OwnerField } from "../ui/people/OwnerField";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { reachesSection } from "../workspace-session/capabilities";
import AssignTaskDrawer, { SEVERITY_LABEL } from "./AssignTaskDrawer";
import type { RemediationTask } from "./transport";
import { useConnectorRemediation, type ConnectorRemediationController } from "./useConnectorRemediation";

/** How the task closed: the later complete passing run (linked), or the member who verified the recorded fix. */
function Closure({ task }: { task: RemediationTask }) {
  if (task.closedBy === "run" && task.proofCheckId) {
    return (
      <TightStack>
        <Link href={evidenceHref(task.proofCheckId)} hasUnderline>Later complete run passed</Link>
        {task.proofCheckedAt && <Text type="supporting" color="secondary"><DateText value={task.proofCheckedAt} withTime /></Text>}
      </TightStack>
    );
  }
  if (task.closedBy === "evidence") {
    return <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />;
  }
  return <Text color="secondary">Not available</Text>;
}

/** The sources whose task closes when program management verifies the fix its assignee recorded. */
function closesByFix(task: RemediationTask | null | undefined) {
  return task?.sourceKind === "review_disposition" || task?.sourceKind === "external_finding";
}

/**
 * Remediation of a failed connector check. The task belongs to the check's subject (rule and
 * target), so every failing run of it shows the same task; the server marks it fixed as soon as a
 * later complete run of the subject passes. A task that closes by a fix document (a review
 * disposition's) is fixed once its assignee records the document, and closes when a member with
 * program management verifies the fix here, or reopens when program management sends it back.
 */
export default function ConnectorRemediation({ check, access, controller, onAccessChange }: {
  check: Check;
  access: WorkspaceAccess;
  controller?: ConnectorRemediationController;
  onAccessChange: (error?: ApiError) => void;
}) {
  const internalController = useConnectorRemediation({
    access, checkId: check.id, onAccessChange, enabled: controller === undefined && access.role === "operator",
  });
  const { state, reload, assign, changeOwner, dueDates, verify, verifying, sendBack, sendingBack } = controller ?? internalController;
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [sendBackOpen, setSendBackOpen] = useState(false);
  const [sendBackError, setSendBackError] = useState("");
  const opener = useRef<HTMLButtonElement>(null);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const wasDrawerOpen = useRef(false);

  useEffect(() => {
    setSendBackOpen(false);
    setSendBackError("");
  }, [check.id]);

  useLayoutEffect(() => {
    const hadDrawer = wasDrawerOpen.current;
    wasDrawerOpen.current = drawerOpen;
    if (hadDrawer && !drawerOpen) {
      return focusAfterClosingModals(() => opener.current ?? headingRef.current);
    }
  }, [drawerOpen]);

  const mayAssign = access.role === "operator" && reachesSection(access, "assignRemediation");
  const isClosed = (status: RemediationTask["status"]) =>
    status === "verified" || status === "closed_without_proof";
  const tasks = state.phase === "loading" ? undefined : state.tasks;
  const task = tasks ? tasks.find((item) => !isClosed(item.status)) ?? tasks[0] ?? null : undefined;
  // A fixed task still counts as open: it waits for its fix to be verified, and its owner no longer changes.
  const fixed = task?.status === "fixed";
  const open = task?.status === "open";
  const closed = task != null && isClosed(task.status);
  const byFix = closesByFix(task);
  const mayManageFix = Boolean(fixed && byFix && access.role === "operator" && reachesSection(access, "verifyRemediation"));
  // Another member verifies a fix, unless no one else in the workspace holds program management.
  const mayVerify = Boolean(mayManageFix && task && (task.fixedBy?.id !== access.memberId || task.fixerMayVerify));
  const maySendBack = mayManageFix;
  // A recorded fix stands in for the facts of the failure: who fixed it, with which document, and who verified it.
  const fixFacts = byFix && task?.fixedAt != null;
  // A run that failed after the fix was verified or closed without proof needs a new task.
  const failedAgain = (task?.status === "verified" && task.proofCheckedAt !== null
    && Date.parse(check.checkedAt) > Date.parse(task.proofCheckedAt))
    || (task?.status === "closed_without_proof" && task.verifiedAt !== null
      && task.checkId !== check.id
      && Date.parse(check.checkedAt) > Date.parse(task.verifiedAt));
  const history = open || !failedAgain ? task?.history ?? [] : [];

  function close() {
    setDrawerOpen(false);
  }

  function closeSendBack() {
    if (sendingBack) return;
    setSendBackOpen(false);
    setSendBackError("");
  }

  async function submitSendBack(reason: string) {
    if (!task) return;
    setSendBackError("");
    const result = await sendBack(task.id, reason);
    if (result === "failed") {
      setSendBackError("Could not send the fix back. Try again.");
      return;
    }
    setSendBackOpen(false);
    setSendBackError("");
  }

  const canInlineOwner = Boolean(mayAssign && open);
  const showAssign = Boolean(mayAssign && tasks !== undefined && (task === null || failedAgain));
  const hasActions = showAssign || Boolean((mayVerify || maySendBack) && task);
  const actionControls = (
    <>
      {showAssign && (
        <Button ref={opener} label={open ? "Change owner" : "Assign owner"} variant="secondary"
          onClick={() => setDrawerOpen(true)} />
      )}
      {mayVerify && task && (
        <Button label="Verify fix" variant="secondary"
          isLoading={verifying} isDisabled={verifying || sendingBack} onClick={() => void verify(task.id)} />
      )}
      {maySendBack && task && (
        <Button label="Send back" variant="secondary"
          isDisabled={verifying || sendingBack}
          onClick={() => { setSendBackError(""); setSendBackOpen(true); }} />
      )}
    </>
  );

  if (access.role !== "operator") {
    return (
      <ContentStack as="section" aria-labelledby="connector-remediation-heading">
        <Divider />
        <InlineRow>
          <Heading level={3} id="connector-remediation-heading">Remediation</Heading>
          <Text type="supporting" color="secondary">Read-only</Text>
        </InlineRow>
        <Text as="p" color="secondary">Managed by workspace operators.</Text>
      </ContentStack>
    );
  }

  return (
    <ContentStack as="section" aria-labelledby="connector-remediation-heading">
      <Divider />
      <InlineRow justify="between">
        <Heading level={3} id="connector-remediation-heading" tabIndex={-1} ref={headingRef}>Remediation</Heading>
        {hasActions && (
          <Actions align="end" stretchBelow="narrow">
            {actionControls}
          </Actions>
        )}
      </InlineRow>

      {state.phase === "error" && (
        <PageFailure
          kind="load"
          title="Could not load the remediation task."
          onRetry={() => void reload()}
        />
      )}

      {state.phase === "loading" && (
        <RegionSkeleton label="Loading remediation" rows={2} />
      )}

      {(task === null || failedAgain) && (
        <Text as="p" color="secondary">
          {mayAssign
            ? "No one owns the fix yet. Assign an owner and a due date."
            : "No one owns the fix yet. Operators assign remediation."}
        </Text>
      )}

      {task && !failedAgain && (
        <Facts placement="peek">
          <MetadataListItem label="Status"><RemediationStatusText status={task.status} /></MetadataListItem>
          {!fixFacts && (
            <MetadataListItem label="Owner">
              {canInlineOwner ? (
                <OwnerField
                  access={access}
                  owner={task.unowned ? null : task.owner}
                  canChange
                  onSave={(memberId, requestId) => changeOwner(memberId, task.severity, requestId)}
                  onReload={() => void reload()}
                  onAuthFailure={onAccessChange}
                />
              ) : (
                <Person person={open && task.unowned ? null : task.owner} />
              )}
            </MetadataListItem>
          )}
          {task.severity && (
            <MetadataListItem label="Severity"><Text>{SEVERITY_LABEL[task.severity]}</Text></MetadataListItem>
          )}
          {!closed && (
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
          {!fixFacts && (
            <MetadataListItem label="First failed run"><DateText value={task.failedAt} withTime /></MetadataListItem>
          )}
          {fixFacts && (
            <MetadataListItem label="Fixed by"><TaskActor person={task.fixedBy} at={task.fixedAt} /></MetadataListItem>
          )}
          {fixFacts && task.fixDocument && (
            <MetadataListItem label="Fix document"><FixDocumentFact document={task.fixDocument} access={access} /></MetadataListItem>
          )}
          {task.status === "verified" && <MetadataListItem label="Verified by"><Closure task={task} /></MetadataListItem>}
        </Facts>
      )}

      {history.length > 0 && (
        <ContentStack as="section" aria-labelledby="connector-remediation-history-heading">
          <Text type="label" id="connector-remediation-history-heading">Task history</Text>
          <RemediationHistoryList
            history={history}
            access={access}
            ariaLabelledBy="connector-remediation-history-heading"
            kind="log"
          />
        </ContentStack>
      )}

      {mayAssign && (
        <AssignTaskDrawer
          isOpen={drawerOpen}
          access={access}
          task={open ? task ?? null : null}
          onClose={close}
          onAssign={assign}
          loadDueDates={dueDates}
          onAccessChange={onAccessChange}
        />
      )}

      <OverlayPresence value={sendBackOpen && maySendBack && task ? task : null}>
        {(activeTask) => (
          <SendBackFixDialog
            taskTitle={activeTask.title}
            busy={sendingBack}
            error={sendBackError}
            onSubmit={(reason) => void submitSendBack(reason)}
            onClose={closeSendBack}
          />
        )}
      </OverlayPresence>
    </ContentStack>
  );
}
