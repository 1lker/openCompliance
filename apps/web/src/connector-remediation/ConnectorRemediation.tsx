import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { RemediationHistoryList } from "../remediation/RemediationHistoryList";
import { SendBackFixDialog } from "../remediation/SendBackFixDialog";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { reachesSection } from "../workspace-session/capabilities";
import AssignTaskDrawer, { SEVERITY_LABEL } from "./AssignTaskDrawer";
import type { RemediationTask } from "./transport";
import { useConnectorRemediation } from "./useConnectorRemediation";

/** How the task closed: the later complete passing run (linked), or the member who verified the recorded fix. */
function Closure({ task }: { task: RemediationTask }) {
  if (task.closedBy === "run" && task.proofCheckId) {
    return (
      <VStack gap={0.5}>
        <Link href={evidenceHref(task.proofCheckId)} hasUnderline>Later complete run passed</Link>
        {task.proofCheckedAt && <Text type="supporting" color="secondary"><DateText value={task.proofCheckedAt} withTime /></Text>}
      </VStack>
    );
  }
  if (task.closedBy === "evidence") {
    return <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />;
  }
  return <Text type="body" color="secondary">Not available</Text>;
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
export default function ConnectorRemediation({ check, access, onAccessChange }: {
  check: Check;
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, reload, assign, dueDates, verify, verifying, sendBack, sendingBack } = useConnectorRemediation({
    access, checkId: check.id, onAccessChange,
  });
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [sendBackOpen, setSendBackOpen] = useState(false);
  const [sendBackError, setSendBackError] = useState("");
  const opener = useRef<HTMLButtonElement>(null);
  const narrow = useIsNarrow();

  useEffect(() => {
    setSendBackOpen(false);
    setSendBackError("");
  }, [check.id]);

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
  const assignable = task === null || open || failedAgain;
  const history = open || !failedAgain ? task?.history ?? [] : [];

  function close() {
    setDrawerOpen(false);
    opener.current?.focus();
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

  const showAssign = Boolean(mayAssign && tasks !== undefined && assignable);
  const hasActions = showAssign || Boolean((mayVerify || maySendBack) && task);
  const actionControls = (
    <>
      {showAssign && (
        <Button ref={opener} label={open ? "Change owner" : "Assign owner"} variant="secondary"
          width={narrow ? "100%" : undefined} onClick={() => setDrawerOpen(true)} />
      )}
      {mayVerify && task && (
        <Button label="Verify fix" variant="secondary" width={narrow ? "100%" : undefined}
          isLoading={verifying} isDisabled={verifying || sendingBack} onClick={() => void verify(task.id)} />
      )}
      {maySendBack && task && (
        <Button label="Send back" variant="secondary" width={narrow ? "100%" : undefined}
          isDisabled={verifying || sendingBack}
          onClick={() => { setSendBackError(""); setSendBackOpen(true); }} />
      )}
    </>
  );

  return (
    <VStack as="section" gap={4} aria-labelledby="connector-remediation-heading">
      <Divider />
      {narrow ? (
        <VStack gap={2}>
          <Heading level={3} id="connector-remediation-heading">Remediation</Heading>
          {hasActions && <VStack gap={2}>{actionControls}</VStack>}
        </VStack>
      ) : (
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={3} id="connector-remediation-heading">Remediation</Heading>
          {hasActions && <HStack gap={2} wrap="wrap" vAlign="center">{actionControls}</HStack>}
        </HStack>
      )}
      <Text as="p" type="supporting" color="secondary">
        {byFix
          ? "The failed result stays recorded. The task closes when program management verifies the fix its assignee records."
          : "The failed result stays recorded. The task is fixed when a later complete run of the same check passes."}
      </Text>

      {state.phase === "error" && (
        <Banner status="error" role="alert" title="Could not load the remediation task."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void reload()} />} />
      )}

      {state.phase === "loading" && (
        <VStack gap={2} aria-busy="true" aria-label="Loading remediation">
          <Skeleton width="40%" height={20} />
          <Skeleton width="70%" height={20} />
        </VStack>
      )}

      {(task === null || failedAgain) && (
        <Text as="p" color="secondary">
          {mayAssign
            ? "No one owns the fix yet. Assign an owner and a due date."
            : "No one owns the fix yet. Operators assign remediation."}
        </Text>
      )}

      {task && !failedAgain && (
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <MetadataListItem label="Status"><RemediationStatusText status={task.status} /></MetadataListItem>
          {!fixFacts && (
            <MetadataListItem label="Owner">
              <VStack gap={1}>
                <Person person={task.owner} operator={!task.unowned} />
                {task.unowned && task.owner && open && <LifecycleText kind="remediation" state="needs_owner" />}
              </VStack>
            </MetadataListItem>
          )}
          {task.severity && (
            <MetadataListItem label="Severity"><Text type="body">{SEVERITY_LABEL[task.severity]}</Text></MetadataListItem>
          )}
          {!closed && (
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
        </MetadataList>
      )}

      {history.length > 0 && (
        <VStack as="section" gap={2} aria-labelledby="connector-remediation-history-heading">
          <Heading level={4} id="connector-remediation-history-heading">Task history</Heading>
          <RemediationHistoryList
            history={history}
            access={access}
            ariaLabelledBy="connector-remediation-history-heading"
            density="compact"
          />
        </VStack>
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

      {sendBackOpen && maySendBack && task && (
        <SendBackFixDialog
          taskTitle={task.title}
          busy={sendingBack}
          error={sendBackError}
          onSubmit={(reason) => void submitSendBack(reason)}
          onClose={closeSendBack}
        />
      )}
    </VStack>
  );
}
