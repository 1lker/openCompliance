import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState } from "react";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import { evidenceHref } from "../overview-workflow/workflowState";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { reachesSection } from "../workspace-session/capabilities";
import AssignTaskDrawer, { SEVERITY_LABEL } from "./AssignTaskDrawer";
import type { RemediationHistoryEntry, RemediationTask } from "./transport";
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

function historyAction(entry: RemediationHistoryEntry, first: boolean) {
  if (entry.kind === "fixed") return "recorded the fix";
  if (entry.kind === "verified") return "closed the task";
  return first ? "assigned the task to" : "changed the owner to";
}

function HistoryItem({ entry, first }: { entry: RemediationHistoryEntry; first: boolean }) {
  return (
    <ListItem
      label={
        <HStack gap={2} vAlign="center" wrap="wrap">
          {entry.kind === "verified" && !entry.actor ? (
            <Text type="body">A later complete passing run closed the task</Text>
          ) : (
            <>
              <Person person={entry.actor} emptyLabel="Former member" />
              <Text type="body">{historyAction(entry, first)}</Text>
              {entry.kind === "assigned" && <Person person={entry.owner} />}
            </>
          )}
        </HStack>
      }
      description={<DateText value={entry.recordedAt} withTime />}
    />
  );
}

/**
 * Remediation of a failed connector check. The task belongs to the check's subject (rule and
 * target), so every failing run of it shows the same task; the server marks it fixed as soon as a
 * later complete run of the subject passes. A task that closes by a fix document (a review
 * disposition's) is fixed once its assignee records the document, and closes when a member with
 * program management verifies the fix here.
 */
export default function ConnectorRemediation({ check, access, onAccessChange }: {
  check: Check;
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, reload, assign, dueDates, verify, verifying } = useConnectorRemediation({
    access, checkId: check.id, onAccessChange,
  });
  const [drawerOpen, setDrawerOpen] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const mayAssign = access.role === "operator" && reachesSection(access, "assignRemediation");
  const tasks = state.phase === "loading" ? undefined : state.tasks;
  const task = tasks ? tasks.find((item) => item.status !== "verified") ?? tasks[0] ?? null : undefined;
  // A fixed task still counts as open: it waits for its fix to be verified, and its owner no longer changes.
  const fixed = task?.status === "fixed";
  const open = task?.status === "open";
  // Another member verifies a fix, unless no one else in the workspace holds program management.
  const mayVerify = fixed && access.role === "operator" && reachesSection(access, "verifyRemediation")
    && (task.fixedBy?.id !== access.memberId || task.fixerMayVerify);
  const byFix = closesByFix(task);
  // A recorded fix stands in for the facts of the failure: who fixed it, with which document, and who verified it.
  const fixFacts = byFix && task?.fixedAt != null;
  // A run that failed after the fix was verified needs a new task.
  const failedAgain = task?.status === "verified" && task.proofCheckedAt !== null
    && Date.parse(check.checkedAt) > Date.parse(task.proofCheckedAt);
  const assignable = task === null || open || failedAgain;
  const history = [...(open || !failedAgain ? task?.history ?? [] : [])]
    .sort((left, right) => Date.parse(right.recordedAt) - Date.parse(left.recordedAt));
  const firstAssigned = history.reduce((found, entry, index) => (entry.kind === "assigned" ? index : found), -1);

  function close() {
    setDrawerOpen(false);
    opener.current?.focus();
  }

  return (
    <VStack as="section" gap={4} aria-labelledby="connector-remediation-heading">
      <Divider />
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <VStack gap={1}>
          <Heading level={3} id="connector-remediation-heading">Remediation</Heading>
          <Text as="p" type="supporting" color="secondary">
            {byFix
              ? "The failed result stays recorded. The task closes when program management verifies the fix its assignee records."
              : "The failed result stays recorded. The task is fixed when a later complete run of the same check passes."}
          </Text>
        </VStack>
        {mayAssign && tasks !== undefined && assignable && (
          <Button ref={opener} label={open ? "Change owner" : "Assign owner"} variant="secondary"
            onClick={() => setDrawerOpen(true)} />
        )}
        {mayVerify && task && (
          <Button label="Verify fix" variant="secondary" isLoading={verifying} onClick={() => void verify(task.id)} />
        )}
      </HStack>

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
          {task.status !== "verified" && (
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
          <List density="compact" edge="flush">
            {history.map((entry, index) => (
              <HistoryItem key={`${entry.kind}:${entry.recordedAt}:${index}`} entry={entry}
                first={firstAssigned === index} />
            ))}
          </List>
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
    </VStack>
  );
}
