import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import { evidenceHref } from "../overview-workflow/workflowState";
import { bounded } from "../program-scope/useScopeRecords";
import { FixDocumentFact, TaskActor } from "../remediation/RemediationFacts";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Person, personName } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { DueText } from "../ui/status/DueText";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import {
  closesByFixDocument,
  readMyWorkTask,
  recordMyWorkTaskFix,
  sendBackMyWorkTaskFix,
  verifyMyWorkTaskFix,
  type MyWorkRemediationTask,
  type TaskHistoryEntry,
} from "./remediationTransport";
import SendBackFixDialog from "./SendBackFixDialog";

type Loaded = { kind: "loading" | "error" | "unavailable" } | { kind: "ready"; task: MyWorkRemediationTask };

/** How a task closes, for a member who is not taking its next step here. */
function closureHint(task: MyWorkRemediationTask): string | undefined {
  if (task.status === "fixed") return "Program management verifies the fix.";
  if (task.status !== "open") return undefined;
  if (closesByFixDocument(task)) return "Closes with a fix document its assignee records.";
  if (task.sourceKind === "vendor_finding" || task.sourceKind === "control_review") return "Closes with a decision and a note.";
  return "Closes when a later run of the check passes.";
}

function historyTitle(entry: TaskHistoryEntry, firstAssigned: boolean): string {
  switch (entry.kind) {
    case "assigned":
      return firstAssigned ? "Task assigned" : "Owner changed";
    case "fixed":
      return "Fix recorded";
    case "returned":
      return "Fix sent back";
    case "verified":
      if (!entry.actor) return "Verified by passing run";
      return entry.note ? "Closed by decision" : "Fix verified";
  }
}

/**
 * What the task's check found: its result, what it requires, and what it observed, with a link to
 * the full check for a member who may open it.
 */
function TaskCheck({ check, href }: { check: NonNullable<MyWorkRemediationTask["checkDetail"]>; href?: string }) {
  return (
    <VStack as="section" gap={2} aria-labelledby="remediation-task-check-heading">
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id="remediation-task-check-heading">Check</Heading>
        {href && <Button label="Open check" variant="secondary" href={href} />}
      </HStack>
      <WrittenText as="p">{check.description}</WrittenText>
      {check.observations.length > 0 && (
        <List aria-label="Observations" hasDividers edge="flush">
          {check.observations.map((observation) => (
            <ListItem
              key={`${observation.recordedAt}-${observation.label}`}
              label={observation.label}
              description={(
                <VStack gap={1}>
                  <WrittenText type="supporting">{observation.detail}</WrittenText>
                  <Text type="supporting" color="secondary"><DateText value={observation.recordedAt} withTime /></Text>
                </VStack>
              )}
            />
          ))}
        </List>
      )}
    </VStack>
  );
}

/** Link to the external finding record for members who may open External findings. */
function TaskFinding({ href }: { href: string }) {
  return (
    <VStack as="section" gap={2} aria-labelledby="remediation-task-finding-heading">
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <Heading level={3} id="remediation-task-finding-heading">External finding</Heading>
        <Button label="Open finding" variant="secondary" href={href} />
      </HStack>
      <Text type="supporting" color="secondary">
        Inspect the finding scope, tester reports, and remediation details.
      </Text>
    </VStack>
  );
}

/**
 * Chronological task history (newest first), keeping at most three layers per entry:
 * title, one supporting line (actor · timestamp · document or assignee), and optional reason/note body.
 */
function TaskHistory({ history, access }: { history: readonly TaskHistoryEntry[]; access: WorkspaceAccess }) {
  const opensDocuments = access.role === "operator" && access.workspaceId !== "demo"
    && reachesSection(access, "evidenceDocuments");
  const firstAssignedOriginal = history.findIndex((entry) => entry.kind === "assigned");
  const newestFirst = [...history].reverse();
  const firstAssignedReversed = firstAssignedOriginal === -1 ? -1 : history.length - 1 - firstAssignedOriginal;

  return (
    <VStack as="section" gap={2} aria-labelledby="remediation-task-history-heading">
      <Heading level={3} id="remediation-task-history-heading">Task history</Heading>
      <List aria-label="Task history" hasDividers edge="flush">
        {newestFirst.map((entry, index) => {
          const documentDetail = entry.fixDocument ? (
            <>
              {" · "}
              {opensDocuments ? (
                <Link href={hrefForViewSearch(documentSearch(entry.fixDocument.id))} hasUnderline>
                  {entry.fixDocument.title}
                </Link>
              ) : (
                entry.fixDocument.title
              )}
              {` (v${entry.fixDocument.version})`}
            </>
          ) : null;
          const assignedDetail = entry.kind === "assigned" && entry.owner ? (
            <>{" · Assigned to "}{personName(entry.owner)}</>
          ) : null;
          const secondary = (
            <>
              <DateText value={entry.recordedAt} withTime />
              {documentDetail}
              {assignedDetail}
            </>
          );
          return (
            <ListItem
              key={`${entry.kind}-${entry.recordedAt}-${index}`}
              label={historyTitle(entry, index === firstAssignedReversed)}
              description={(
                <VStack gap={1}>
                  {entry.kind === "verified" && !entry.actor ? (
                    <Text type="supporting" color="secondary"><DateText value={entry.recordedAt} withTime /></Text>
                  ) : (
                    <Person person={entry.actor} emptyLabel="Former member" inline secondary={secondary} />
                  )}
                  {entry.note && <WrittenText type="body">{entry.note}</WrittenText>}
                </VStack>
              )}
            />
          );
        })}
      </List>
    </VStack>
  );
}

/**
 * Remediation task drawer opened from My work for check tasks and external-finding tasks.
 * Supports assignee fix recording and replacement, program management verification (with separation
 * of duties), sending a recorded fix back with a reason, and linking to the underlying check or finding.
 */
export default function MyWorkRemediationDrawer({ access, taskId, onClose, onFixed, onAccessError }: {
  access: WorkspaceAccess;
  taskId: string;
  onClose: () => void;
  /** The task changed state (fix recorded/replaced, verified, or sent back): refresh My work. */
  onFixed: (message: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const [loaded, setLoaded] = useState<Loaded>({ kind: "loading" });
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [replacing, setReplacing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sendBackOpen, setSendBackOpen] = useState(false);
  const [sendingBack, setSendingBack] = useState(false);
  const [sendBackError, setSendBackError] = useState("");
  const controller = useRef<AbortController | null>(null);
  const requestId = useRef<string | undefined>(undefined);

  const resetFixForm = useCallback(() => {
    setFile(null);
    setTitle("");
    setClassification("internal");
    setReplacing(false);
    requestId.current = undefined;
  }, []);

  const load = useCallback(() => {
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    resetFixForm();
    setError("");
    setSendBackOpen(false);
    setSendBackError("");
    setLoaded({ kind: "loading" });
    readMyWorkTask(taskId, bounded(current.signal)).then((task) => {
      if (!current.signal.aborted) setLoaded({ kind: "ready", task });
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessError(failure);
      else setLoaded({ kind: "error" });
    });
  }, [taskId, onAccessError, resetFixForm]);

  useEffect(() => {
    load();
    return () => controller.current?.abort();
  }, [load]);

  if (loaded.kind !== "ready") {
    return (
      <FormDrawer title="Remediation task" onClose={onClose} isSubmitting={false} isDirty={false} cancelLabel="Close">
        {loaded.kind === "loading" && (
          <VStack gap={2} aria-busy="true" aria-label="Loading remediation task">
            <Skeleton width="60%" height={20} />
            <Skeleton width="90%" height={20} />
            <Skeleton width="80%" height={20} />
          </VStack>
        )}
        {loaded.kind === "unavailable" && <Banner status="warning" role="alert" title="This task is not available to you." />}
        {loaded.kind === "error" && (
          <Banner
            status="error"
            role="alert"
            title="Could not load the remediation task."
            endContent={<Button label="Retry" onClick={load} />}
          />
        )}
      </FormDrawer>
    );
  }

  const { task } = loaded;
  const byFix = closesByFixDocument(task);
  const isAssignee = task.owner?.id === access.memberId;
  const takesFix = byFix && task.status === "open" && !task.fixDocument && isAssignee;
  const canReplace = byFix && task.status === "fixed" && isAssignee;
  const mayManageFix = byFix && task.status === "fixed" && reachesSection(access, "verifyRemediation");
  // Another member verifies a fix, unless no one else in the workspace holds program management.
  const verifies = mayManageFix && (task.fixedBy?.id !== access.memberId || task.fixerMayVerify);
  const maySendBack = mayManageFix;
  const showFixForm = takesFix || (canReplace && replacing);
  const name = title.trim();
  const checkLink = task.checkId && !lacksViewCapability(access, "evidence") ? evidenceHref(task.checkId) : undefined;
  const findingLink = task.sourceKind === "external_finding" && task.sourceId && !lacksViewCapability(access, "findings")
    ? workspaceHref("findings", { finding: task.sourceId, tab: "remediation" })
    : undefined;

  function submitFix() {
    if (busy || !file || !name) return;
    requestId.current ??= crypto.randomUUID();
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    recordMyWorkTaskFix(access, task.id, { file, title: name, classification, requestId: requestId.current }, current.signal).then(() => {
      onFixed(replacing ? "Fix replaced. It waits for verification." : "Fix recorded. It waits for verification.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessError(failure);
      else if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && failure.status === 409) {
        // Reloading aborts this submission, so clear busy before re-reading the task.
        setBusy(false);
        load();
      } else {
        setError(replacing ? "Could not replace the fix. Try again." : "Could not record the fix. Try again.");
      }
    }).finally(() => {
      if (!current.signal.aborted) setBusy(false);
    });
  }

  function verify() {
    if (busy) return;
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    verifyMyWorkTaskFix(access, task.id, bounded(current.signal)).then(() => {
      onFixed("Fix verified. The task is closed.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessError(failure);
      else if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && failure.status === 409) {
        setBusy(false);
        load();
      } else {
        setError("Could not verify the fix. Try again.");
      }
    }).finally(() => {
      if (!current.signal.aborted) setBusy(false);
    });
  }

  function openSendBack() {
    setError("");
    setSendBackError("");
    setSendBackOpen(true);
  }

  function closeSendBack() {
    if (sendingBack) return;
    setSendBackOpen(false);
    setSendBackError("");
  }

  function sendBack(reason: string) {
    if (sendingBack) return;
    const current = new AbortController();
    controller.current = current;
    setSendingBack(true);
    setSendBackError("");
    sendBackMyWorkTaskFix(access, task.id, reason, bounded(current.signal)).then(() => {
      setSendingBack(false);
      setSendBackOpen(false);
      onFixed("Fix sent back. The task returned to its assignee.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      setSendingBack(false);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        setSendBackOpen(false);
        onAccessError(failure);
      } else if (failure instanceof ApiError && failure.status === 404) {
        setSendBackOpen(false);
        setLoaded({ kind: "unavailable" });
      } else if (failure instanceof ApiError && failure.status === 409) {
        setSendBackOpen(false);
        load();
      } else {
        setSendBackError("Could not send the fix back. Try again.");
      }
    });
  }

  function startReplace() {
    setError("");
    setFile(null);
    setTitle("");
    setClassification("internal");
    requestId.current = undefined;
    setReplacing(true);
  }

  function cancelReplace() {
    setError("");
    resetFixForm();
  }

  const fixFacts = byFix && task.fixedAt !== null;
  const verified = task.status === "verified";
  const hint = showFixForm || verifies ? undefined : closureHint(task);

  const secondaryActions = replacing ? (
    <Button label="Keep recorded fix" variant="secondary" isDisabled={busy} onClick={cancelReplace} />
  ) : maySendBack && canReplace ? (
    <MoreMenu
      label="More actions for this fix"
      alignment="end"
      isDisabled={busy}
      items={[
        { id: "send-back", label: "Send back", onClick: openSendBack },
        { id: "replace-fix", label: "Replace fix", onClick: startReplace },
      ]}
    />
  ) : maySendBack ? (
    <Button label="Send back" variant="secondary" isDisabled={busy} onClick={openSendBack} />
  ) : canReplace ? (
    <Button label="Replace fix" variant="secondary" isDisabled={busy} onClick={startReplace} />
  ) : undefined;

  const submitAction = showFixForm ? submitFix : verifies ? verify : undefined;
  const submitLabel = replacing ? "Replace fix" : verifies ? "Verify fix" : "Record fix";
  const disabledReason = showFixForm && !file
    ? "Choose the fix document."
    : showFixForm && !name
      ? "Name the fix document."
      : !showFixForm && mayManageFix && !verifies
        ? "You recorded this fix, so another member with program management verifies it."
        : undefined;

  return (
    <>
      <FormDrawer
        title={task.title}
        subtitle={task.sourceKind === "external_finding" ? "External finding remediation" : "Remediation task"}
        onClose={onClose}
        isSubmitting={busy || sendingBack}
        isDirty={showFixForm && (file !== null || title !== "" || classification !== "internal")}
        onSubmit={submitAction}
        submitLabel={submitLabel}
        cancelLabel={showFixForm || verifies ? "Cancel" : "Close"}
        secondaryActions={secondaryActions}
        error={error}
        disabledReason={disabledReason}
      >
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <MetadataListItem label="Status">
            <VStack gap={0.5}>
              <RemediationStatusText status={task.status} closedByDecision={task.closedBy === "decision"} />
              {hint && <Text type="supporting" color="secondary">{hint}</Text>}
            </VStack>
          </MetadataListItem>
          {task.checkDetail && (
            <MetadataListItem label="Result"><CheckResultBadge result={task.checkDetail.result} /></MetadataListItem>
          )}
          {!fixFacts && task.sourceKind === "external_finding" && task.owner && (
            <MetadataListItem label="Assignee"><Person person={task.owner} /></MetadataListItem>
          )}
          {task.dueOn && !verified && (
            <MetadataListItem label="Due">
              <DueText date={task.dueOn} state={task.overdue ? "overdue" : "none"} />
            </MetadataListItem>
          )}
          {fixFacts && (
            <MetadataListItem label="Fixed by"><TaskActor person={task.fixedBy} at={task.fixedAt} /></MetadataListItem>
          )}
          {task.fixDocument && (
            <MetadataListItem label="Fix document"><FixDocumentFact document={task.fixDocument} access={access} /></MetadataListItem>
          )}
          {fixFacts && verified && (
            <MetadataListItem label="Verified by">
              <TaskActor person={task.verifiedBy} at={task.verifiedAt} selfVerified={task.selfVerified} />
            </MetadataListItem>
          )}
        </MetadataList>
        {task.checkDetail && (
          <>
            <Divider />
            <TaskCheck check={task.checkDetail} href={checkLink} />
          </>
        )}
        {!task.checkDetail && findingLink && (
          <>
            <Divider />
            <TaskFinding href={findingLink} />
          </>
        )}
        {task.history.length > 0 && (
          <>
            <Divider />
            <TaskHistory history={task.history} access={access} />
          </>
        )}
        {showFixForm && (
          <>
            <Divider />
            <VStack as="section" gap={4} aria-labelledby="remediation-task-fix-heading">
              <Heading level={3} id="remediation-task-fix-heading">
                {replacing ? "Replace the fix" : "Record the fix"}
              </Heading>
              <FileInput
                label="Fix document"
                value={file}
                isDisabled={busy}
                onChange={(next) => {
                  const chosen = Array.isArray(next) ? next[0] ?? null : next;
                  setFile(chosen);
                  requestId.current = undefined;
                  if (chosen && !title.trim()) setTitle(chosen.name.replace(/\.[^.]+$/, ""));
                }}
              />
              <TextInput
                label="Document title"
                value={title}
                isDisabled={busy}
                onChange={(next) => { setTitle(next); requestId.current = undefined; }}
              />
              <Selector
                label="Classification"
                value={classification}
                isDisabled={busy}
                onChange={(value) => {
                  if (value) {
                    setClassification(value as Classification);
                    requestId.current = undefined;
                  }
                }}
                options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
                  value,
                  label: classificationLabels[value],
                }))}
              />
            </VStack>
          </>
        )}
      </FormDrawer>
      {sendBackOpen && maySendBack && (
        <SendBackFixDialog
          taskTitle={task.title}
          busy={sendingBack}
          error={sendBackError}
          onSubmit={sendBack}
          onClose={closeSendBack}
        />
      )}
    </>
  );
}
