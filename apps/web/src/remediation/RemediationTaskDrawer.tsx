import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import { evidenceHref } from "../overview-workflow/workflowState";
import { bounded } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { RemediationStatusText } from "../ui/status/RemediationStatusText";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import { FixDocumentFact, TaskActor } from "./RemediationFacts";
import { closesByFixDocument, readAssignedTask, recordTaskFix, verifyTaskFix, type AssignedTask } from "./taskTransport";

type Loaded = { kind: "loading" | "error" | "unavailable" } | { kind: "ready"; task: AssignedTask };

/** How an open task closes, for a member who does not take its next step here. */
function closureHint(task: AssignedTask): string | undefined {
  if (task.status === "fixed") return "Program management verifies the fix.";
  if (task.status !== "open") return undefined;
  if (closesByFixDocument(task)) return "Closes with a fix document its assignee records.";
  if (task.sourceKind === "vendor_finding" || task.sourceKind === "control_review") return "Closes with a decision and a note.";
  return "Closes when a later run of the check passes.";
}

/**
 * What the task's check found: its result, what it requires and what it observed, with a link to the full check for a
 * member who may open it.
 */
function TaskCheck({ check, href }: { check: NonNullable<AssignedTask["checkDetail"]>; href?: string }) {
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
            <ListItem key={`${observation.recordedAt}-${observation.label}`} label={observation.label}
              description={(
                <VStack gap={1}>
                  <WrittenText type="supporting">{observation.detail}</WrittenText>
                  <Text type="supporting" color="secondary"><DateText value={observation.recordedAt} withTime /></Text>
                </VStack>
              )} />
          ))}
        </List>
      )}
    </VStack>
  );
}

/**
 * A remediation task opened from My work. It shows the check the task names on the task itself and links to the full check
 * for a member who may open it. For a task that closes by a fix document, its assignee uploads the document and records the
 * fix; the task then waits until a member with program management verifies the fix, which closes it. A task a later passing
 * run closes says so and takes nothing.
 */
export default function RemediationTaskDrawer({ access, taskId, onClose, onFixed, onAccessError }: {
  access: WorkspaceAccess;
  taskId: string;
  onClose: () => void;
  /** The fix was recorded or verified: the task leaves the member's queue. */
  onFixed: (message: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const [loaded, setLoaded] = useState<Loaded>({ kind: "loading" });
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const controller = useRef<AbortController | null>(null);
  const requestId = useRef<string | undefined>(undefined);

  const load = useCallback(() => {
    controller.current?.abort();
    const current = new AbortController();
    controller.current = current;
    setLoaded({ kind: "loading" });
    readAssignedTask(taskId, bounded(current.signal)).then((task) => {
      if (!current.signal.aborted) setLoaded({ kind: "ready", task });
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessError(failure);
      else setLoaded({ kind: "error" });
    });
  }, [taskId, onAccessError]);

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
        {loaded.kind === "error" && <Banner status="error" role="alert" title="Could not load the remediation task."
          endContent={<Button label="Retry" onClick={load} />} />}
      </FormDrawer>
    );
  }

  const { task } = loaded;
  const takesFix = closesByFixDocument(task) && task.status === "open" && !task.fixDocument && task.owner?.id === access.memberId;
  const mayVerify = closesByFixDocument(task) && task.status === "fixed" && reachesSection(access, "verifyRemediation");
  // Another member verifies a fix, unless no one else in the workspace holds program management.
  const verifies = mayVerify && (task.fixedBy?.id !== access.memberId || task.fixerMayVerify);
  const name = title.trim();
  const checkLink = task.checkId && !lacksViewCapability(access, "evidence") ? evidenceHref(task.checkId) : undefined;

  function submit() {
    if (busy || !file || !name) return;
    requestId.current ??= crypto.randomUUID();
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    recordTaskFix(access, task, { file, title: name, classification, requestId: requestId.current }, current.signal).then(() => {
      onFixed("Fix recorded. It waits for verification.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessError(failure);
      else if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && failure.status === 409) {
        // Reloading aborts this submission, so it is done before the task is read again.
        setBusy(false);
        load();
      } else setError("Could not record the fix. Try again.");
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
    verifyTaskFix(access, task.id, bounded(current.signal)).then(() => {
      onFixed("Fix verified. The task is closed.");
    }, (failure: unknown) => {
      if (current.signal.aborted) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessError(failure);
      else if (failure instanceof ApiError && failure.status === 404) setLoaded({ kind: "unavailable" });
      else if (failure instanceof ApiError && failure.status === 409) {
        // The task no longer waits for verification: read it again, which aborts this request.
        setBusy(false);
        load();
      } else setError("Could not verify the fix. Try again.");
    }).finally(() => {
      if (!current.signal.aborted) setBusy(false);
    });
  }

  const fixFacts = closesByFixDocument(task) && task.fixedAt !== null;
  const verified = task.status === "verified";
  const hint = takesFix || verifies ? undefined : closureHint(task);
  return (
    <FormDrawer title={task.title} subtitle="Remediation task" onClose={onClose} isSubmitting={busy}
      isDirty={takesFix && (file !== null || title !== "" || classification !== "internal")}
      onSubmit={takesFix ? submit : verifies ? verify : undefined} submitLabel={verifies ? "Verify fix" : "Record fix"}
      cancelLabel={takesFix || verifies ? "Cancel" : "Close"} error={error}
      disabledReason={takesFix && !file ? "Choose the fix document." : takesFix && !name ? "Name the fix document."
        : mayVerify && !verifies ? "You recorded this fix, so another member with program management verifies it." : undefined}>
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
        {task.dueOn && !verified && <MetadataListItem label="Due"><DateText value={task.dueOn} /></MetadataListItem>}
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
      {takesFix && (
        <>
          <Divider />
          <VStack as="section" gap={4} aria-labelledby="remediation-task-fix-heading">
            <Heading level={3} id="remediation-task-fix-heading">Record the fix</Heading>
            <FileInput label="Fix document" value={file} isDisabled={busy}
              onChange={(next) => {
                const chosen = Array.isArray(next) ? next[0] ?? null : next;
                setFile(chosen);
                requestId.current = undefined;
                if (chosen && !title.trim()) setTitle(chosen.name.replace(/\.[^.]+$/, ""));
              }} />
            <TextInput label="Document title" value={title} isDisabled={busy}
              onChange={(next) => { setTitle(next); requestId.current = undefined; }} />
            <Selector label="Classification" value={classification} isDisabled={busy}
              onChange={(value) => { if (value) { setClassification(value as Classification); requestId.current = undefined; } }}
              options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({ value, label: classificationLabels[value] }))} />
          </VStack>
        </>
      )}
    </FormDrawer>
  );
}
