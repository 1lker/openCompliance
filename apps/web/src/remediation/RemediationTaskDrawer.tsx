import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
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
import { Person, type PersonRecord } from "../ui/Person";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import { closesByFixDocument, readAssignedTask, recordTaskFix, verifyTaskFix, type AssignedTask } from "./taskTransport";

type Loaded = { kind: "loading" | "error" | "unavailable" } | { kind: "ready"; task: AssignedTask };

/** Who did a step of the task, with when they did it beneath. */
function Actor({ person, at }: { person: PersonRecord | null; at: string | null }) {
  return (
    <VStack gap={0.5}>
      <Person person={person} emptyLabel="Former member" />
      {at && <Text type="supporting" color="secondary"><DateText value={at} withTime /></Text>}
    </VStack>
  );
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
        {href && <Button label="Open check" variant="secondary" size="sm" href={href} />}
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
        {loaded.kind === "loading" && <Spinner label="Loading remediation task" />}
        {loaded.kind === "unavailable" && <Banner status="warning" role="alert" title="This task is no longer assigned to you." />}
        {loaded.kind === "error" && <Banner status="error" role="alert" title="Could not load the remediation task."
          endContent={<Button label="Retry" onClick={load} />} />}
      </FormDrawer>
    );
  }

  const { task } = loaded;
  const takesFix = closesByFixDocument(task) && task.status === "open" && !task.fixDocument && task.owner?.id === access.memberId;
  const verifies = closesByFixDocument(task) && task.status === "fixed" && reachesSection(access, "verifyRemediation");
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
    verifyTaskFix(access, task.id, current.signal).then(() => {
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

  const closed = task.status === "verified" || (task.status === "open" && task.fixDocument !== null);
  // A task verified before fixes waited for verification names neither step.
  const fixFacts = task.status !== "open" && closesByFixDocument(task) && task.fixedAt !== null;
  return (
    <FormDrawer title={task.title} subtitle="Remediation task" onClose={onClose} isSubmitting={busy}
      isDirty={takesFix && (file !== null || title !== "" || classification !== "internal")}
      onSubmit={takesFix ? submit : verifies ? verify : undefined} submitLabel={verifies ? "Verify fix" : "Record fix"}
      cancelLabel={takesFix || verifies ? "Cancel" : "Close"} error={error}
      disabledReason={takesFix && !file ? "Choose the fix document." : takesFix && !name ? "Name the fix document." : undefined}>
      {(task.checkDetail || task.dueOn || task.fixDocument || fixFacts) && (
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          {task.checkDetail && (
            <MetadataListItem label="Result"><CheckResultBadge result={task.checkDetail.result} /></MetadataListItem>
          )}
          {task.dueOn && <MetadataListItem label="Due"><DateText value={task.dueOn} /></MetadataListItem>}
          {fixFacts && (
            <MetadataListItem label="Fixed by"><Actor person={task.fixedBy} at={task.fixedAt} /></MetadataListItem>
          )}
          {task.fixDocument && <MetadataListItem label="Fix document"><Text>{task.fixDocument.title}</Text></MetadataListItem>}
          {fixFacts && task.status === "verified" && task.verifiedAt !== null && (
            <MetadataListItem label="Verified by"><Actor person={task.verifiedBy} at={task.verifiedAt} /></MetadataListItem>
          )}
        </MetadataList>
      )}
      {task.checkDetail && <TaskCheck check={task.checkDetail} href={checkLink} />}
      {takesFix ? (
        <>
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
        </>
      ) : (
        <Text as="p" type="supporting">
          {closed ? "This task is closed."
            : task.status === "fixed" ? "The fix is recorded. It waits for verification by program management."
            : closesByFixDocument(task) ? "This task closes with a fix document."
              : task.sourceKind === "vendor_finding" ? "This task closes with a decision on the vendor finding."
                : "This task closes when a later run of the check passes."}
        </Text>
      )}
    </FormDrawer>
  );
}
