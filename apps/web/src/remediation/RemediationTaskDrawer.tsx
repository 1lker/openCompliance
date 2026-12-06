import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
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
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { bounded } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import { closesByFixDocument, readAssignedTask, recordTaskFix, type AssignedTask } from "./taskTransport";

type Loaded = { kind: "loading" | "error" | "unavailable" } | { kind: "ready"; task: AssignedTask };

/** What the task's check found: its result, what it requires and what it observed. */
function TaskCheck({ check }: { check: NonNullable<AssignedTask["checkDetail"]> }) {
  return (
    <VStack as="section" gap={2} aria-labelledby="remediation-task-check-heading">
      <Heading level={3} id="remediation-task-check-heading">Check</Heading>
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
 * A remediation task opened from My work by an assignee who cannot open the check views. It shows the check the task names
 * on the task itself, and for a task that closes by a fix document it takes the document and records the fix. A task a
 * later passing run closes says so and takes nothing.
 */
export default function RemediationTaskDrawer({ access, taskId, onClose, onFixed, onAccessError }: {
  access: WorkspaceAccess;
  taskId: string;
  onClose: () => void;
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
  const takesFix = closesByFixDocument(task) && task.status === "open" && !task.fixDocument;
  const name = title.trim();

  function submit() {
    if (busy || !file || !name) return;
    requestId.current ??= crypto.randomUUID();
    const current = new AbortController();
    controller.current = current;
    setBusy(true);
    setError("");
    recordTaskFix(access, task, { file, title: name, classification, requestId: requestId.current }, current.signal).then(() => {
      onFixed("Fix recorded.");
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

  return (
    <FormDrawer title={task.title} subtitle="Remediation task" onClose={onClose} isSubmitting={busy}
      isDirty={takesFix && (file !== null || title !== "" || classification !== "internal")}
      onSubmit={takesFix ? submit : undefined} submitLabel="Record fix" cancelLabel={takesFix ? "Cancel" : "Close"} error={error}
      disabledReason={takesFix && !file ? "Choose the fix document." : takesFix && !name ? "Name the fix document." : undefined}>
      {(task.checkDetail || task.dueOn || task.fixDocument) && (
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          {task.checkDetail && (
            <MetadataListItem label="Result"><CheckResultBadge result={task.checkDetail.result} /></MetadataListItem>
          )}
          {task.dueOn && <MetadataListItem label="Due"><DateText value={task.dueOn} /></MetadataListItem>}
          {task.fixDocument && (
            <MetadataListItem label="Fix document">
              <Text dir="auto">
                {task.fixDocument.title}
                {task.fixDocument.uploadedThrough && <> · Uploaded<ThroughApiToken name={task.fixDocument.uploadedThrough} /></>}
              </Text>
            </MetadataListItem>
          )}
        </MetadataList>
      )}
      {task.checkDetail && <TaskCheck check={task.checkDetail} />}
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
          {task.status !== "open" || task.fixDocument ? "This task is closed."
            : closesByFixDocument(task) ? "This task closes with a fix document."
              : task.sourceKind === "vendor_finding" ? "This task closes with a decision on the vendor finding."
                : "This task closes when a later run of the check passes."}
        </Text>
      )}
    </FormDrawer>
  );
}
