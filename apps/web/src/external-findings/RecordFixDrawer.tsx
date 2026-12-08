import { FileInput } from "@astryxdesign/core/FileInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState } from "react";
import { classificationLabels, type Classification } from "../evidence-documents/transport";
import { createRequestId } from "../shared/requestId";
import { FormDrawer } from "../ui/overlay/FormDrawer";

export interface RecordFixDrawerProps {
  isOpen: boolean;
  isReplacing: boolean;
  busy: boolean;
  error: string;
  onSubmit: (input: { file: File; title: string; classification: Classification; requestId: string }) => void;
  onClose: () => void;
}

/** Assignee FormDrawer to upload and record (or replace) a fix document on an external finding's remediation task. */
export function RecordFixDrawer({
  isOpen,
  isReplacing,
  busy,
  error,
  onSubmit,
  onClose,
}: RecordFixDrawerProps) {
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const [classification, setClassification] = useState<Classification>("internal");
  const [wasOpen, setWasOpen] = useState(isOpen);
  const requestIdRef = useRef<string | undefined>(undefined);

  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setFile(null);
      setTitle("");
      setClassification("internal");
      requestIdRef.current = undefined;
    }
  }

  const trimmedTitle = title.trim();
  const missing = !file
    ? "Choose the fix document."
    : !trimmedTitle
      ? "Name the fix document."
      : undefined;

  const isDirty = file !== null || title !== "" || classification !== "internal";
  const label = isReplacing ? "Replace fix" : "Record fix";

  function handleSubmit() {
    if (busy || !file || !trimmedTitle) return;
    requestIdRef.current ??= createRequestId("req");
    onSubmit({ file, title: trimmedTitle, classification, requestId: requestIdRef.current });
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={label}
      subtitle={isReplacing
        ? "Replaces the unverified fix document. Earlier fix documents stay in task history."
        : "Uploads the fix document so program management can verify it."}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel={label}
      isSubmitting={busy}
      isDirty={isDirty}
      disabledReason={missing}
      error={error || undefined}
    >
      <FileInput
        label="Fix document"
        value={file}
        isDisabled={busy}
        onChange={(next) => {
          const chosen = Array.isArray(next) ? next[0] ?? null : next;
          setFile(chosen);
          requestIdRef.current = undefined;
          if (chosen && !title.trim()) {
            setTitle(chosen.name.replace(/\.[^.]+$/, ""));
          }
        }}
      />
      <TextInput
        label="Document title"
        value={title}
        isDisabled={busy}
        onChange={(next) => {
          setTitle(next);
          requestIdRef.current = undefined;
        }}
      />
      <Selector
        label="Classification"
        value={classification}
        isDisabled={busy}
        onChange={(value) => {
          if (value) {
            setClassification(value as Classification);
            requestIdRef.current = undefined;
          }
        }}
        options={(Object.keys(classificationLabels) as Classification[]).map((value) => ({
          value,
          label: classificationLabels[value],
        }))}
      />
    </FormDrawer>
  );
}
