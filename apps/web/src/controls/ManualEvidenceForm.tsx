import type { ISODateString } from "@astryxdesign/core/Calendar";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { trimProgramText } from "../shared/decoders";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { validateEvidenceMetadata, type EvidenceMetadata, type EvidenceMetadataField } from "./manualEvidenceTransport";

export default function ManualEvidenceForm({
  busy,
  error,
  onRecord,
  onCancel,
  heading = "Record manual evidence",
  subtitle,
  submitLabel = "Save manual evidence",
}: {
  busy: boolean;
  error: string;
  onRecord: (metadata: EvidenceMetadata) => void;
  onCancel: () => void;
  heading?: string;
  subtitle?: string;
  submitLabel?: string;
}) {
  const [title, setTitle] = useState("");
  const [date, setDate] = useState<ISODateString>();
  const [documentReference, setDocumentReference] = useState("");
  const [documentDigest, setDocumentDigest] = useState("");
  const [problem, setProblem] = useState<FieldProblem<EvidenceMetadataField> | null>(null);
  const serverError = useServerError(error, problem);
  const isDirty = Boolean(title || date || documentReference || documentDigest);

  function submit() {
    if (busy) return;
    const checksum = trimProgramText(documentDigest).toLowerCase();
    const metadata: EvidenceMetadata = {
      title: trimProgramText(title),
      evidenceOn: date ?? "",
      documentReference: trimProgramText(documentReference),
      documentDigest: checksum ? (checksum.startsWith("sha256:") ? checksum : `sha256:${checksum}`) : null,
    };
    const failure = validateEvidenceMetadata(metadata);
    setProblem(failure ?? null);
    if (!failure) {
      serverError.submitted();
      onRecord(metadata);
    }
  }

  return (
    <FormDrawer
      title={heading}
      subtitle={subtitle}
      size="wide"
      onClose={onCancel}
      onSubmit={submit}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
    >
      <TextInput label="Evidence title" value={title} onChange={setTitle} hasAutoFocus isDisabled={busy}
        status={fieldStatus(problem, "title")} />
      <DateField label="Evidence date" utcSuffix={false} value={date} onChange={setDate} isDisabled={busy}
        status={fieldStatus(problem, "evidenceOn")} />
      <TextInput
        label="Document reference"
        description="URL, folder path, or identifier of the file kept outside Open Compliance."
        value={documentReference}
        onChange={setDocumentReference}
        isDisabled={busy}
        status={fieldStatus(problem, "documentReference")}
      />
      <TextInput
        label="File checksum"
        isOptional
        description="64-character checksum from the file (the sha256: prefix is optional)."
        value={documentDigest}
        onChange={setDocumentDigest}
        autoCapitalize="none"
        isDisabled={busy}
        status={fieldStatus(problem, "documentDigest")}
      />
    </FormDrawer>
  );
}
