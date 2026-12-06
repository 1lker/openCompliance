import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useState, type FormEvent } from "react";
import { DateField } from "../ui/DateField";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { validateEvidenceMetadata, type EvidenceMetadata, type EvidenceMetadataField } from "./manualEvidenceTransport";
import { useControlSubsectionLevel } from "./outline";

export default function ManualEvidenceForm({
  busy,
  error,
  onRecord,
  onCancel,
  heading = "Record manual evidence",
  submitLabel = "Save manual evidence",
}: {
  busy: boolean;
  error: string;
  onRecord: (metadata: EvidenceMetadata) => void;
  onCancel: () => void;
  heading?: string;
  submitLabel?: string;
}) {
  const level = useControlSubsectionLevel();
  const headingId = useId();
  const [title, setTitle] = useState("");
  const [date, setDate] = useState<ISODateString>();
  const [documentReference, setDocumentReference] = useState("");
  const [documentDigest, setDocumentDigest] = useState("");
  const [problem, setProblem] = useState<FieldProblem<EvidenceMetadataField> | null>(null);
  const serverError = useServerError(error, problem);

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const checksum = documentDigest.trim().toLowerCase();
    const metadata = {
      title: title.trim(),
      evidenceOn: date ?? "",
      documentReference: documentReference.trim(),
      documentDigest: checksum.startsWith("sha256:") ? checksum : `sha256:${checksum}`,
    };
    const failure = validateEvidenceMetadata(metadata);
    setProblem(failure ?? null);
    if (!failure) {
      serverError.submitted();
      onRecord(metadata);
    }
  }

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <Heading level={level} id={headingId}>{heading}</Heading>
      <form noValidate onSubmit={submit} onChange={serverError.edited}>
        <VStack gap={4} maxWidth="42rem">
          <TextInput label="Evidence title" value={title} onChange={setTitle} hasAutoFocus isRequired isDisabled={busy}
            status={fieldStatus(problem, "title")} />
          <DateField label="Evidence date" value={date} onChange={setDate} isRequired isDisabled={busy}
            status={fieldStatus(problem, "evidenceOn")} />
          <TextInput
            label="Custodian document reference"
            description="Use the document identifier assigned by the custodian."
            value={documentReference}
            onChange={setDocumentReference}
            isRequired
            isDisabled={busy}
            status={fieldStatus(problem, "documentReference")}
          />
          <TextInput
            label="SHA-256 checksum"
            description="Paste the 64-character hexadecimal checksum. The sha256: prefix is optional."
            value={documentDigest}
            onChange={setDocumentDigest}
            autoCapitalize="none"
            isRequired
            isDisabled={busy}
            status={fieldStatus(problem, "documentDigest")}
          />
          {serverError.shown && <Banner status="error" role="alert" title={serverError.shown} />}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label={submitLabel} variant="primary" isDisabled={busy} isLoading={busy} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
