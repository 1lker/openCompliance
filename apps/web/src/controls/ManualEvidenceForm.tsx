import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useId, useState, type FormEvent } from "react";
import { validateEvidenceMetadata, type EvidenceMetadata } from "./manualEvidenceTransport";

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
  const headingId = useId();
  const [title, setTitle] = useState("");
  const [date, setDate] = useState<ISODateString>();
  const [documentReference, setDocumentReference] = useState("");
  const [documentDigest, setDocumentDigest] = useState("");
  const [validation, setValidation] = useState("");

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
    setValidation(failure ?? "");
    if (!failure) onRecord(metadata);
  }

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <Heading level={4} id={headingId}>{heading}</Heading>
      <form noValidate onSubmit={submit}>
        <VStack gap={4} maxWidth="42rem">
          <TextInput label="Evidence title" value={title} onChange={setTitle} hasAutoFocus isRequired isDisabled={busy} />
          <DateInput label="Evidence date" presentation="native" value={date} onChange={setDate} isRequired isDisabled={busy} />
          <TextInput
            label="Custodian document reference"
            description="Use the document identifier assigned by the custodian."
            value={documentReference}
            onChange={setDocumentReference}
            isRequired
            isDisabled={busy}
          />
          <TextInput
            label="SHA-256 checksum"
            description="Paste the 64-character hexadecimal checksum. The sha256: prefix is optional."
            value={documentDigest}
            onChange={setDocumentDigest}
            autoCapitalize="none"
            isRequired
            isDisabled={busy}
          />
          {(validation || error) && <Text as="p" role="alert">{validation || error}</Text>}
          <HStack gap={2} wrap="wrap">
            <Button type="submit" label={submitLabel} variant="primary" isDisabled={busy} isLoading={busy} />
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
