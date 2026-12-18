import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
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
  heading = translate("recordManualEvidence"),
  subtitle,
  submitLabel = translate("saveManualEvidence"),
}: {
  busy: boolean;
  error: string;
  onRecord: (metadata: EvidenceMetadata) => void;
  onCancel: () => void;
  heading?: string;
  subtitle?: string;
  submitLabel?: string;
}) {
  const { t } = useTranslation("controls-frameworks");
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
      <TextInput label={t("evidenceTitle")} value={title} onChange={setTitle} hasAutoFocus isDisabled={busy}
        status={fieldStatus(problem, "title")} />
      <DateField label={t("evidenceDate")} utcSuffix={false} value={date} onChange={setDate} isDisabled={busy}
        status={fieldStatus(problem, "evidenceOn")} />
      <TextInput
        label={t("documentReference")}
        labelTooltip={t("urlFolderPathOrIdentifierOfTheFile")}
        value={documentReference}
        onChange={setDocumentReference}
        isDisabled={busy}
        status={fieldStatus(problem, "documentReference")}
      />
      <TextInput
        label={t("fileChecksum")}
        isOptional
        labelTooltip={t("label64CharacterChecksumFromTheFileTheSha256")}
        value={documentDigest}
        onChange={setDocumentDigest}
        autoCapitalize="none"
        isDisabled={busy}
        status={fieldStatus(problem, "documentDigest")}
      />
    </FormDrawer>
  );
}
