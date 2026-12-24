import { useTranslation } from "react-i18next";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef, useState } from "react";
import { useFileTitle } from "../controls/fileTitle";
import { allowedTypesText } from "../evidence-documents/uploadText";
import {
  acceptedFiles,
  classificationHelp,
  classificationLabels,
  formatBytes,
  type Classification,
  type DocumentLimits,
} from "../evidence-documents/transport";
import { createRequestId } from "../shared/requestId";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { chosenFileError } from "./helpers";

export interface RecordFixDrawerProps {
  isOpen: boolean;
  isReplacing: boolean;
  /** The workspace's document limits, or null when they are not known; the server checks either way. */
  fileLimits?: DocumentLimits | null;
  busy: boolean;
  error: string;
  onSubmit: (input: { file: File; title: string; classification: Classification; requestId: string }) => void;
  onClose: () => void;
}

/** Assignee FormDrawer to upload and record (or replace) a fix document on an external finding's remediation task. */
export function RecordFixDrawer({
  isOpen,
  isReplacing,
  fileLimits = null,
  busy,
  error,
  onSubmit,
  onClose,
}: RecordFixDrawerProps) {
  const { t } = useTranslation("audit-review");
  const [file, setFile] = useState<File | null>(null);
  const [title, setTitle] = useState("");
  const titleForFile = useFileTitle();
  const [classification, setClassification] = useState<Classification>("internal");
  const [submitted, setSubmitted] = useState(false);
  const [wasOpen, setWasOpen] = useState(isOpen);
  const requestIdRef = useRef<string | undefined>(undefined);

  if (isOpen !== wasOpen) {
    setWasOpen(isOpen);
    if (isOpen) {
      setFile(null);
      setTitle("");
      setClassification("internal");
      setSubmitted(false);
      requestIdRef.current = undefined;
    }
  }

  const trimmedTitle = title.trim();
  const fileError = file ? chosenFileError(file, fileLimits) : t("chooseTheFixDocument");

  const isDirty = file !== null || title !== "" || classification !== "internal";
  const label = isReplacing ? t("replaceFix") : t("recordFix");

  function handleSubmit() {
    if (busy) return;
    setSubmitted(true);
    if (!file || fileError || !trimmedTitle) return;
    requestIdRef.current ??= createRequestId("req");
    onSubmit({ file, title: trimmedTitle, classification, requestId: requestIdRef.current });
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={label}
      onClose={onClose}
      onSubmit={handleSubmit}
      submitLabel={label}
      isSubmitting={busy}
      isDirty={isDirty}
      error={error || undefined}
    >
      <FormSection isDescriptionShown title={t("document")} description={isReplacing ? t("replacesTheUnverifiedFixDocumentEarlierFixDocuments") : t("uploadsTheFixDocumentSoProgramManagementCan")}>
        <FileInput
          label={t("fixDocument")}
          value={file}
          accept={fileLimits ? acceptedFiles(fileLimits) : undefined}
          labelTooltip={fileLimits ? t("fileLimit", { types: allowedTypesText(fileLimits), size: formatBytes(fileLimits.maxBytes) }) : undefined}
          isDisabled={busy}
          status={submitted && fileError ? { type: "error", message: fileError } : undefined}
          onChange={(next) => {
            const chosen = Array.isArray(next) ? next[0] ?? null : next;
            setFile(chosen);
            requestIdRef.current = undefined;
            setTitle(titleForFile(title, chosen));
          }}
        />
        <TextInput
          label={t("documentTitle")} status={submitted && !trimmedTitle ? { type: "error", message: t("nameTheFixDocument") } : undefined}
          value={title}
          isDisabled={busy}
          onChange={(next) => {
            setTitle(next);
            requestIdRef.current = undefined;
          }}
        />
        <Selector
          label={t("classification")}
          value={classification}
          description={classificationHelp(classification)}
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
      </FormSection>
    </FormDrawer>
  );
}
