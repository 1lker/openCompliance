import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { ApiError, isAuthError } from "../shared/apiError";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { IMPORT_COLUMNS_HINT, IMPORT_MAX_LABEL, SOURCE_KIND_LABELS, refusalText, type ImportKind } from "./text";
import { importRefusal, type PeopleJoinsImportFile, type TrainingCsvSource } from "./transport";

type Field = "file";

const COPY: Record<ImportKind, {
  title: string;
  fileLabel: string;
  sourcePlaceholder: string;
  submitLabel: string;
}> = {
  screening: {
    title: "Import screening file",
    fileLabel: "Screening file",
    sourcePlaceholder: "Pre-employment screening CSV",
    submitLabel: "Import file",
  },
  training: {
    title: "Import training file",
    fileLabel: "Training file",
    sourcePlaceholder: "Training completion CSV",
    submitLabel: "Import file",
  },
};

/** What a failed import says when the server named no row: too large, a name it cannot use, or anything else. */
function failureText(failure: unknown, kind: ImportKind): string {
  const refusal = importRefusal(failure);
  if (refusal) return refusalText(refusal, kind);
  if (failure instanceof ApiError) {
    if (failure.status === 413) return `The file is larger than ${IMPORT_MAX_LABEL}. Nothing was imported.`;
    if (failure.status === 400) return "The source name or the file name was refused. Use plain text without a link or a file path.";
  }
  return "The file could not be imported. Try again.";
}

/**
 * The form that sends one CSV file to the server. It reads no content: the browser sends the file as chosen, the
 * server validates it and either keeps its sanitized records or refuses the whole file with a reason and a row,
 * and this drawer shows that answer and keeps the input so the person can choose a corrected file.
 */
export default function ImportDrawer({ kind, isOpen, isSubmitting, onClose, onImport }: {
  kind: ImportKind;
  isOpen: boolean;
  isSubmitting: boolean;
  onClose: () => void;
  /** Resolves when the server kept the file and rejects with the server's answer when it did not. */
  onImport: (upload: PeopleJoinsImportFile, sourceKind: TrainingCsvSource) => Promise<void>;
}) {
  const copy = COPY[kind];
  const [file, setFile] = useState<File | null>(null);
  const [sourceName, setSourceName] = useState("");
  const [sourceKind, setSourceKind] = useState<TrainingCsvSource>("knowbe4_csv");
  const [complete, setComplete] = useState(true);
  const [problem, setProblem] = useState<FieldProblem<Field> | null>(null);
  const [submitError, setSubmitError] = useState("");
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const serverError = useServerError(submitError, problem);

  useEffect(() => {
    if (!isOpen) return;
    setFile(null);
    setSourceName("");
    setSourceKind("knowbe4_csv");
    setComplete(true);
    setProblem(null);
    setSubmitError("");
  }, [isOpen]);

  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);

  async function submit() {
    if (isSubmitting) return;
    if (!file) {
      setProblem({ field: "file", message: "Choose a CSV file to import." });
      setFocusInvalid((count) => count + 1);
      return;
    }
    setProblem(null);
    setSubmitError("");
    serverError.submitted();
    try {
      await onImport({ file, sourceName, complete }, sourceKind);
    } catch (failure) {
      if (isAuthError(failure)) return;
      setSubmitError(failureText(failure, kind));
    }
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={copy.title}
      subtitle={`CSV with a header row, UTF-8, up to ${IMPORT_MAX_LABEL}.`}
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={copy.submitLabel}
      isSubmitting={isSubmitting}
      isDirty={file !== null || sourceName !== "" || !complete}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={form}
    >
      <FileInput
        label={copy.fileLabel}
        value={file}
        accept=".csv,text/csv"
        description={IMPORT_COLUMNS_HINT[kind]}
        isDisabled={isSubmitting}
        status={fieldStatus(problem, "file")}
        onChange={(next) => {
          setFile(Array.isArray(next) ? next[0] ?? null : next);
          setProblem(null);
          setSubmitError("");
          serverError.edited();
        }}
      />
      {kind === "training" && (
        <RadioList
          label="Exported from"
          value={sourceKind}
          isDisabled={isSubmitting}
          onChange={(value) => {
            if (value === "knowbe4_csv" || value === "hris_training_csv") setSourceKind(value);
          }}
        >
          <RadioListItem value="knowbe4_csv" label={SOURCE_KIND_LABELS.knowbe4_csv} />
          <RadioListItem value="hris_training_csv" label={SOURCE_KIND_LABELS.hris_training_csv} />
        </RadioList>
      )}
      <TextInput
        label="Source name"
        isOptional
        placeholder={copy.sourcePlaceholder}
        value={sourceName}
        isDisabled={isSubmitting}
        autoComplete="off"
        onChange={setSourceName}
      />
      <CheckboxInput
        label="Complete export"
        description="Clear it for a partial export. The checks then read as insufficient evidence."
        value={complete}
        isDisabled={isSubmitting}
        onChange={setComplete}
      />
    </FormDrawer>
  );
}
