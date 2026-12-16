import { useTranslation } from "react-i18next";
import { translate } from "../i18n/people";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { ApiError, isAuthError } from "../shared/apiError";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { IMPORT_COLUMNS_HINT, importMaxLabel, SOURCE_KIND_LABELS, refusalText, type ImportKind } from "./text";
import { importRefusal, type PeopleJoinsImportFile, type TrainingCsvSource } from "./transport";

type Field = "file";

const COPY: Record<ImportKind, {
  title: string;
  fileLabel: string;
  sourcePlaceholder: string;
  submitLabel: string;
}> = {
  screening: {
    get title() { return translate("importDrawer.importScreeningFile"); },
    get fileLabel() { return translate("importDrawer.screeningFile"); },
    get sourcePlaceholder() { return translate("importDrawer.preEmploymentScreeningCSV"); },
    get submitLabel() { return translate("importDrawer.importFile"); },
  },
  training: {
    get title() { return translate("importDrawer.importTrainingFile"); },
    get fileLabel() { return translate("importDrawer.trainingFile"); },
    get sourcePlaceholder() { return translate("importDrawer.trainingCompletionCSV"); },
    get submitLabel() { return translate("importDrawer.importFile"); },
  },
};

/** What a failed import says when the server named no row: too large, a name it cannot use, or anything else. */
function failureText(failure: unknown, kind: ImportKind): string {
  const refusal = importRefusal(failure);
  if (refusal) return refusalText(refusal, kind);
  if (failure instanceof ApiError) {
    if (failure.status === 413) return translate("importDrawer.fileTooLarge", { limit: importMaxLabel() });
    if (failure.status === 400) return translate("importDrawer.theSourceNameOrTheFileName");
  }
  return translate("importDrawer.theFileCouldNotBeImportedTry");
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
  const { t } = useTranslation("people");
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
      setProblem({ field: "file", message: translate("importDrawer.chooseACSVFileToImport") });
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
      subtitle={t("importDrawer.csvHint", { limit: importMaxLabel() })}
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
          label={t("importDrawer.exportedFrom")}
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
        label={t("importDrawer.sourceName")}
        isOptional
        placeholder={copy.sourcePlaceholder}
        value={sourceName}
        isDisabled={isSubmitting}
        autoComplete="off"
        onChange={setSourceName}
      />
      <CheckboxInput
        label={t("importDrawer.completeExport")}
        description={t("importDrawer.clearItForAPartialExportThe")}
        value={complete}
        isDisabled={isSubmitting}
        onChange={setComplete}
      />
    </FormDrawer>
  );
}
