import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { base64Of } from "../shared/base64";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Notice } from "../ui/states/Notice";
import {
  createQuestionnaire, previewQuestionnaire, type FileProblem, type FormPreview, type QuestionnaireDetail, type SheetChoice, type SheetPreview,
} from "./transport";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

type Field = "title" | "requester" | "file" | "dueOn";

/** What the server said about a file it could not read, in the words of the field. */
const FILE_PROBLEMS = {
  questionnaire_file_unreadable: "questionnaires.fileUnreadable",
  questionnaire_has_no_questions: "questionnaires.fileEmpty",
  questionnaire_text_too_long: "questionnaires.fileTooLong",
  import_too_large: "questionnaires.fileTooLarge",
  payload_too_large: "questionnaires.fileTooLarge",
  questionnaire_pdf_has_no_fields: "questionnaires.filePdfNoFields",
  pdf_encrypted: "questionnaires.filePdfLocked",
  pdf_unreadable: "questionnaires.filePdfUnreadable",
  pdf_too_large: "questionnaires.fileTooLarge",
};

function fileProblem(code: string) {
  return Object.hasOwn(FILE_PROBLEMS, code) ? FILE_PROBLEMS[code as keyof typeof FILE_PROBLEMS] : undefined;
}

/** A sheet of the chosen file: whether to read it and its columns, as found or changed. */
type Sheet = {
  preview: SheetPreview; read: boolean; questionColumn?: string;
  sectionColumn: string | null; answerColumn: string | null; commentColumn: string | null;
};

/**
 * The sheet with a column chosen, taken away from any other field that held it. A comment goes only beside an answer,
 * and another question column leaves the answer column to be chosen again.
 */
function choose(sheet: Sheet, field: "questionColumn" | "sectionColumn" | "answerColumn" | "commentColumn", column: string | null): Sheet {
  const next = { ...sheet };
  for (const other of ["sectionColumn", "answerColumn", "commentColumn"] as const) {
    if (next[other] === column) next[other] = null;
  }
  if (field !== "questionColumn") next[field] = column;
  else if (column !== null && column !== sheet.questionColumn) {
    // The columns found belong to the question column they were found beside.
    next.questionColumn = column;
    next.answerColumn = null;
  }
  if (next.answerColumn === null) next.commentColumn = null;
  return next;
}

/** The columns the server reads of a sheet. */
const SHEET_COLUMNS_MAX = 100;

/** The spreadsheet letter of a 0-based column: 0 is A, 26 is AA. */
function columnLetter(column: number): string {
  return (column >= 26 ? columnLetter(Math.floor(column / 26) - 1) : "") + String.fromCharCode(65 + (column % 26));
}

function isAsFound(sheet: Sheet) {
  return sheet.questionColumn === sheet.preview.questionColumn?.toString()
    && sheet.sectionColumn === (sheet.preview.sectionColumn?.toString() ?? null);
}

/**
 * DESIGN.md pattern 2 (create form): uploads a questionnaire a customer sent. Once a file is chosen the server reads
 * its sheets without storing anything, and each sheet gets a card: whether to read it, its question column and its
 * section column and, for a file that can be given back, the columns its answers go into, as found by the column headers in
 * any app language, which the person may change. A PDF form has no columns to choose: the file field says how many
 * questions its fields ask.
 */
export default function UploadQuestionnaireDrawer({
  access,
  onClose,
  onUploaded,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  onClose: () => void;
  onUploaded: (detail: QuestionnaireDetail) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const [title, setTitle] = useState("");
  const [requester, setRequester] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [dueOn, setDueOn] = useState<ISODateString>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<Partial<Record<Field, string>>>({});
  const serverError = useServerError(error && t(error), problems);
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);
  const [sheets, setSheets] = useState<Sheet[] | null>(null);
  const [form, setForm] = useState<FormPreview | null>(null);
  const [sheetProblems, setSheetProblems] = useState<Record<number, string>>({});
  const [unfillable, setUnfillable] = useState<FileProblem | null>(null);
  const reading = useRef<AbortController | null>(null);
  const [previewing, setPreviewing] = useState(false);

  useEffect(() => () => { mutation.current?.abort(); reading.current?.abort(); }, []);

  async function readSheets(chosen: File) {
    reading.current?.abort();
    const controller = new AbortController();
    reading.current = controller;
    setPreviewing(true);
    try {
      const found = await previewQuestionnaire(access, await base64Of(chosen), withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      setUnfillable(found.fileProblem);
      setForm(found.form);
      setSheets(found.form ? null : found.sheets.map((preview) => ({
        preview,
        read: preview.readByDefault,
        questionColumn: preview.questionColumn?.toString(),
        sectionColumn: preview.sectionColumn?.toString() ?? null,
        answerColumn: preview.answerColumn?.toString() ?? null,
        commentColumn: preview.commentColumn?.toString() ?? null,
      })));
    } catch (failure) {
      if (controller.signal.aborted) return;
      const problem = fileProblem(apiErrorCode(failure) ?? "");
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAuthFailure(failure);
        stopUnlessDeferred(onClose);
      } else if (failure instanceof ControlScopeError) {
        onAuthFailure();
        onClose();
      } else if (problem || (failure instanceof ApiError && failure.status === 413)) {
        setProblems((shown) => ({ ...shown, file: problem ?? FILE_PROBLEMS.payload_too_large }));
      }
      // Any other failure leaves no sheet cards: the upload then reads the sheets as the server finds them.
    } finally {
      if (reading.current === controller) {
        reading.current = null;
        setPreviewing(false);
      }
    }
  }

  function changeSheet(index: number, change: Partial<Sheet>) {
    setSheets((current) => current && current.map((sheet, at) => at === index ? { ...sheet, ...change } : sheet));
    setSheetProblems(({ [index]: _changed, ...rest }) => rest);
  }

  async function submit() {
    if (mutation.current) return;
    const input = { title: trimProgramText(title), requester: trimProgramText(requester) };
    const next: Partial<Record<Field, string>> = {};
    if (!isValidText(input.title, TITLE_MAX) || input.title.includes("\n")) next.title = "questionnaires.invalidTitle";
    if (!isValidText(input.requester, TITLE_MAX) || input.requester.includes("\n")) next.requester = "questionnaires.invalidSender";
    if (!file) next.file = "questionnaires.chooseFile";
    if (dueOn && !isControlDate(dueOn)) next.dueOn = "questionnaires.invalidDue";
    const chosen = sheets?.filter((sheet) => sheet.read);
    if (file && chosen && !chosen.length) next.file = "questionnaires.chooseSheet";
    const columnMissing: Record<number, string> = {};
    sheets?.forEach((sheet, index) => {
      if (sheet.read && sheet.questionColumn === undefined) columnMissing[index] = "questionnaires.chooseQuestionColumn";
    });
    setProblems(next);
    setSheetProblems(columnMissing);
    if (Object.keys(next).length || Object.keys(columnMissing).length || !file) return;
    const choices: SheetChoice[] | undefined = chosen?.map((sheet) => ({
      name: sheet.preview.name,
      ...(sheet.preview.headerRow === null ? {} : { headerRow: sheet.preview.headerRow }),
      questionColumn: Number(sheet.questionColumn),
      ...(sheet.sectionColumn === null ? {} : { sectionColumn: Number(sheet.sectionColumn) }),
      ...(sheet.answerColumn === null ? {} : { answerColumn: Number(sheet.answerColumn) }),
      ...(sheet.commentColumn === null ? {} : { commentColumn: Number(sheet.commentColumn) }),
    }));

    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();
    try {
      const body = { ...input, ...(dueOn ? { dueOn } : {}), file: await base64Of(file), fileName: file.name, ...(choices ? { sheets: choices } : {}) };
      const key = JSON.stringify(body);
      if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
      const detail = await createQuestionnaire(access, body, requestKey.current.id, withRequestTimeout(controller.signal));
      if (controller.signal.aborted) return;
      requestKey.current = undefined;
      toast.done(t("questionnaires.found", { count: detail.questions.length, value: formatInlineCount(detail.questions.length) }));
      onUploaded(detail);
    } catch (failure) {
      if (controller.signal.aborted) return;
      const code = apiErrorCode(failure) ?? "";
      const problem = fileProblem(code);
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAuthFailure(failure);
        stopUnlessDeferred(onClose);
      } else if (failure instanceof ControlScopeError) {
        onAuthFailure();
        onClose();
      } else if (problem || (failure instanceof ApiError && failure.status === 413)) {
        setProblems({ file: problem ?? FILE_PROBLEMS.payload_too_large });
      } else if (code === "request_id_reused") {
        requestKey.current = undefined;
        setError("questionnaires.uploadConflict");
      } else if (failure instanceof ApiError && failure.status === 400) {
        setError("questionnaires.uploadInvalid");
      } else {
        setError("questionnaires.uploadFailed");
      }
    } finally {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    }
  }

  const isDocument = /\.docx$/i.test(file?.name ?? "");
  const status = (field: Field) => problems[field] ? { type: "error" as const, message: t(problems[field]) } : undefined;
  const sheetSummary = (sheet: Sheet) => {
    if (sheet.preview.problem === "unreadable") return t("questionnaires.sheetUnreadable");
    if (sheet.questionColumn === undefined) return t("questionnaires.sheetNoColumn");
    if (!isAsFound(sheet)) return undefined;
    if (sheet.preview.problem === "text_too_long") return t("questionnaires.fileTooLong");
    const count = sheet.preview.questionCount;
    if (!count) return t("questionnaires.sheetEmpty");
    const without = sheet.preview.withoutCell;
    // Counted for the columns as they were found; the record counts again for the ones chosen here.
    const isCounted = !unfillable && without > 0 && sheet.answerColumn === (sheet.preview.answerColumn?.toString() ?? null)
      && sheet.commentColumn === (sheet.preview.commentColumn?.toString() ?? null);
    return [
      t("questionnaires.sheetQuestions", { count, value: formatInlineCount(count) }),
      isCounted && t("questionnaires.sheetWithoutCell", { count: without, value: formatInlineCount(without) }),
    ].filter(Boolean).join(" ");
  };
  const formSummary = ({ questionCount, withoutField, unnamedFields }: FormPreview) => [
    t("questionnaires.sheetQuestions", { count: questionCount, value: formatInlineCount(questionCount) }),
    !unfillable && withoutField > 0 && t("questionnaires.formWithoutField", { count: withoutField, value: formatInlineCount(withoutField) }),
    unnamedFields > 0 && t("questionnaires.formUnnamed", { count: unnamedFields, value: formatInlineCount(unnamedFields) }),
    t("questionnaires.formAsks"),
  ].filter(Boolean).join(" ");
  const columnOptions = (preview: SheetPreview) => preview.columns.map(({ column, header, sample }) => ({
    value: column.toString(),
    // Two columns may have one name.
    label: header ? `${header} (${columnLetter(column)})` : t("questionnaires.column", { letter: columnLetter(column) }),
    ...(sample ? { description: sample } : {}),
  }));
  /** Every column up to the first one past the text: an answer column is often empty, and may have no header. */
  const emptyColumnOptions = (preview: SheetPreview, options: ReturnType<typeof columnOptions>) => {
    const last = Math.max(-1, ...preview.columns.map(({ column }) => column));
    return Array.from({ length: Math.min(last + 2, SHEET_COLUMNS_MAX) }, (_, column) =>
      options.find((option) => option.value === column.toString())
        ?? { value: column.toString(), label: t("questionnaires.column", { letter: columnLetter(column) }) });
  };
  return (
    <FormDrawer
      title={t("questionnaires.uploadQuestionnaire")}
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("questionnaires.upload")}
      isSubmitting={busy}
      isSubmitDisabled={previewing}
      isDirty={Boolean(title || requester || file || dueOn)}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <FormSection title={t("questionnaires.details")}>
        <FileInput
          label={t("questionnaires.file")}
          labelTooltip={t("questionnaires.fileHint")}
          description={form ? formSummary(form) : undefined}
          accept=".csv,text/csv,.xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,.docx,application/vnd.openxmlformats-officedocument.wordprocessingml.document,.pdf,application/pdf"
          value={file}
          status={status("file")}
          isDisabled={busy}
          onChange={(value) => {
            const chosen = Array.isArray(value) ? value[0] ?? null : value;
            setFile(chosen);
            setSheets(null);
            setForm(null);
            setUnfillable(null);
            setSheetProblems({});
            setProblems(({ file: _replaced, ...rest }) => rest);
            if (chosen) void readSheets(chosen);
            else {
              reading.current?.abort();
              reading.current = null;
              setPreviewing(false);
            }
            if (chosen && !title) setTitle(chosen.name.replace(/\.[^.]+$/, ""));
          }}
        />
        <TextInput label={t("questionnaires.name")} value={title} onChange={setTitle} status={status("title")} isDisabled={busy} />
        <TextInput
          label={t("questionnaires.sender")}
          labelTooltip={t("questionnaires.senderHint")}
          value={requester}
          onChange={setRequester}
          status={status("requester")}
          isDisabled={busy}
        />
        <DateField label={t("questionnaires.dueDate")} value={dueOn} onChange={setDueOn} status={status("dueOn")} isDisabled={busy} />
        {(sheets ?? form) && unfillable && (
          <Notice status="info" title={t("questionnaires.answersAsCsv")} description={t(`questionnaires.fileProblem.${unfillable}`)} />
        )}
      </FormSection>
      {sheets?.map((sheet, index) => {
        const options = columnOptions(sheet.preview);
        const answerOptions = emptyColumnOptions(sheet.preview, options).filter((option) => option.value !== sheet.questionColumn);
        const problem = sheetProblems[index];
        const { name, tableNumber } = sheet.preview;
        // The questions a document asks outside its tables have their answers below them: no column to choose.
        const isWritten = isDocument && name === "";
        const partTitle = tableNumber !== null ? t("questionnaires.tableNumber", { number: formatInlineCount(tableNumber) })
          : isWritten ? t("questionnaires.writtenQuestions") : name || file?.name || t("questionnaires.file");
        return (
          <FormSection key={`${index}:${sheet.preview.name}`} title={partTitle}>
            <CheckboxInput
              label={t(isDocument ? "questionnaires.readPart" : "questionnaires.readSheet")}
              description={[sheetSummary(sheet), sheet.preview.hidden && t("questionnaires.sheetHidden")].filter(Boolean).join(" ") || undefined}
              value={sheet.read}
              isDisabled={busy || sheet.preview.problem === "unreadable"}
              onChange={(read) => changeSheet(index, { read })}
            />
            {sheet.read && !isWritten && (<>
              <FieldPair>
                <Selector
                  label={t("questionnaires.questionColumn")}
                  options={options}
                  value={sheet.questionColumn}
                  placeholder={t("questionnaires.chooseColumn")}
                  status={problem ? { type: "error", message: t(problem) } : undefined}
                  isDisabled={busy}
                  onChange={(column) => changeSheet(index, choose(sheet, "questionColumn", column))}
                />
                <Selector
                  label={t("questionnaires.sectionColumn")}
                  labelTooltip={t("questionnaires.sectionColumnHint")}
                  isOptional
                  hasClear
                  options={options.filter((option) => option.value !== sheet.questionColumn)}
                  value={sheet.sectionColumn}
                  placeholder={t("questionnaires.noSectionColumn")}
                  isDisabled={busy}
                  onChange={(column) => changeSheet(index, choose(sheet, "sectionColumn", column))}
                />
              </FieldPair>
              {!unfillable && (
                <FieldPair>
                  <Selector
                    label={t("questionnaires.answerColumn")}
                    labelTooltip={t("questionnaires.answerColumnHint")}
                    isOptional
                    hasClear
                    options={answerOptions}
                    value={sheet.answerColumn}
                    placeholder={t("questionnaires.noAnswerColumn")}
                    isDisabled={busy}
                    onChange={(column) => changeSheet(index, choose(sheet, "answerColumn", column))}
                  />
                  <Selector
                    label={t("questionnaires.commentColumn")}
                    labelTooltip={t("questionnaires.commentColumnHint")}
                    isOptional
                    hasClear
                    options={answerOptions.filter((option) => option.value !== sheet.answerColumn)}
                    value={sheet.commentColumn}
                    placeholder={t("questionnaires.noCommentColumn")}
                    isDisabled={busy || sheet.answerColumn === null}
                    onChange={(column) => changeSheet(index, choose(sheet, "commentColumn", column))}
                  />
                </FieldPair>
              )}
            </>)}
          </FormSection>
        );
      })}
    </FormDrawer>
  );
}
