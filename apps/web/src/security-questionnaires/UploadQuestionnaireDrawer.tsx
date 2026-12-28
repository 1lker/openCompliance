import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useRef, useState } from "react";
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
import { FormSection } from "../ui/forms/FormSection";
import { TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { Notice } from "../ui/states/Notice";
import { PdfTextProblem, readQuestionnairePdf } from "./questionnairePdf";
import { asFound, choiceOf, FILE_PROBLEMS, fileProblem, SheetSection, withOpenSplit, type Sheet } from "./QuestionnaireSheets";
import { createQuestionnaire, previewQuestionnaire, type FileProblem, type FormPreview, type QuestionnaireDetail } from "./transport";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

type Field = "title" | "requester" | "file" | "dueOn";

const isPdf = (file: File) => file.name.toLowerCase().endsWith(".pdf") || file.type === "application/pdf";

/**
 * DESIGN.md pattern 2 (create form): uploads a questionnaire a customer sent. Once a file is chosen the server reads
 * its sheets without storing anything, and each sheet gets a card: whether to read it, its question column and its
 * section column and, for a file that can be given back, the columns its answers go into, as found by the column headers in
 * any app language, which the person may change. A PDF form has no columns to choose: the file field says how many
 * questions its fields ask. The text of a PDF without fields is read here and sent in its place: its tables and written
 * questions get cards like those of a document, and a notice names the pages to compare.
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
  const [pdf, setPdf] = useState<{ file: File; toCompare: string[] } | null>(null);
  const reading = useRef<AbortController | null>(null);
  const [previewing, setPreviewing] = useState(false);

  useEffect(() => () => { mutation.current?.abort(); reading.current?.abort(); }, []);

  /** What the server finds in the file or, for a PDF without form fields, in the text read from its pages. */
  async function preview(chosen: File, signal: AbortSignal) {
    try {
      return { found: await previewQuestionnaire(access, await base64Of(chosen), withRequestTimeout(signal)), text: null };
    } catch (failure) {
      if (apiErrorCode(failure) !== "questionnaire_pdf_has_no_fields") throw failure;
    }
    const text = await readQuestionnairePdf(chosen, signal);
    const found = await previewQuestionnaire(access, await base64Of(text.file), withRequestTimeout(signal), { pdfText: true });
    return { found, text: { file: text.file, toCompare: text.toCompare(found.sheets) } };
  }

  async function readSheets(chosen: File) {
    reading.current?.abort();
    const controller = new AbortController();
    reading.current = controller;
    setPreviewing(true);
    try {
      const { found, text } = await preview(chosen, controller.signal);
      if (controller.signal.aborted) return;
      if (!found.form && !found.sheets.length) {
        setProblems((shown) => ({ ...shown, file: FILE_PROBLEMS.questionnaire_has_no_questions }));
        return;
      }
      setPdf(text);
      setUnfillable(found.fileProblem);
      setForm(found.form);
      setSheets(found.form ? null : found.sheets.map(asFound));
    } catch (failure) {
      if (controller.signal.aborted) return;
      const problem = failure instanceof PdfTextProblem ? failure.label : fileProblem(apiErrorCode(failure) ?? "");
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        onAuthFailure(failure);
        stopUnlessDeferred(onClose);
      } else if (failure instanceof ControlScopeError) {
        onAuthFailure();
        onClose();
      } else if (problem || (failure instanceof ApiError && failure.status === 413)) {
        setProblems((shown) => ({ ...shown, file: problem ?? FILE_PROBLEMS.payload_too_large }));
      } else if (isPdf(chosen)) {
        // Its text is only read here, so nothing can be uploaded before that worked.
        setProblems((shown) => ({ ...shown, file: "questionnaires.import.readAgain" }));
      }
      // Any other failure leaves no sheet cards: the upload then reads the sheets as the server finds them.
    } finally {
      if (reading.current === controller) {
        reading.current = null;
        setPreviewing(false);
      }
    }
  }

  // The same function on every render: a long list of questions is not drawn again while the person types a name.
  const changeSheet = useCallback((index: number, change: Partial<Sheet>) => {
    setSheets((current) => current && current.map((sheet, at) => at === index ? { ...sheet, ...change } : sheet));
    setSheetProblems(({ [index]: _changed, ...rest }) => rest);
  }, []);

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
    if (isPdf(file) && !sheets && !form) {
      // The file was chosen but could not be read: read it again, so that the person sees what was found before it is sent.
      await readSheets(file);
      return;
    }
    if (sheets?.some(withOpenSplit)) {
      // Neither dropped nor done for the person: the row says what to do.
      setSheets(sheets.map((sheet) => withOpenSplit(sheet) ?? sheet));
      return;
    }
    const choices = chosen?.map(choiceOf);

    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();
    try {
      const body = { ...input, ...(dueOn ? { dueOn } : {}), file: await base64Of(pdf?.file ?? file), ...(pdf ? { pdfText: true } : {}), fileName: file.name, ...(choices ? { sheets: choices } : {}) };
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

  const status = (field: Field) => problems[field] ? { type: "error" as const, message: t(problems[field]) } : undefined;
  const formSummary = ({ questionCount, withoutField, unnamedFields }: FormPreview) => [
    t("questionnaires.sheetQuestions", { count: questionCount, value: formatInlineCount(questionCount) }),
    !unfillable && withoutField > 0 && t("questionnaires.formWithoutField", { count: withoutField, value: formatInlineCount(withoutField) }),
    unnamedFields > 0 && t("questionnaires.formUnnamed", { count: unnamedFields, value: formatInlineCount(unnamedFields) }),
    t("questionnaires.formAsks"),
  ].filter(Boolean).join(" ");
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
            setPdf(null);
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
          <Notice
            status={pdf?.toCompare.length ? "warning" : "info"}
            title={t(pdf ? "questionnaires.comparePdf" : "questionnaires.answersAsCsv")}
            description={pdf ? (
              <TightStack>{[...pdf.toCompare, t("questionnaires.pdfAsCsv")].map((line) => <Text key={line} type="supporting">{line}</Text>)}</TightStack>
            ) : t(`questionnaires.fileProblem.${unfillable}`)}
          />
        )}
      </FormSection>
      {sheets?.map((sheet, index) => (
        <SheetSection
          key={`${index}:${sheet.preview.name}`}
          sheet={sheet}
          fileName={file?.name}
          answers={unfillable ? "none" : "fill"}
          problem={sheetProblems[index]}
          isDisabled={busy}
          index={index}
          onChange={changeSheet}
        />
      ))}
    </FormDrawer>
  );
}
