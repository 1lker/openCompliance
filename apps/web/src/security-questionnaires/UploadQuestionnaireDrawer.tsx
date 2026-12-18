import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { base64Of, createQuestionnaire, type QuestionnaireDetail } from "./transport";

type Field = "title" | "requester" | "file" | "dueOn";

/** What the server said about a file it could not read, in the words of the field. */
const FILE_PROBLEMS = {
  questionnaire_file_unreadable: "questionnaires.fileUnreadable",
  questionnaire_has_no_questions: "questionnaires.fileEmpty",
  questionnaire_text_too_long: "questionnaires.fileTooLong",
  import_too_large: "questionnaires.fileTooLarge",
  payload_too_large: "questionnaires.fileTooLarge",
};

function fileProblem(code: string) {
  return Object.hasOwn(FILE_PROBLEMS, code) ? FILE_PROBLEMS[code as keyof typeof FILE_PROBLEMS] : undefined;
}

/**
 * DESIGN.md pattern 2 (create form): uploads a questionnaire a customer sent. The server splits the file into
 * questions; the drawer only names it, who sent it and when it is due.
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

  useEffect(() => () => mutation.current?.abort(), []);

  async function submit() {
    if (mutation.current) return;
    const input = { title: trimProgramText(title), requester: trimProgramText(requester) };
    const next: Partial<Record<Field, string>> = {};
    if (!isValidText(input.title, TITLE_MAX) || input.title.includes("\n")) next.title = "questionnaires.invalidTitle";
    if (!isValidText(input.requester, TITLE_MAX) || input.requester.includes("\n")) next.requester = "questionnaires.invalidSender";
    if (!file) next.file = "questionnaires.chooseFile";
    if (dueOn && !isControlDate(dueOn)) next.dueOn = "questionnaires.invalidDue";
    setProblems(next);
    if (Object.keys(next).length || !file) return;

    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();
    try {
      const body = { ...input, ...(dueOn ? { dueOn } : {}), file: await base64Of(file) };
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
        onClose();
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
  return (
    <FormDrawer
      title={t("questionnaires.uploadQuestionnaire")}
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("questionnaires.upload")}
      isSubmitting={busy}
      isDirty={Boolean(title || requester || file || dueOn)}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <FileInput
        label={t("questionnaires.file")}
        labelTooltip={t("questionnaires.fileHint")}
        accept=".csv,text/csv,.xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        value={file}
        status={status("file")}
        isDisabled={busy}
        onChange={(value) => {
          const chosen = Array.isArray(value) ? value[0] ?? null : value;
          setFile(chosen);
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
    </FormDrawer>
  );
}
