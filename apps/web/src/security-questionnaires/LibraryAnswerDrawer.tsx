import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { LONG_CONTENT_MAX, TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast, useServerError } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { createAnswer, reviseAnswer, type QuestionnaireAnswer } from "./transport";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

type Field = "question" | "answer";

/** DESIGN.md pattern 2 (create form): adds an answer to the library, or edits one (`entry`). */
export default function LibraryAnswerDrawer({
  access,
  entry,
  onClose,
  onSaved,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  entry?: QuestionnaireAnswer;
  onClose: () => void;
  onSaved: (answer: QuestionnaireAnswer) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const [question, setQuestion] = useState(entry?.question ?? "");
  const [answer, setAnswer] = useState(entry?.answer ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problems, setProblems] = useState<Partial<Record<Field, string>>>({});
  const serverError = useServerError(error && t(error), problems);
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);

  useEffect(() => () => mutation.current?.abort(), []);

  function submit() {
    if (mutation.current) return;
    const input = { question: trimProgramText(question), answer: answer.trim() };
    const next: Partial<Record<Field, string>> = {};
    if (!isValidText(input.question, TEXT_MAX)) next.question = "questionnaires.writeQuestion";
    if (!isValidText(input.answer, LONG_CONTENT_MAX)) next.answer = "questionnaires.writeAnswer";
    setProblems(next);
    if (Object.keys(next).length) return;

    const key = JSON.stringify(input);
    if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();
    const signal = withRequestTimeout(controller.signal);
    const saving = entry
      ? reviseAnswer(access, entry.id, { revision: entry.revision, ...input }, signal)
      : createAnswer(access, input, requestKey.current.id, signal);
    void saving.then(
      (saved) => {
        if (controller.signal.aborted) return;
        toast.done(entry ? t("questionnaires.saved") : t("questionnaires.added"));
        onSaved(saved);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAuthFailure(failure);
          stopUnlessDeferred(onClose);
        } else if (failure instanceof ControlScopeError) {
          onAuthFailure();
          onClose();
        } else if (code === "stale_revision" || (failure instanceof ApiError && failure.status === 404)) {
          setError("questionnaires.answerChanged");
        } else if (code === "request_id_reused") {
          requestKey.current = undefined;
          setError("questionnaires.answerConflict");
        } else if (failure instanceof ApiError && failure.status === 400) {
          setError("questionnaires.invalidAnswer");
        } else {
          setError("questionnaires.saveFailed");
        }
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const status = (field: Field) => problems[field] ? { type: "error" as const, message: t(problems[field]) } : undefined;
  return (
    <FormDrawer
      title={entry ? t("questionnaires.editAnswer") : t("questionnaires.addAnswer")}
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={submit}
      cancelLabel={t("actions.cancel")}
      submitLabel={entry ? t("questionnaires.save") : t("questionnaires.addAnswer")}
      isSubmitting={busy}
      isDirty={question !== (entry?.question ?? "") || answer !== (entry?.answer ?? "")}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <TextArea
        label={t("questionnaires.question")}
        labelTooltip={t("questionnaires.questionHint")}
        value={question}
        onChange={setQuestion}
        status={status("question")}
        isDisabled={busy}
      />
      <TextArea
        label={t("questionnaires.answer")}
        value={answer}
        onChange={setAnswer}
        status={status("answer")}
        isDisabled={busy}
      />
    </FormDrawer>
  );
}
