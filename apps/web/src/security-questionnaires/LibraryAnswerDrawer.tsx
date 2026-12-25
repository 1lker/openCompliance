import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { findInPages } from "../data/findInPages";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText, trimProgramText } from "../shared/decoders";
import { LONG_CONTENT_MAX, TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import type { SavedField } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast, useServerError } from "../ui/feedback";
import { SavedChangesNotice } from "../ui/forms/SavedChangesNotice";
import { rereadFailure, useNewerRecord } from "../ui/forms/useNewerRecord";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { InlineFacts } from "../ui/layout";
import { OriginText } from "./AnswerSource";
import { createAnswer, listAnswers, reviseAnswer, type QuestionnaireAnswer } from "./transport";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

type Field = "question" | "answer";
type AnswerValues = Record<Field, string>;

/** DESIGN.md pattern 2 (create form): adds an answer to the library, or edits one (`entry`). */
export default function LibraryAnswerDrawer({
  access,
  entry: opened,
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
  // The answer as the form opened it: a background refresh must not move the revision a save is made on.
  const [entry, setEntry] = useState(opened);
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

  const changedFields: SavedField<AnswerValues>[] = [
    { key: "question", label: t("questionnaires.question"), show: (shown) => shown.question },
    { key: "answer", label: t("questionnaires.answer"), show: (shown) => shown.answer },
  ];
  const newer = useNewerRecord<AnswerValues>({
    record: entry,
    valuesOf: () => ({ question: entry?.question ?? "", answer: entry?.answer ?? "" }),
    draft: { question, answer },
    fields: changedFields,
    apply: (merged) => {
      setQuestion(merged.question);
      setAnswer(merged.answer);
    },
    isBusy: busy,
    hasError: error !== "",
    resend: submit,
  });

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
    newer.onSave();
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
      async (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAuthFailure(failure);
          stopUnlessDeferred(onClose);
        } else if (failure instanceof ControlScopeError) {
          onAuthFailure();
          onClose();
        } else if (code === "stale_revision" && entry) {
          const latest = await findInPages((before) => listAnswers(access, "", before, withRequestTimeout(controller.signal)),
            (candidate) => candidate.id === entry.id).catch(rereadFailure(onAuthFailure));
          if (controller.signal.aborted || latest === null) return;
          if (latest && latest.revision > entry.revision) setEntry(latest);
          else setError("questionnaires.answerChanged");
        } else if (failure instanceof ApiError && failure.status === 404) {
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
      subtitle={entry?.origin && <InlineFacts items={[<OriginText key="origin" origin={entry.origin} />, <bdi key="file">{entry.origin.givenInFile}</bdi>]} />}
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
      {newer.changes.length > 0 && <SavedChangesNotice changes={newer.changes} />}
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
