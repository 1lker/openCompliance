import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDialog } from "../../ui/overlay/Dialogs";
import {
  TRUST_CENTER_FAQ_ANSWER_MAX_CHARS,
  TRUST_CENTER_FAQ_QUESTION_MAX_CHARS,
  type TrustCenterFaq,
} from "../types";

type Problems = { question?: string; answer?: string };

/** What is wrong with a question and its answer, if anything. */
export function faqProblems(faq: TrustCenterFaq): Problems {
  const question = faq.question.trim();
  const answer = faq.answer.trim();
  const problems: Problems = {};
  if (!question) problems.question = "Enter a question.";
  else if (/[\r\n]/.test(question)) problems.question = "Keep the question to one line.";
  else if ([...question].length > TRUST_CENTER_FAQ_QUESTION_MAX_CHARS) {
    problems.question = `Enter up to ${TRUST_CENTER_FAQ_QUESTION_MAX_CHARS} characters.`;
  }
  if (!answer) problems.answer = "Enter an answer.";
  else if ([...answer].length > TRUST_CENTER_FAQ_ANSWER_MAX_CHARS) {
    problems.answer = `Enter up to ${TRUST_CENTER_FAQ_ANSWER_MAX_CHARS.toLocaleString("en")} characters.`;
  }
  return problems;
}

/**
 * DESIGN.md §1.6 FormDialog: one question the public page answers. Order and removal live in
 * each row's menu.
 */
export default function EditFaqDialog({
  faq,
  busy,
  error,
  onClose,
  onSubmit,
}: {
  /** Null adds a new question at the end. */
  faq: TrustCenterFaq | null;
  busy: boolean;
  error: string;
  onClose: () => void;
  onSubmit: (faq: TrustCenterFaq) => void;
}) {
  const [question, setQuestion] = useState(faq?.question ?? "");
  const [answer, setAnswer] = useState(faq?.answer ?? "");
  const [problems, setProblems] = useState<Problems>({});

  function submit() {
    if (busy) return;
    const next = faqProblems({ question, answer });
    setProblems(next);
    if (next.question || next.answer) return;
    onSubmit({ question: question.trim(), answer: answer.trim() });
  }

  return (
    <FormDialog
      isOpen
      title={faq ? "Edit question" : "Add question"}
      subtitle="Shown on the public Trust Center."
      submitLabel={faq ? "Save question" : "Add question"}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label="Question"
        value={question}
        isDisabled={busy}
        onChange={(value) => {
          setQuestion(value);
          if (problems.question) setProblems((current) => ({ ...current, question: undefined }));
        }}
        status={problems.question ? { type: "error", message: problems.question } : undefined}
      />
      <TextArea
        label="Answer"
        value={answer}
        rows={4}
        maxLength={TRUST_CENTER_FAQ_ANSWER_MAX_CHARS}
        isDisabled={busy}
        onChange={(value) => {
          setAnswer(value);
          if (problems.answer) setProblems((current) => ({ ...current, answer: undefined }));
        }}
        status={problems.answer ? { type: "error", message: problems.answer } : undefined}
      />
    </FormDialog>
  );
}
