import { formatCount } from "../../ui/format";
import { i18n } from "../../i18n";
import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { FormDialog } from "../../ui/overlay/Dialogs";
import {
  TRUST_CENTER_FAQ_ANSWER_MAX_CHARS,
  TRUST_CENTER_FAQ_QUESTION_MAX_CHARS,
  type TrustCenterFaq,
} from "../types";

const translate = i18n.getFixedT(null, "trust-center");

type Problems = { question?: string; answer?: string };

/** What is wrong with a question and its answer, if anything. */
export function faqProblems(faq: TrustCenterFaq): Problems {
  const question = faq.question.trim();
  const answer = faq.answer.trim();
  const problems: Problems = {};
  if (!question) problems.question = translate("faq.missingQuestion");
  else if (/[\r\n]/.test(question)) problems.question = translate("faq.line");
  else if ([...question].length > TRUST_CENTER_FAQ_QUESTION_MAX_CHARS) {
    problems.question = translate("validation.max", { max: formatCount(TRUST_CENTER_FAQ_QUESTION_MAX_CHARS) });
  }
  if (!answer) problems.answer = translate("faq.missingAnswer");
  else if ([...answer].length > TRUST_CENTER_FAQ_ANSWER_MAX_CHARS) {
    problems.answer = translate("validation.max", { max: formatCount(TRUST_CENTER_FAQ_ANSWER_MAX_CHARS) });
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
  const { t } = useTranslation("trust-center");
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
      cancelLabel={t("cancel")}
      isOpen
      title={faq ? t("faq.edit") : t("faq.add")}
      subtitle={t("visible")}
      submitLabel={faq ? t("faq.save") : t("faq.add")}
      isSubmitting={busy}
      error={error || undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <TextInput
        label={t("faq.question")}
        value={question}
        isDisabled={busy}
        onChange={(value) => {
          setQuestion(value);
          if (problems.question) setProblems((current) => ({ ...current, question: undefined }));
        }}
        status={problems.question ? { type: "error", message: problems.question } : undefined}
      />
      <TextArea
        label={t("faq.answer")}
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
