import { Button } from "@astryxdesign/core/Button";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useRef } from "react";
import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import {
  TRAINING_OPTION_MAX, TRAINING_OPTIONS_MAX, TRAINING_OPTIONS_MIN, TRAINING_QUESTION_MAX, TRAINING_QUESTIONS_MAX,
} from "../shared/limits";
import { FormSection } from "../ui/forms/FormSection";
import { OptionRows, QuestionHead, QuestionList, useFocusAfterChange } from "../ui/forms/OptionRows";
import { MissingNote } from "../ui/forms/useMissingInput";
import { ContentStack } from "../ui/layout";
import type { TrainingQuestion } from "./transport";

/** A question while it is written: no answer is marked as right yet. */
export type DraftQuestion = Omit<TrainingQuestion, "answer"> & { answer: number | null };

/** What is wrong with one question: its words or its answers. */
export type QuestionProblem = { at: number; part: "question" | "answers"; message: string };

const emptyQuestion = (): DraftQuestion => ({
  question: "", options: Array.from({ length: TRAINING_OPTIONS_MIN }, () => ""), answer: null,
});

function fits(text: string, maximum: number): boolean {
  return text !== "" && [...text].length <= maximum;
}

/** The questions as the server takes them, or the first thing that is wrong. */
export function readQuestions(drafts: readonly DraftQuestion[]): { questions: TrainingQuestion[] } | { problem: QuestionProblem } {
  const questions: TrainingQuestion[] = [];
  for (const [at, draft] of drafts.entries()) {
    const question = draft.question.trim();
    const options = draft.options.map((option) => option.trim());
    if (!fits(question, TRAINING_QUESTION_MAX)) {
      return { problem: { at, part: "question", message: translate("trainingDrawer.writeQuestion", { limit: inlineCount(TRAINING_QUESTION_MAX) }) } };
    }
    if (!options.every((option) => fits(option, TRAINING_OPTION_MAX)) || new Set(options).size < options.length) {
      return { problem: { at, part: "answers", message: translate("trainingDrawer.writeAnswers", { limit: inlineCount(TRAINING_OPTION_MAX) }) } };
    }
    if (draft.answer === null) return { problem: { at, part: "answers", message: translate("trainingDrawer.markRightAnswer") } };
    questions.push({ question, options, answer: draft.answer });
  }
  return { questions };
}

/** The questions people answer at the end of a training: each with a few answers, one of them marked as right. */
export function TrainingQuestionFields({ questions, problem, isDisabled, onChange }: {
  questions: readonly DraftQuestion[];
  problem: QuestionProblem | null;
  isDisabled: boolean;
  onChange: (questions: DraftQuestion[]) => void;
}) {
  const { t } = useTranslation("people");
  const change = (at: number, next: Partial<DraftQuestion>) =>
    onChange(questions.map((item, index) => index === at ? { ...item, ...next } : item));
  const errorAt = (at: number, part: QuestionProblem["part"]) =>
    problem?.at === at && problem.part === part ? { type: "error" as const, message: problem.message } : undefined;
  const list = useRef<HTMLDivElement>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const focusAfterChange = useFocusAfterChange();
  const focusQuestion = (at: number) => focusAfterChange(() =>
    list.current?.querySelectorAll<HTMLInputElement>(".oc-question-head input")[at] ?? addButton.current);
  const add = () => {
    focusQuestion(questions.length);
    onChange([...questions, emptyQuestion()]);
  };
  const remove = (at: number) => {
    focusQuestion(Math.min(at, questions.length - 2));
    onChange(questions.filter((_, index) => index !== at));
  };
  return (
    <FormSection
      title={t("trainingDrawer.questions")}
      description={t("trainingDrawer.questionsHint")}
      actions={questions.length < TRAINING_QUESTIONS_MAX && (
        <Button ref={addButton} label={t("trainingDrawer.addQuestion")} variant="secondary" isDisabled={isDisabled} onClick={add} />
      )}
    >
      {questions.length > 0 && (
        <QuestionList ref={list}>
          {questions.map((item, at) => {
            const number = inlineCount(at + 1);
            return (
              <ContentStack key={at}>
                <QuestionHead removeLabel={t("trainingDrawer.removeQuestion", { number })}
                  isDisabled={isDisabled} onRemove={() => remove(at)}>
                  <TextInput label={t("trainingDrawer.question", { number })} value={item.question} isDisabled={isDisabled}
                    status={errorAt(at, "question")} onChange={(question) => change(at, { question })} />
                </QuestionHead>
                <OptionRows
                  label={t("trainingDrawer.answers")}
                  options={item.options}
                  marked={item.answer}
                  min={TRAINING_OPTIONS_MIN}
                  max={TRAINING_OPTIONS_MAX}
                  note={<MissingNote status={errorAt(at, "answers")} />}
                  isDisabled={isDisabled}
                  optionLabel={(option) => t("trainingDrawer.answer", { number: inlineCount(option) })}
                  markLabel={(option) => t("trainingDrawer.answerIsRight", { number: inlineCount(option) })}
                  removeLabel={(option) => t("trainingDrawer.removeAnswer", { number: inlineCount(option) })}
                  addLabel={t("trainingDrawer.addAnswer")}
                  onChange={(options, answer) => change(at, { options, answer })}
                />
              </ContentStack>
            );
          })}
        </QuestionList>
      )}
    </FormSection>
  );
}
