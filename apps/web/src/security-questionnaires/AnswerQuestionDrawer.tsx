import DraftAction, { useDraftingAction } from "../ai-drafting/DraftAction";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { codePointLength, isValidText } from "../shared/decoders";
import { LONG_CONTENT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast, useServerError } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { FormSection } from "../ui/forms/FormSection";
import { Notice } from "../ui/states/Notice";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { AnswerSource, languageName, LibrarySource } from "./AnswerSource";
import { opensWith } from "./choice";
import { questionnaireKeys } from "./queries";
import {
  answerQuestion, createAnswer, hasCommentPlace, listAnswers, tableNumber, type QuestionnaireAnswer, type QuestionnaireDetail, type SecurityQuestion,
} from "./transport";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

/** The choice an answer opens with, such as "Yes" in "Yes, for every account"; the person sees it before approving. */
function choiceIn(answer: string, choices: string[]): string | null {
  const text = answer.trim().toLowerCase();
  // "Yes, partially" says more than "Yes".
  const opening = choices.filter((choice) => opensWith(text, choice.toLowerCase()));
  return opening.sort((one, other) => other.length - one.length)[0] ?? null;
}

/** A cell with the header above it: "C2 (Your response)". */
function named(cell: string, header: string | null): string {
  return header ? `${cell} (${header})` : cell;
}

/**
 * DESIGN.md pattern 2 (edit form): answers one question. The answer is written, edited from a suggestion, or taken
 * from the answer library; approving it marks it ready to send, and an approved answer can be saved to the library
 * for later questionnaires. Where the customer's file has a dropdown, the choice for it is picked beside the text.
 */
export default function AnswerQuestionDrawer({
  access,
  questionnaireId,
  visitor,
  hasFile,
  question,
  onClose,
  onSaved,
  onStale,
  onAuthFailure,
  returnFocusFallbackRef,
}: {
  access: WorkspaceAccess;
  questionnaireId: string;
  visitor: boolean;
  /** Whether the answers go back into the customer's own file. */
  hasFile: boolean;
  question: SecurityQuestion;
  onClose: () => void;
  onSaved: (detail: QuestionnaireDetail, addedToLibrary: boolean) => void;
  /** Reads the question again after a save was refused because it changed. */
  onStale: () => Promise<void>;
  onAuthFailure: (error?: ApiError) => void;
  /** Takes the focus when a saved answer moved the question to another tab. */
  returnFocusFallbackRef: RefObject<HTMLElement | null>;
}) {
  const drafting = useDraftingAction(access);
  const { t } = useTranslation("privacy");
  const [answer, setAnswer] = useState(question.answer ?? "");
  /** The choice the person picked; undefined follows the text. */
  const [pickedChoice, setPickedChoice] = useState<string | null | undefined>(question.choice ?? undefined);
  /** The choice was picked in this form, so other text leaves it. */
  const [choiceByHand, setChoiceByHand] = useState(false);
  const [choiceMissing, setChoiceMissing] = useState(false);
  const [usedDraft, setUsedDraft] = useState(false);
  const [picked, setPicked] = useState<QuestionnaireAnswer | null>(null);
  const [approved, setApproved] = useState(question.state === "approved");
  const [toLibrary, setToLibrary] = useState(false);
  const [searchText, setSearchText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  /** A save was refused because someone, or a draft, answered the question first. */
  const [overtaken, setOvertaken] = useState(false);
  const [problemKey, setProblem] = useState("");
  /** The most characters the customer's form takes for this answer. */
  const fieldLimit = question.answerPlace?.kind === "field" ? question.answerPlace.maxLength : null;
  const problem = problemKey && t(problemKey, {
    limit: formatNumber(problemKey === "questionnaires.fieldLimit" && fieldLimit !== null ? fieldLimit : LONG_CONTENT_MAX),
  });
  const serverError = useServerError(error && t(error), problem ? { field: "answer", message: problem } : undefined);
  const toast = useActionToast();
  const mutation = useRef<AbortController | null>(null);
  const searchBox = useDebouncedSearch("", setSearchText);
  const library = useQuery({
    queryKey: questionnaireKeys.answerPick(access, searchText),
    queryFn: ({ signal }) => listAnswers(access, searchText, null, withRequestTimeout(signal)),
    enabled: searchText !== "",
  });

  useEffect(() => () => mutation.current?.abort(), []);

  const typed = answer.trim();
  const { choices, answerPlace } = question;
  const choice = pickedChoice === undefined ? choiceIn(typed, choices) : pickedChoice;
  /** Text that says another choice than the saved one takes it along: "No" does not go out with "Yes". */
  function writeAnswer(text: string) {
    const said = choiceIn(typed, choices);
    if (!choiceByHand && choiceIn(text.trim(), choices) !== null && (said === null || said === choice)) setPickedChoice(undefined);
    setAnswer(text);
  }

  const fromLibrary = picked !== null && typed === picked.answer.trim();

  // Text the question's stored source does not back: a draft made here, or words written before another answer came.
  const ownText = usedDraft || (overtaken && typed !== question.answer?.trim());

  const canAddToLibrary = approved && typed !== "" && !fromLibrary && (ownText || question.source !== "library");

  function submit() {
    if (mutation.current) return;
    if (typed !== "" && !isValidText(typed, LONG_CONTENT_MAX)) {
      setProblem("questionnaires.answerLength");
      return;
    }
    if (approved && fieldLimit !== null && codePointLength(typed) > fieldLimit) {
      setProblem("questionnaires.fieldLimit");
      return;
    }
    if (approved && choices.length > 0 && choice === null) {
      setProblem("");
      setChoiceMissing(true);
      return;
    }
    if (approved && typed === "" && choice === null) {
      setProblem("questionnaires.answerRequired");
      return;
    }
    setProblem("");
    const controller = new AbortController();
    mutation.current = controller;
    setBusy(true);
    setError("");
    serverError.submitted();
    const signal = withRequestTimeout(controller.signal);
    const input = fromLibrary && picked
      ? { choice, revision: question.revision, libraryAnswerId: picked.id, approved }
      : { choice, revision: question.revision, answer: typed === "" ? null : typed, approved, clearSource: ownText || undefined };
    const addToLibrary = toLibrary && canAddToLibrary;
    void answerQuestion(access, questionnaireId, question.position, input, signal).then(
      async (detail) => {
        if (controller.signal.aborted) return;
        let added = false;
        if (addToLibrary) {
          added = await createAnswer(access, { question: question.question, answer: typed }, createRequestId(), signal)
            .then(() => true, () => false);
          if (!added) toast.failed(t("questionnaires.libraryAddFailed"));
        }
        onSaved(detail, added);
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
        } else if (code === "stale_revision" || code === "questionnaire_completed") {
          await onStale();
          if (controller.signal.aborted) return;
          setOvertaken(true);
          setError(code === "stale_revision" ? "questionnaires.overtaken" : "questionnaires.completed");
        } else if (failure instanceof ApiError && failure.status === 404 && picked) {
          setError("questionnaires.archived");
        } else {
          setError("questionnaires.saveFailed");
        }
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  /** Where the approved answer goes in the customer's file. */
  function goesInto() {
    if (!answerPlace) return t("questionnaires.noCell");
    if (answerPlace.kind === "below") {
      return answerPlace.heading ? t("questionnaires.goesBelowUnder", { heading: answerPlace.heading }) : t("questionnaires.goesBelow");
    }
    if (answerPlace.kind === "table_cell") {
      const number = tableNumber(answerPlace.table);
      const place = t("questionnaires.goesIntoTable", {
        table: number ? t("questionnaires.tableNumber", { number }) : answerPlace.table,
        row: named(formatNumber(answerPlace.row), answerPlace.header),
      });
      return choices.length > 0 && answerPlace.commentHeader
        ? `${place}. ${t("questionnaires.textIntoComment", { comment: answerPlace.commentHeader })}` : place;
    }
    if (answerPlace.kind === "field") {
      return [
        t("questionnaires.goesIntoField", { page: formatNumber(answerPlace.page) }),
        fieldLimit !== null && t("questionnaires.fieldTakes", { limit: formatNumber(fieldLimit) }),
        choices.length === 0 && t("questionnaires.fieldCutsOff"),
      ].filter(Boolean).join(" ");
    }
    const { sheet, commentCell } = answerPlace;
    const cell = named(answerPlace.cell, answerPlace.header);
    const place = choices.length > 0 && commentCell
      ? t("questionnaires.goesIntoBoth", { sheet, cell, comment: named(commentCell, answerPlace.commentHeader) })
      : t("questionnaires.goesInto", { sheet, cell });
    return answerPlace.hidden ? `${place} ${t("questionnaires.cellHidden")}` : place;
  }

  const results = library.data?.items ?? [];
  return (
    <FormDrawer
      title={question.section ? question.section : t("questionnaires.questionNumber", { position: formatInlineCount(question.position) })}
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      returnFocusFallbackRef={returnFocusFallbackRef}
      onSubmit={submit}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("questionnaires.save")}
      isSubmitting={busy}
      isDirty={answer !== (question.answer ?? "") || (question.choice ?? undefined) !== pickedChoice || approved !== (question.state === "approved")}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <FormSection title={t("questionnaires.question")}>
        <Text><bdi>{question.question}</bdi></Text>
        {hasFile && (
          <Text type="supporting" color="secondary">
            {goesInto()}
          </Text>
        )}
        <TextInput
          label={t("questionnaires.findAnswer")}
          type="search"
          enterKeyHint="search"
          placeholder={t("questionnaires.findHint")}
          value={searchBox.draft}
          onChange={searchBox.onChange}
          onKeyDown={searchBox.onKeyDown}
          isOptional
          isDisabled={busy}
        />
        {searchText !== "" && (results.length > 0 ? (
          <RadioList
            label={t("questionnaires.libraryAnswers")}
            isLabelHidden
            value={picked?.id ?? ""}
            isDisabled={busy}
            onChange={(id) => {
              const chosen = results.find((entry) => entry.id === id) ?? null;
              setPicked(chosen);
              if (chosen) {
                setAnswer(chosen.answer);
                setPickedChoice(undefined);
                setChoiceByHand(false);
              }
            }}
          >
            {results.map((entry) => (
              <RadioListItem key={entry.id} value={entry.id} label={entry.question} description={entry.answer} />
            ))}
          </RadioList>
        ) : library.isFetched && (
          <Text type="supporting" color="secondary" role="status">{t("questionnaires.noResults")}</Text>
        ))}
      </FormSection>
      <FormSection title={t("questionnaires.answer")} description={drafting.available ? t(visitor ? "aiDraft.visitorIntro" : "aiDraft.intro") : undefined}
        actions={drafting.visible && (
          <DraftAction drafting={drafting} visitor={visitor} key={question.position} access={access} input={{ question: question.question }} busy={busy}
            onScopeFailure={() => { onAuthFailure(); onClose(); }}
            onAccept={(text) => {
              setAnswer(text);
              setPickedChoice(undefined);
              setChoiceByHand(false);
              setUsedDraft(true);
              setPicked(null);
              setApproved(false);
              setToLibrary(false);
              setProblem("");
              setError("");
            }} />
        )}>
        {choices.length > 0 && (
          <Selector
            label={t("questionnaires.choice")}
            labelTooltip={t("questionnaires.choiceHint")}
            hasClear
            options={choices.map((option) => ({ value: option, label: option }))}
            value={choice}
            placeholder={t("questionnaires.chooseChoice")}
            status={choiceMissing && choice === null ? { type: "error", message: t("questionnaires.choiceRequired") } : undefined}
            isOptional={!approved}
            isDisabled={busy}
            onChange={(option) => {
              // Text that is only the choice before it does not stay beside another one.
              if (option !== null && typed === choice) setAnswer("");
              setPickedChoice(option);
              setChoiceByHand(true);
            }}
          />
        )}
        <TextArea
          label={t("questionnaires.answer")}
          value={answer}
          onChange={writeAnswer}
          isOptional={!approved || choice !== null}
          status={problem ? { type: "error", message: problem } : undefined}
          isDisabled={busy}
        />
        {choices.length > 0 && answerPlace && !hasCommentPlace(answerPlace) && typed !== "" && typed !== choice && (
          <Notice status="info" title={t("questionnaires.choiceOnly")} description={t("questionnaires.choiceOnlyHint")} />
        )}
        {answerPlace && answerPlace.kind !== "below" && answerPlace.replaces && (
          <Notice status="warning" description={answerPlace.replaces}
            title={answerPlace.kind === "cell" ? t("questionnaires.replacesText", { cell: answerPlace.cell })
              : t(answerPlace.kind === "field" ? "questionnaires.replacesFieldText" : "questionnaires.replacesDocumentText")} />
        )}
        {overtaken && question.answer && typed !== question.answer.trim() && (
          <Notice status="info" title={t("questionnaires.savedMeanwhile")} description={question.answer} />
        )}
        {question.answerLanguage && typed === question.answer?.trim() && (
          <Notice status="warning" title={t("questionnaires.otherLanguage")}
            description={t("questionnaires.otherLanguageHint", { language: languageName(question.answerLanguage) })} />
        )}
        {fromLibrary && picked ? (
          <LibrarySource title={picked.question} origin={picked.origin} />
        ) : typed !== "" && !ownText && <AnswerSource question={question} />}
        <CheckboxInput
          label={t("questionnaires.approval")}
          description={t("questionnaires.approvedHint")}
          value={approved}
          onChange={setApproved}
          isDisabled={busy}
        />
        {canAddToLibrary && (
          <CheckboxInput
            label={t("questionnaires.addToLibrary")}
            description={t("questionnaires.addHint")}
            value={toLibrary}
            onChange={setToLibrary}
            isDisabled={busy}
          />
        )}
      </FormSection>
    </FormDrawer>
  );
}
