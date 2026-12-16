import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { isValidText } from "../shared/decoders";
import { LONG_CONTENT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast, useServerError } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { questionnaireKeys } from "./queries";
import {
  answerQuestion, createAnswer, listAnswers, type QuestionnaireAnswer, type QuestionnaireDetail, type SecurityQuestion,
} from "./transport";

/** Where a suggested answer came from, in words. */
export function sourceText(question: SecurityQuestion): string | undefined {
  if (question.source === "library") {
    return question.sourceTitle ? `From the answer library: ${question.sourceTitle}` : "From the answer library";
  }
  if (question.source === "policy") {
    const revision = question.sourcePolicyRevision ? `, revision ${question.sourcePolicyRevision}` : "";
    return question.sourceTitle ? `From the policy ${question.sourceTitle}${revision}` : "From a published policy";
  }
  return undefined;
}

/**
 * DESIGN.md pattern 2 (edit form): answers one question. The answer is written, edited from a suggestion, or taken
 * from the answer library; approving it marks it ready to send, and an approved answer can be saved to the library
 * for later questionnaires.
 */
export default function AnswerQuestionDrawer({
  access,
  questionnaireId,
  question,
  onClose,
  onSaved,
  onStale,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  questionnaireId: string;
  question: SecurityQuestion;
  onClose: () => void;
  onSaved: (detail: QuestionnaireDetail, addedToLibrary: boolean) => void;
  onStale: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [answer, setAnswer] = useState(question.answer ?? "");
  const [picked, setPicked] = useState<QuestionnaireAnswer | null>(null);
  const [approved, setApproved] = useState(question.state === "approved");
  const [toLibrary, setToLibrary] = useState(false);
  const [searchText, setSearchText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problem, setProblem] = useState("");
  const serverError = useServerError(error, problem ? { field: "answer", message: problem } : undefined);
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
  const fromLibrary = picked !== null && typed === picked.answer.trim();

  function submit() {
    if (mutation.current) return;
    if (typed !== "" && !isValidText(typed, LONG_CONTENT_MAX)) {
      setProblem(`Keep the answer under ${LONG_CONTENT_MAX.toLocaleString("en-US")} characters.`);
      return;
    }
    if (approved && typed === "") {
      setProblem("Write an answer before approving it.");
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
      ? { revision: question.revision, libraryAnswerId: picked.id, approved }
      : { revision: question.revision, answer: typed === "" ? null : typed, approved };
    const addToLibrary = toLibrary && approved && !fromLibrary && question.source !== "library";
    void answerQuestion(access, questionnaireId, question.position, input, signal).then(
      async (detail) => {
        if (controller.signal.aborted) return;
        let added = false;
        if (addToLibrary) {
          added = await createAnswer(access, { question: question.question, answer: typed }, createRequestId(), signal)
            .then(() => true, () => false);
          if (!added) toast.failed("The answer is saved, but it could not be added to the library.");
        }
        onSaved(detail, added);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        const code = apiErrorCode(failure);
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          onAuthFailure(failure);
          onClose();
        } else if (failure instanceof ControlScopeError) {
          onAuthFailure();
          onClose();
        } else if (code === "stale_revision" || code === "questionnaire_completed") {
          onStale();
        } else if (failure instanceof ApiError && failure.status === 404 && picked) {
          setError("That library answer was archived. Choose another or write the answer.");
        } else {
          setError("Could not save the answer. Try again.");
        }
      },
    ).finally(() => {
      if (mutation.current === controller) mutation.current = null;
      if (!controller.signal.aborted) setBusy(false);
    });
  }

  const source = fromLibrary && picked ? `From the answer library: ${picked.question}` : sourceText(question);
  const results = library.data?.items ?? [];
  return (
    <FormDrawer
      title={question.section ? question.section : `Question ${question.position}`}
      size="wide"
      onClose={() => { if (!mutation.current) onClose(); }}
      onSubmit={submit}
      submitLabel="Save"
      isSubmitting={busy}
      isDirty={answer !== (question.answer ?? "") || approved !== (question.state === "approved")}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <FormSection title="Question">
        <Text><bdi>{question.question}</bdi></Text>
        <TextInput
          label="Find in the answer library"
          type="search"
          enterKeyHint="search"
          placeholder="Words from the question or the answer"
          value={searchBox.draft}
          onChange={searchBox.onChange}
          onKeyDown={searchBox.onKeyDown}
          isDisabled={busy}
        />
        {searchText !== "" && (results.length > 0 ? (
          <RadioList
            label="Library answers"
            isLabelHidden
            value={picked?.id ?? ""}
            isDisabled={busy}
            onChange={(id) => {
              const chosen = results.find((entry) => entry.id === id) ?? null;
              setPicked(chosen);
              if (chosen) setAnswer(chosen.answer);
            }}
          >
            {results.map((entry) => (
              <RadioListItem key={entry.id} value={entry.id} label={entry.question} description={entry.answer} />
            ))}
          </RadioList>
        ) : library.isFetched && (
          <Text type="supporting" color="secondary">No library answer has these words.</Text>
        ))}
      </FormSection>
      <FormSection title="Answer">
        <TextArea
          label="Answer"
          description={source}
          value={answer}
          onChange={setAnswer}
          status={problem ? { type: "error", message: problem } : undefined}
          isDisabled={busy}
        />
        <CheckboxInput
          label="Approved"
          description="Reviewed and ready to send. Only approved answers are exported."
          value={approved}
          onChange={setApproved}
          isDisabled={busy}
        />
        {approved && !fromLibrary && question.source !== "library" && (
          <CheckboxInput
            label="Add to the answer library"
            description="Later questionnaires that ask the same get this answer suggested."
            value={toLibrary}
            onChange={setToLibrary}
            isDisabled={busy}
          />
        )}
      </FormSection>
    </FormDrawer>
  );
}
