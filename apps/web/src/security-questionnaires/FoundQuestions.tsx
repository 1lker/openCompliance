import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { memo, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { TEXT_MAX } from "../shared/limits";
import { SplitPoint } from "../ui/forms/SplitPoint";
import { MissingNote } from "../ui/forms/useMissingInput";
import { Actions, ContentStack, DividerRows, FoldedRows, RowHoverActions, TightStack } from "../ui/layout";
import { RowWithAction } from "../ui/RowWithAction";
import { hasTooLong, haveLabels, joinedWithAbove, likelySplit, listed, splitBefore, startOf, wordsOf, type QuestionChanges } from "./questionEdits";

/** The question being split, and how often an upload was pressed meanwhile. */
export type Splitting = { id: string; asked: number };

/** The questions as they were found. */
const NO_CHANGES: QuestionChanges = { joined: [], splits: [] };

/** What a row asks of the list. */
type RowAction = { kind: "join" | "open" | "cancel" } | { kind: "split"; word: number };

/** A question while it is split. The word stays here until the person splits, so that choosing one draws only this row. */
function SplitRow({ words, asked, isDisabled, onAction }: {
  words: string[];
  asked: number;
  isDisabled: boolean;
  onAction: (action: RowAction) => void;
}) {
  const { t } = useTranslation("privacy");
  const [word, setWord] = useState(() => likelySplit(words));
  return (
    <TightStack>
      <SplitPoint key={asked} label={t("questionnaires.splitPoint")} words={words} value={word} onChange={setWord} />
      <MissingNote status={asked > 0 ? { type: "error", message: t("questionnaires.splitOpen") } : undefined} />
      <Actions>
        <Button variant="secondary" label={t("actions.cancel")} onClick={() => onAction({ kind: "cancel" })} />
        <Button variant="secondary" label={t("questionnaires.splitHere")} isDisabled={isDisabled} onClick={() => onAction({ kind: "split", word })} />
      </Actions>
    </TightStack>
  );
}

/** One question. A list may hold many hundreds, so a row is drawn again only when something of its own changes. */
const QuestionRow = memo(function QuestionRow({ id, text, splitting, isFirst, isTooLong, isDisabled, onAction }: {
  id: string;
  text: string;
  splitting: Splitting | null;
  isFirst: boolean;
  /** Whether it was not joined with the one above it, because the two are too long together. */
  isTooLong: boolean;
  isDisabled: boolean;
  onAction: (id: string, action: RowAction) => void;
}) {
  const { t } = useTranslation("privacy");
  const words = useMemo(() => wordsOf(text), [text]);
  if (splitting) return <SplitRow words={words} asked={splitting.asked} isDisabled={isDisabled} onAction={(action) => onAction(id, action)} />;
  return (
    <RowWithAction isOnFirstLine summary={(
      <TightStack>
        <Text><bdi>{text}</bdi></Text>
        <MissingNote status={isTooLong ? { type: "error", message: t("questionnaires.joinTooLong", { limit: formatInlineCount(TEXT_MAX) }) } : undefined} />
      </TightStack>
    )} action={(
      <RowHoverActions>
        <MoreMenu
          alignment="end"
          label={t("questionnaires.questionActions", { question: startOf(text) })}
          isDisabled={isDisabled}
          items={[
            ...(isFirst ? [] : [{ label: t("questionnaires.joinAbove"), onClick: () => onAction(id, { kind: "join" }) }]),
            ...(words.length > 1 ? [{ label: t("questionnaires.splitQuestion"), onClick: () => onAction(id, { kind: "open" }) }] : []),
          ]}
        />
      </RowHoverActions>
    )} />
  );
});

/**
 * The questions read from a PDF's text, to compare them with its pages: numbered, unless they bring numbers of their own.
 * One that was cut is joined with the one above it, and two that were read as one are split. `history` holds what
 * was joined and split after each step, so that every step can be undone.
 */
export const FoundQuestions = memo(function FoundQuestions({ found, history, splitting, isDisabled, onChange }: {
  found: string[];
  history: QuestionChanges[];
  splitting: Splitting | null;
  isDisabled: boolean;
  onChange: (change: { changes?: QuestionChanges[]; splitting: Splitting | null }) => void;
}) {
  const { t } = useTranslation("privacy");
  const isNumbered = useMemo(() => !haveLabels(found), [found]);
  const changes = history.at(-1) ?? NO_CHANGES;
  const questions = useMemo(() => listed(found, changes), [found, changes]);
  const isChanged = history.length > 0;
  const label = t(isChanged ? "questionnaires.questions" : "questionnaires.foundQuestions");
  const [isOpen, setIsOpen] = useState(false);
  const [tooLong, setTooLong] = useState<string | null>(null);
  const list = useRef<HTMLDivElement>(null);
  // The row whose menu takes the focus, once the button that had it is gone.
  const [focusRow, setFocusRow] = useState<{ at: number } | null>(null);
  useEffect(() => {
    if (focusRow) list.current?.querySelectorAll<HTMLElement>("li button[aria-haspopup=menu]")[focusRow.at]?.focus();
  }, [focusRow]);
  // An upload was pressed while a split is open: show it, and put the focus back on it.
  const asked = splitting?.asked ?? 0;
  const [shownAsked, setShownAsked] = useState(asked);
  if (shownAsked !== asked) {
    setShownAsked(asked);
    if (asked > 0) setIsOpen(true);
  }

  function change(next: QuestionChanges, at: number) {
    onChange({ changes: [...history, next], splitting: null });
    setFocusRow({ at });
  }

  function act(id: string, action: RowAction) {
    const at = questions.findIndex((other) => other.id === id);
    const question = questions[at];
    if (!question) return;
    setTooLong(null);
    if (action.kind === "open") onChange({ splitting: { id, asked: 0 } });
    else if (action.kind === "split") change(splitBefore(changes, question, action.word), at + 1);
    else if (action.kind === "join") {
      const next = joinedWithAbove(changes, question);
      if (hasTooLong(listed(found, next))) setTooLong(id);
      else change(next, at - 1);
    } else {
      onChange({ splitting: null });
      setFocusRow({ at });
    }
  }
  // The rows get one function that never changes, so that they are not drawn again with the list.
  const latest = useRef(act);
  useLayoutEffect(() => { latest.current = act; });
  const onAction = useCallback((id: string, action: RowAction) => latest.current(id, action), []);

  function undo() {
    onChange({ changes: history.slice(0, -1), splitting: null });
    setTooLong(null);
    // The button goes away with the last change.
    if (history.length === 1) setFocusRow({ at: 0 });
  }

  return (
    <FoldedRows label={label} isIndented isOpen={isOpen} onOpenChange={setIsOpen}>
      <ContentStack containerRef={list}>
        {isChanged && (
          <RowWithAction
            isOnFirstLine
            summary={<Text type="supporting" role="status">{t("questionnaires.questionChanges", { count: history.length, value: formatInlineCount(history.length) })}</Text>}
            action={<Button variant="ghost" label={t("questionnaires.undoChange")} isDisabled={isDisabled} onClick={undo} />}
          />
        )}
        <DividerRows kind="log" isLong isNumbered={isNumbered} as="ol" aria-label={label}>
          {questions.map((question, at) => (
            <QuestionRow
              key={question.id}
              id={question.id}
              text={question.text}
              splitting={splitting?.id === question.id ? splitting : null}
              isFirst={at === 0}
              isTooLong={tooLong === question.id}
              isDisabled={isDisabled}
              onAction={onAction}
            />
          ))}
        </DividerRows>
      </ContentStack>
    </FoldedRows>
  );
});
