import { Button } from "@astryxdesign/core/Button";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { memo, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/privacy";
import { SplitPoint } from "../ui/forms/SplitPoint";
import { MissingNote } from "../ui/forms/useMissingInput";
import { Actions, ContentStack, DividerRows, FoldedRows, RowHoverActions, TightStack } from "../ui/layout";
import { RowWithAction } from "../ui/RowWithAction";
import { haveLabels, joinedWithAbove, likelySplit, splitBefore, startOf, wordsOf } from "./questionEdits";

/** The question being split: its place in the list, the word its second part starts with, and how often an upload was pressed meanwhile. */
export type Splitting = { at: number; word: number; asked: number };

/**
 * The questions read from a PDF's text, to compare them with its pages: numbered, unless they bring numbers of their own.
 * One that was cut is joined with the one above it, and two that were read as one are split. `history` holds the list
 * after each change, so that every change can be undone.
 */
export const FoundQuestions = memo(function FoundQuestions({ found, history, splitting, isDisabled, onChange }: {
  found: string[];
  history: string[][];
  splitting: Splitting | null;
  isDisabled: boolean;
  onChange: (change: { changes?: string[][]; splitting: Splitting | null }) => void;
}) {
  const { t } = useTranslation("privacy");
  const questions = history.at(-1) ?? found;
  const hasWords = useMemo(() => questions.map((question) => wordsOf(question).length > 1), [questions]);
  const isNumbered = !haveLabels(found);
  const isChanged = history.length > 0;
  const label = t(isChanged ? "questionnaires.questions" : "questionnaires.foundQuestions");
  const [isOpen, setIsOpen] = useState(false);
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

  function change(next: string[], at: number) {
    onChange({ changes: [...history, next], splitting: null });
    setFocusRow({ at });
  }

  function undo() {
    onChange({ changes: history.slice(0, -1), splitting: null });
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
        <DividerRows kind="log" isNumbered={isNumbered} as="ol" aria-label={label}>
          {questions.map((question, at) => splitting?.at === at ? (
            <TightStack key={at}>
              <SplitPoint key={asked} label={t("questionnaires.splitPoint")} words={wordsOf(question)} value={splitting.word}
                onChange={(word) => onChange({ splitting: { ...splitting, word } })} />
              <MissingNote status={asked > 0 ? { type: "error", message: t("questionnaires.splitOpen") } : undefined} />
              <Actions>
                <Button variant="secondary" label={t("actions.cancel")} onClick={() => { onChange({ splitting: null }); setFocusRow({ at }); }} />
                <Button variant="secondary" label={t("questionnaires.splitHere")} isDisabled={isDisabled}
                  onClick={() => change(splitBefore(questions, at, splitting.word), at + 1)} />
              </Actions>
            </TightStack>
          ) : (
            <RowWithAction key={at} isOnFirstLine summary={<Text><bdi>{question}</bdi></Text>} action={(
              <RowHoverActions>
                <MoreMenu
                  alignment="end"
                  label={isNumbered ? t("questionnaires.questionActions", { number: formatInlineCount(at + 1) })
                    : t("questionnaires.namedQuestionActions", { question: startOf(question) })}
                  isDisabled={isDisabled}
                  items={[
                    ...(at > 0 ? [{ label: t("questionnaires.joinAbove"), onClick: () => change(joinedWithAbove(questions, at), at - 1) }] : []),
                    ...(hasWords[at] ? [{ label: t("questionnaires.splitQuestion"),
                      onClick: () => onChange({ splitting: { at, word: likelySplit(wordsOf(question)), asked: 0 } }) }] : []),
                  ]}
                />
              </RowHoverActions>
            )} />
          ))}
        </DividerRows>
      </ContentStack>
    </FoldedRows>
  );
});
