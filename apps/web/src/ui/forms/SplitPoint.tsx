import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useRef, type KeyboardEvent } from "react";
import { TightStack } from "../layout";
import "../ui.css";

/**
 * A text to split in two: the person chooses the word the second part starts with, and that part stands on the accent's
 * wash. The words are one stop for the keyboard; the arrow keys, Home and End move between them.
 */
export function SplitPoint({ label, words, value, onChange }: {
  label: string;
  /** The text in the pieces it may be split between; together they are the text. */
  words: string[];
  /** The word the second part starts with, from 1. */
  value: number;
  onChange: (word: number) => void;
}) {
  const labelId = useId();
  const group = useRef<HTMLParagraphElement>(null);
  const focusWord = (word: number) => group.current?.querySelectorAll<HTMLElement>("[role=radio]")[word - 1]?.focus();
  // It opens in place of the row whose menu had the focus.
  useEffect(() => { group.current?.querySelector<HTMLElement>("[aria-checked=true]")?.focus(); }, []);

  function onKeyDown(event: KeyboardEvent) {
    const isRtl = getComputedStyle(event.currentTarget).direction === "rtl";
    const last = words.length - 1;
    const next = { ArrowRight: value + (isRtl ? -1 : 1), ArrowLeft: value + (isRtl ? 1 : -1), ArrowDown: value + 1, ArrowUp: value - 1, Home: 1, End: last }[event.key];
    if (next === undefined) return;
    event.preventDefault();
    const word = Math.min(last, Math.max(1, next));
    onChange(word);
    focusWord(word);
  }

  return (
    <TightStack>
      <Text id={labelId} type="supporting">{label}</Text>
      <p ref={group} role="radiogroup" aria-labelledby={labelId} dir="auto" className="oc-split-point" onKeyDown={onKeyDown}>
        {words.map((word, at) => at === 0 ? <span key={at}>{word}</span> : (
          <span key={at} role="radio" aria-checked={at === value} tabIndex={at === value ? 0 : -1} data-second={at >= value || undefined}
            onClick={() => { onChange(at); focusWord(at); }}>{word}</span>
        ))}
      </p>
    </TightStack>
  );
}
