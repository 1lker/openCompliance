import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Check, Plus } from "lucide-react";
import { useEffect, useId, useRef, type ReactNode, type Ref } from "react";
import { Actions } from "../layout";
import "./option-rows.css";

/**
 * Moves the focus once the change that was just made is on the screen: to the row that was added, or to a field that
 * is left when the pressed remove button is gone.
 */
export function useFocusAfterChange(): (find: () => HTMLElement | null | undefined) => void {
  const next = useRef<(() => HTMLElement | null | undefined) | null>(null);
  useEffect(() => {
    const find = next.current;
    next.current = null;
    find?.()?.focus();
  });
  return (find) => { next.current = find; };
}

/** The questions of a form, further apart than the parts of one question. */
export function QuestionList({ ref, children }: { ref?: Ref<HTMLDivElement>; children: ReactNode }) {
  return <div ref={ref} className="oc-question-list">{children}</div>;
}

/** The options of a question as a person reads them back, each on its own line, the right one with a check mark and `rightText`. */
export function OptionLines({ options, right, rightText }: {
  options: readonly string[];
  /** The right option's position. */
  right: number;
  rightText: (option: string) => string;
}) {
  return (
    <span role="list" className="oc-option-lines">
      {options.map((option, at) => (
        <span key={at} role="listitem" className="oc-option-line">
          <span className="oc-option-line-mark">{at === right && <Icon icon={Check} size="sm" color="inherit" />}</span>
          <bdi>{at === right ? rightText(option) : option}</bdi>
        </span>
      ))}
    </span>
  );
}

/** One question a person writes: its text field (`children`) with the button that removes the question beside the label. */
export function QuestionHead({ removeLabel, isDisabled, onRemove, children }: {
  removeLabel: string;
  isDisabled?: boolean;
  onRemove: () => void;
  children: ReactNode;
}) {
  return (
    <div className="oc-question-head">
      {children}
      <Button label={removeLabel} variant="ghost" isIconOnly icon={<Icon icon="close" />} tooltip={removeLabel}
        isDisabled={isDisabled} onClick={onRemove} />
    </div>
  );
}

/**
 * The options of one question a person writes, one of them marked as the right one: a radio before each text field, and
 * a button after it that removes the option while more than `min` stand. The radios are one group, moved through with
 * the arrow keys. "Add" follows while fewer than `max` stand, after the caller's `note` on what is wrong.
 */
export function OptionRows({ label, options, marked, min, max, note, isDisabled, optionLabel, markLabel, removeLabel, addLabel, onChange }: {
  label: string;
  options: readonly string[];
  /** The marked option's position; null while none is marked. */
  marked: number | null;
  /** The fewest options a question keeps. */
  min: number;
  /** The most options a question takes. */
  max: number;
  /** What is wrong with the options: a `MissingNote`. */
  note?: ReactNode;
  isDisabled?: boolean;
  /** The hidden name of each option's field, from 1 ("Answer 2"). */
  optionLabel: (number: number) => string;
  markLabel: (number: number) => string;
  removeLabel: (number: number) => string;
  addLabel: string;
  onChange: (options: string[], marked: number | null) => void;
}) {
  const group = useId();
  const rows = useRef<HTMLDivElement>(null);
  const focusAfterChange = useFocusAfterChange();
  const focusField = (at: number) => focusAfterChange(() =>
    rows.current?.querySelectorAll<HTMLInputElement>('.oc-option-row input:not([type="radio"])')[at]);
  const remove = (at: number) => {
    focusField(Math.min(at, options.length - 2));
    onChange(
      options.filter((_, index) => index !== at),
      marked === null || marked === at ? null : marked > at ? marked - 1 : marked,
    );
  };
  const add = () => {
    focusField(options.length);
    onChange([...options, ""], marked);
  };
  return (
    <div className="oc-option-set">
      <div ref={rows} role="radiogroup" aria-labelledby={`${group}-label`} className="oc-option-rows">
        <Text type="supporting" color="secondary" display="block" id={`${group}-label`}>{label}</Text>
        {options.map((option, at) => (
          <div key={at} className="oc-option-row">
            <input type="radio" name={group} aria-label={markLabel(at + 1)} checked={marked === at} disabled={isDisabled}
              onChange={() => onChange([...options], at)} />
            <TextInput label={optionLabel(at + 1)} isLabelHidden placeholder={optionLabel(at + 1)} value={option} isDisabled={isDisabled}
              onChange={(value) => onChange(options.map((item, index) => index === at ? value : item), marked)} />
            {options.length > min && (
              <Button label={removeLabel(at + 1)} variant="ghost" isIconOnly icon={<Icon icon="close" />}
                tooltip={removeLabel(at + 1)} isDisabled={isDisabled} onClick={() => remove(at)} />
            )}
          </div>
        ))}
      </div>
      {note}
      {options.length < max && (
        <Actions>
          <Button label={addLabel} variant="ghost" icon={<Plus />} isDisabled={isDisabled} onClick={add} />
        </Actions>
      )}
    </div>
  );
}
