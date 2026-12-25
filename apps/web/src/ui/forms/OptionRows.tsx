import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useId, type ReactNode } from "react";
import "./option-rows.css";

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
 * the arrow keys. The caller offers "Add" and shows what is wrong in a `MissingNote` after the rows.
 */
export function OptionRows({ label, options, marked, min, isDisabled, optionLabel, markLabel, removeLabel, onChange }: {
  label: string;
  options: readonly string[];
  /** The marked option's position; null while none is marked. */
  marked: number | null;
  /** The fewest options a question keeps. */
  min: number;
  isDisabled?: boolean;
  /** The hidden name of each option's field, from 1 ("Answer 2"). */
  optionLabel: (number: number) => string;
  markLabel: (number: number) => string;
  removeLabel: (number: number) => string;
  onChange: (options: string[], marked: number | null) => void;
}) {
  const group = useId();
  const remove = (at: number) => onChange(
    options.filter((_, index) => index !== at),
    marked === null || marked === at ? null : marked > at ? marked - 1 : marked,
  );
  return (
    <div role="radiogroup" aria-labelledby={`${group}-label`} className="oc-option-rows">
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
  );
}
