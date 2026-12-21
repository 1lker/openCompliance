import { Field } from "@astryxdesign/core/Field";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { useId, useRef, type KeyboardEvent, type ReactNode } from "react";
import "../appearance-picker.css";

export type CardChoice = { value: string; label: string };

/**
 * A choice between a few looks, each drawn as a card with a small picture and its name: one radio group, moved through
 * with the arrow keys, the chosen card outlined in the accent with a check after its name. With `isField` the group
 * takes a form field's label above it; without, the label names the group for a screen reader only.
 */
export function ChoiceCards<T extends CardChoice>({
  label,
  labelTooltip,
  isField = false,
  isDisabled = false,
  choices,
  value,
  onChange,
  size = "md",
  render,
}: {
  label: string;
  /** Help behind an (i) after the field's label. Needs `isField`. */
  labelTooltip?: string;
  isField?: boolean;
  isDisabled?: boolean;
  choices: readonly T[];
  value: string;
  onChange: (value: T["value"]) => void;
  /** `sm` is four narrow cards to a row (a colour); `md` three (a layout). */
  size?: "md" | "sm";
  /** The card's picture. */
  render: (choice: T) => ReactNode;
}) {
  const groupRef = useRef<HTMLDivElement>(null);
  const groupId = useId();
  const labelId = useId();
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const step = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : event.key === "ArrowLeft" || event.key === "ArrowUp" ? -1 : 0;
    if (step === 0 || isDisabled) return;
    event.preventDefault();
    const index = choices.findIndex((choice) => choice.value === value);
    const next = choices[(index + step + choices.length) % choices.length]!;
    onChange(next.value);
    window.requestAnimationFrame(() => groupRef.current?.querySelector<HTMLElement>(`[data-value="${next.value}"]`)?.focus());
  }
  const group = (
    <div
      ref={groupRef}
      id={groupId}
      role="radiogroup"
      aria-label={isField ? undefined : label}
      aria-labelledby={isField ? labelId : undefined}
      aria-disabled={isDisabled || undefined}
      className="oc-choice-cards"
      data-size={size}
      onKeyDown={onKeyDown}
    >
      {choices.map((choice) => {
        const checked = choice.value === value;
        return (
          <button
            key={choice.value}
            type="button"
            role="radio"
            aria-checked={checked}
            tabIndex={checked ? 0 : -1}
            data-value={choice.value}
            className="oc-choice-card"
            disabled={isDisabled}
            onClick={() => onChange(choice.value)}
          >
            {render(choice)}
            <span className="oc-choice-card-label">
              <Text as="span" type={size === "sm" ? "supporting" : "label"}>{choice.label}</Text>
              {checked && <Icon icon="check" size="sm" />}
            </span>
          </button>
        );
      })}
    </div>
  );
  if (!isField) return group;
  return (
    <Field label={label} labelTooltip={labelTooltip} inputID={groupId} labelID={labelId} isGroupLabel isDisabled={isDisabled}>
      {group}
    </Field>
  );
}
