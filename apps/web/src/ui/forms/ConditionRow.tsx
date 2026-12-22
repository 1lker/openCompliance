import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import type { ReactNode } from "react";
import "./condition-row.css";

/**
 * One condition of a rule built in a form: its short fields side by side (what it reads, how it compares, the value)
 * and the button that removes it. The fields wrap onto their own lines in a narrow panel; the button stays beside
 * the first one. Each field hides its label and names its row, such as "Value 2".
 */
export function ConditionRow({ children, removeLabel, onRemove, isDisabled }: {
  children: ReactNode;
  removeLabel: string;
  onRemove: () => void;
  isDisabled?: boolean;
}) {
  return (
    <div className="oc-condition-row">
      <div className="oc-condition-fields">{children}</div>
      <Button label={removeLabel} variant="ghost" isIconOnly icon={<Icon icon="close" />} tooltip={removeLabel}
        isDisabled={isDisabled} onClick={onRemove} />
    </div>
  );
}
