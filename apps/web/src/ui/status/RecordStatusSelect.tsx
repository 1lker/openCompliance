import { useRef } from "react";
import { DropdownMenu, DropdownMenuDivider, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";

type Transition = { label: string; onClick: (trigger: HTMLButtonElement | null) => void; variant?: "destructive" };

/** A transition can require a reason, a review, or a confirmation. Only a saved record changes the label. */
export function RecordStatusSelect({ label, value, transitions, isDisabled }: {
  label: string;
  value: string;
  transitions: Transition[];
  isDisabled?: boolean;
}) {
  const trigger = useRef<HTMLButtonElement>(null);
  return (
    <DropdownMenu
      button={{ ref: trigger, label: value, "aria-label": `${label}: ${value}`, variant: "secondary", isDisabled }}
      hasChevron
      alignment="end"
    >
      {transitions.flatMap(({ label: action, onClick, variant }, index) => [
        ...(index > 0 && variant === "destructive" ? [<DropdownMenuDivider key="divider" />] : []),
        <DropdownMenuItem key={action} label={action} variant={variant} onClick={() => onClick(trigger.current)} />,
      ])}
    </DropdownMenu>
  );
}
