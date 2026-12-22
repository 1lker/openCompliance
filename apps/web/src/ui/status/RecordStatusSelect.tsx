import { useRef } from "react";
import { shareMenu } from "../commandActions";
import { DropdownMenu, DropdownMenuDivider, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";

type Transition = {
  label: string;
  /** What the command menu calls it, for a label that only names the new state: there "Resolved" reads as a fact. */
  commandLabel?: string;
  onClick: (trigger: HTMLButtonElement | null) => void;
  variant?: "destructive";
};

/** A transition can require a reason, a review, or a confirmation. Only a saved record changes the label. */
export function RecordStatusSelect({ label, value, transitions, isDisabled }: {
  label: string;
  value: string;
  transitions: Transition[];
  isDisabled?: boolean;
}) {
  const trigger = useRef<HTMLButtonElement | null>(null);
  return (
    <DropdownMenu
      button={{
        ref: (node: HTMLButtonElement | null) => {
          trigger.current = node;
          shareMenu(node, transitions.map(({ label: action, commandLabel, onClick, variant }) => ({
            label: commandLabel ?? action, variant, onClick: () => onClick(trigger.current),
          })), label);
        },
        label: value, "aria-label": `${label}: ${value}`, variant: "secondary", isDisabled,
      }}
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
