import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";

type Transition = { label: string; onClick: () => void; variant?: "destructive" };

/** A transition can require a reason, a review, or a confirmation. Only a saved record changes the label. */
export function RecordStatusSelect({ label, value, transitions, isDisabled }: {
  label: string;
  value: string;
  transitions: Transition[];
  isDisabled?: boolean;
}) {
  return (
    <DropdownMenu
      button={{ label: value, "aria-label": `${label}: ${value}`, variant: "secondary", isDisabled }}
      hasChevron
      alignment="end"
    >
      {transitions.map((transition) => <DropdownMenuItem key={transition.label} {...transition} />)}
    </DropdownMenu>
  );
}
