import { Button, type ButtonProps } from "@astryxdesign/core/Button";

/**
 * An action that stands in a value of a record's Properties panel ("Add approver"). The column is narrow, so the
 * label is shown whole on as many lines as it needs, never cut: a longer translation wraps inside the button.
 */
export function FactAction({ label, ...button }: Omit<ButtonProps, "children">) {
  return (
    <Button {...button} label={label}>
      <span className="oc-fact-action-label">{label}</span>
    </Button>
  );
}
