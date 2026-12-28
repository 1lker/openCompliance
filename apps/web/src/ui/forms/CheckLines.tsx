import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { useId, type ReactNode } from "react";
import "../ui.css";

/**
 * One item to take or leave with its text to read first: a checkbox with the item's name, and under it, on the name's
 * line, whatever the decision rests on. For a one-line help, use `CheckboxInput`'s own `description`.
 */
export function CheckLines({ label, value, isDisabled, onChange, children }: {
  label: string;
  value: boolean;
  isDisabled?: boolean;
  onChange: (value: boolean) => void;
  children: ReactNode;
}) {
  const linesId = useId();
  return (
    <div className="oc-check-lines">
      <CheckboxInput label={label} value={value} isDisabled={isDisabled} onChange={(next) => onChange(next)} aria-describedby={linesId} />
      <div id={linesId} className="oc-check-lines-body">{children}</div>
    </div>
  );
}

/** Text somebody wrote under its question or name, such as an answer with a comment: its line breaks and its direction are kept. */
export function KeptLines({ children }: { children: string }) {
  return <Text color="secondary"><span dir="auto" className="oc-kept-lines">{children}</span></Text>;
}
