import type { ReactNode } from "react";
import "./record-texts.css";

/**
 * What a record says in words, one part per question it answers (its scope, its criteria, its cause). The questions
 * stand in one column and the answers in another, so a reader finds a part by its name and reads its text at the size
 * of prose. Where its room is under 32rem (a phone, a narrow pane), each name stands over its text.
 */
export function RecordTexts({ "aria-label": ariaLabel, children }: { "aria-label"?: string; children?: ReactNode }) {
  return (
    <div className="oc-record-texts">
      <dl aria-label={ariaLabel}>{children}</dl>
    </div>
  );
}

/** One part of `RecordTexts`: its name and what the record says about it. */
export function RecordText({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="oc-record-text">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}
