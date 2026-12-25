import type { ReactNode } from "react";
import { formatCount } from "../format";
import type { FactItem } from "./Facts";
import "./record-texts.css";

/**
 * What a record says in words, one part per question it answers (its scope, its criteria, its cause). The questions
 * stand in one column and the answers in another, so a reader finds a part by its name and reads its text at the size
 * of prose. Where its room is under 32rem (a phone, a narrow pane), each name stands over its text.
 */
export function RecordTexts({ "aria-label": ariaLabel, items, children }: {
  "aria-label"?: string;
  /** The parts as data, for a record that builds its list. Otherwise the parts are `RecordText` children. */
  items?: readonly FactItem[];
  children?: ReactNode;
}) {
  return (
    <div className="oc-record-texts">
      <dl aria-label={ariaLabel}>
        {items?.map((item) => <RecordText key={item.label} label={item.label}>{item.value}</RecordText>)}
        {children}
      </dl>
    </div>
  );
}

/** One part of `RecordTexts`: its name and what the record says about it. */
export function RecordText({ label, count, children }: {
  label: string;
  /** How many records the part lists. */
  count?: number;
  children: ReactNode;
}) {
  return (
    <div className="oc-record-text">
      <dt>{label}{count !== undefined && <> <span className="oc-tab-count">{formatCount(count)}</span></>}</dt>
      <dd>{children}</dd>
    </div>
  );
}
