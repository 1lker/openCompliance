import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { SegmentedBar, type BarSegment } from "../SegmentedBar";
import { PartAction, type ReadinessPart } from "./ReadinessCard";
import "./readiness-card.css";

export type ReadinessRow = {
  key: string;
  /** The framework's name in words: the accessible name of its group. */
  label: string;
  mark?: ReactNode;
  name: ReactNode;
  meta?: ReactNode;
  /** The parts of `total` the bar draws: met, due soon, not met. */
  total: number;
  segments: readonly BarSegment[];
  /** The figure at the end of the bar ("6% · 3 of 43"), or words when nothing applies. */
  figure: ReactNode;
  action?: ReactNode;
  menu?: ReactNode;
  /** Rows of the framework's parts, drawn indented under it. */
  children?: readonly ReadinessRow[];
  /** The parts that can still be added, as quiet add buttons under the parts. */
  addable?: readonly ReadinessPart[];
};

function Row({ row, nested }: { row: ReadinessRow; nested?: boolean }) {
  return (
    <div className="oc-readiness-row" data-nested={nested || undefined}>
      <div className="oc-readiness-row-name">
        {row.mark && <span className="oc-readiness-card-mark">{row.mark}</span>}
        <div className="oc-readiness-card-title">
          <Text weight={nested ? undefined : "medium"} maxLines={1}>{row.name}</Text>
          {row.meta && <Text type="supporting" color="secondary" maxLines={1}>{row.meta}</Text>}
        </div>
      </div>
      <div className="oc-readiness-row-bar">
        <SegmentedBar total={Math.max(row.total, 1)} segments={row.segments} tone="muted" hasLegend={false} />
      </div>
      <div className="oc-readiness-row-figure">{row.figure}</div>
      <div className="oc-readiness-row-action">{row.action}</div>
      <div className="oc-readiness-row-menu">{row.menu}</div>
    </div>
  );
}

/**
 * The active frameworks as one list: each framework a row with its readiness drawn as a bar of met, due soon and not
 * met requirements and the figure beside it; a framework with parts lists them indented under it.
 */
export function ReadinessRows({ rows, label }: { rows: readonly ReadinessRow[]; label: string }) {
  return (
    <ul className="oc-readiness-rows" aria-label={label}>
      {rows.map((row) => (
        <li key={row.key} role="group" aria-label={row.label}>
          <Row row={row} />
          {row.children?.map((child) => <Row key={child.key} row={child} nested />)}
          {row.addable && row.addable.length > 0 && (
            <div className="oc-readiness-row-footer oc-readiness-add">
              {row.addable.map((part) => <PartAction key={part.key} part={part} />)}
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}
