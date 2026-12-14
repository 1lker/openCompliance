import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { percentOf } from "./geometry";
import "../charts.css";

export type RankedBar = {
  key: string;
  /** The row's name; may be a link to the list it counts. */
  label: ReactNode;
  /** The count with its total, in words ("2 of 78"). */
  value: ReactNode;
  /** How full the bar is: `part` of `whole`. */
  part: number;
  whole: number;
};

/**
 * A ranked list of horizontal bars (reference: "Traffic by channel"): each row is its name and its count on one line
 * and a thin bar under them, in the accent ink on a quiet track. Rows keep the order given; pass them sorted. Counts
 * carry their total, and the bar is the only percentage, so no `%` is written beside it.
 */
export function RankedBars({ items, "aria-label": ariaLabel }: { items: readonly RankedBar[]; "aria-label"?: string }) {
  return (
    <ul className="oc-ranked-bars" aria-label={ariaLabel}>
      {items.map((item) => {
        const pct = percentOf(item.part, item.whole);
        return (
          <li key={item.key} className="oc-ranked-bar">
            <span className="oc-ranked-bar-line">
              <Text>{item.label}</Text>
              <Text hasTabularNumbers color="secondary">{item.value}</Text>
            </span>
            <span className="oc-ranked-bar-track" aria-hidden="true">
              <span className="oc-ranked-bar-fill" data-empty={pct === 0 ? "true" : undefined} style={{ inlineSize: `${pct}%` }} />
            </span>
          </li>
        );
      })}
    </ul>
  );
}
