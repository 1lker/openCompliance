import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import "../charts.css";

/**
 * Two charts side by side on the page line, with no frame (one frame level, §4.1): each with a small label title and
 * its chart under it. They stack below 40rem. A screen passes the two charts and their titles, never a width or gap.
 */
export function ChartPair({ items }: { items: readonly [ChartPairItem, ChartPairItem] }) {
  return (
    <div className="oc-chart-pair">
      {items.map((item) => (
        <section key={item.title} className="oc-chart-pair-item" aria-label={item.title}>
          <Text type="label" weight="medium">{item.title}</Text>
          {item.chart}
        </section>
      ))}
    </div>
  );
}

export type ChartPairItem = { title: string; chart: ReactNode };
