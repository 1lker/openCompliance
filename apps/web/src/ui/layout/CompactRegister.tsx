import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { formatDateTime } from "../format";
import { RelativeTime } from "../DateText";
import "../ui.css";

/** Measure the actual labels, icons and padding after translation, including the column heading. */
export function useStatusColumnWidth(initial: number, contentKey: string) {
  const tableRef = useRef<HTMLTableElement>(null);
  // A skeleton can be much narrower than its replacement. Reserve the standard column
  // until the new labels are measured, before the register decides whether it must stack.
  const [measurement, setMeasurement] = useState({ key: contentKey, width: initial });
  useLayoutEffect(() => {
    const table = tableRef.current;
    if (!table) return;
    const measure = () => {
      let widest = 0;
      for (const content of table.querySelectorAll<HTMLElement>(".oc-compact-status")) {
        const cell = content.closest("td,th");
        if (!cell || cell.closest("tr")?.cells.length === 1) continue;
        const style = getComputedStyle(cell);
        widest = Math.max(widest, content.getBoundingClientRect().width
          + parseFloat(style.paddingInlineStart) + parseFloat(style.paddingInlineEnd));
      }
      if (!widest) return;
      const width = Math.ceil(widest);
      setMeasurement((previous) => previous.key === contentKey && previous.width === width
        ? previous : { key: contentKey, width });
    };
    measure();
    const resize = new ResizeObserver(measure);
    resize.observe(table);
    for (const content of table.querySelectorAll(".oc-compact-status")) resize.observe(content);
    return () => resize.disconnect();
  });
  return { tableRef, width: measurement.key === contentKey ? measurement.width : initial };
}

export function CompactStatus({ children, reason }: { children: ReactNode; reason?: string | null }) {
  return (
    <div className="oc-compact-status" title={reason || undefined}>
      {children}
      {reason && <VisuallyHidden>{reason}</VisuallyHidden>}
    </div>
  );
}

/** A primary date target inside a register, distinct from a link to the test in its first cell. */
export function CompactDate({ value, children }: { value: string; children?: ReactNode }) {
  return (
    <span className="oc-compact-date" data-oc-row-primary={children ? "true" : undefined} title={formatDateTime(value)}>
      {children ?? <RelativeTime value={value} isCompact />}
    </span>
  );
}

export function CompactRow({ title, detail, actions, meta }: {
  title: ReactNode;
  detail?: string;
  actions?: ReactNode;
  meta?: ReactNode;
}) {
  const fact = detail && <span className="oc-compact-fact" title={detail}>{detail}</span>;
  return (
    <div className="oc-compact-row">
      <div className="oc-compact-line">
        {title}
        {actions}
        {!meta && fact}
      </div>
      {meta && <div className="oc-compact-line oc-compact-meta">{meta}{fact}</div>}
    </div>
  );
}
