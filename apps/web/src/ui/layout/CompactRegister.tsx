import { createContext, useCallback, useContext, useId, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { keepWholeUnitsInNode, useInWideRegister } from "../wholeUnits";
import { COMPACT_BREAKPOINT_PX } from "../breakpoints";
import { formatDateTime } from "../format";
import { RelativeTime } from "../DateText";
import "../ui.css";

type ReportWidth = (id: string, width?: number) => void;
const Report = createContext<ReportWidth | undefined>(undefined);
const Widest = createContext(0);

/** Align the result column across the tables of one connection. */
export function StatusColumnScope({ children }: { children: ReactNode }) {
  const [widths, setWidths] = useState(() => new Map<string, number>());
  const report = useCallback<ReportWidth>((id, width) => {
    setWidths((current) => {
      if (current.get(id) === width) return current;
      const next = new Map(current);
      if (width === undefined) next.delete(id);
      else next.set(id, width);
      return next;
    });
  }, []);
  return (
    <Report.Provider value={report}>
      <Widest.Provider value={Math.max(0, ...widths.values())}>{children}</Widest.Provider>
    </Report.Provider>
  );
}

/** Remeasure when the set of labels changes, or when fonts or responsive layout resize the table. */
export function useCompactRegisterLayout(initial: number, contentKey: string) {
  const id = useId();
  const report = useContext(Report);
  const widest = useContext(Widest);
  const tableRef = useRef<HTMLTableElement>(null);
  const [hasActionSpace, setHasActionSpace] = useState(false);
  const [measurement, setMeasurement] = useState({ key: contentKey, width: initial });
  useLayoutEffect(() => {
    const table = tableRef.current;
    if (!table) return;
    const measure = () => {
      // Use the table box because the rail can leave a desktop window with a tablet-sized register.
      setHasActionSpace(table.clientWidth >= COMPACT_BREAKPOINT_PX);
      let measured = 0;
      for (const content of table.querySelectorAll<HTMLElement>(".oc-compact-status")) {
        const cell = content.closest("td,th");
        if (!cell || cell.closest("tr")?.cells.length === 1) continue;
        const style = getComputedStyle(cell);
        measured = Math.max(measured, content.getBoundingClientRect().width
          + parseFloat(style.paddingInlineStart) + parseFloat(style.paddingInlineEnd));
      }
      if (!measured) return;
      const width = Math.ceil(measured);
      report?.(id, width);
      setMeasurement((previous) => previous.key === contentKey && previous.width === width
        ? previous : { key: contentKey, width });
    };
    measure();
    const resize = new ResizeObserver(measure);
    resize.observe(table);
    for (const content of table.querySelectorAll(".oc-compact-status")) resize.observe(content);
    return () => {
      resize.disconnect();
      report?.(id);
    };
  }, [contentKey, id, report]);
  return {
    tableRef,
    hasActionSpace,
    statusWidth: Math.max(widest, measurement.key === contentKey ? measurement.width : initial),
  };
}

export function CompactStatus({ children }: { children: ReactNode }) {
  return <div className="oc-compact-status">{children}</div>;
}

export function CompactDate({ value, children }: { value: string; children?: ReactNode }) {
  return (
    <span className="oc-compact-date" data-oc-row-primary={children ? "true" : undefined} title={formatDateTime(value)}>
      {children ?? <RelativeTime value={value} isCompact />}
    </span>
  );
}

/** Keep all title and supporting text visible. Long facts move below the title before it wraps. */
export function CompactRow({ title, detail, actions, meta, footer, finding }: {
  title: ReactNode;
  detail?: ReactNode;
  actions?: ReactNode;
  meta?: ReactNode;
  footer?: ReactNode;
  finding?: string;
}) {
  const wide = useInWideRegister();
  const fact = finding && <span className="oc-compact-fact">{wide ? keepWholeUnitsInNode(finding) : finding}</span>;
  return (
    <div className="oc-compact-row" data-oc-row-title="">
      <div className="oc-compact-line">
        {wide ? keepWholeUnitsInNode(title) : title}
        {actions}
        {!meta && fact}
      </div>
      {meta && <div className="oc-compact-line oc-compact-meta">{meta}{fact}</div>}
      {wide ? keepWholeUnitsInNode(detail) : detail}
      {footer && <div className="oc-compact-line oc-compact-footer">{footer}</div>}
    </div>
  );
}
