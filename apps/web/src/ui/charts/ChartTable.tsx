import type { ReactNode } from "react";
import { useFocusableScrollRegion } from "../useFocusableScrollRegion";
import "./charts.css";

export type ChartTableColumn = {
  key: string;
  header: ReactNode;
  /** `number` ends on the column's end; `spark` holds a small picture and takes the free width. */
  kind?: "text" | "number" | "spark";
};

export type ChartTableRow = { key: string; cells: readonly ReactNode[] };

/**
 * The figures of a chart as a plain table: the first cell of a row names it, a count per column. Wider than the page
 * it scrolls sideways inside its own box, with the first column in place. Not a register: its rows open nothing, sort
 * nothing and are never paged (`RegisterTable`).
 */
export function ChartTable({ label, columns, rows }: {
  label: string;
  columns: readonly ChartTableColumn[];
  rows: readonly ChartTableRow[];
}) {
  const { setScrollEl, setBodyEl } = useFocusableScrollRegion(true);
  return (
    <div className="oc-chart-table" role="region" aria-label={label} ref={setScrollEl}>
      <table aria-label={label} ref={setBodyEl}>
        <thead>
          <tr>{columns.map((column) => <th key={column.key} scope="col" data-kind={column.kind ?? "text"}>{column.header}</th>)}</tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.key}>
              {row.cells.map((cell, index) => {
                const column = columns[index];
                return index === 0
                  ? <th key={column?.key} scope="row">{cell}</th>
                  : <td key={column?.key} data-kind={column?.kind ?? "text"}>{cell}</td>;
              })}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
