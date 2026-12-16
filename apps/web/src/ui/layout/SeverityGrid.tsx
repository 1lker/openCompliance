import type { ReactNode } from "react";
import { Text } from "@astryxdesign/core/Text";
import { SeverityCell, type Severity } from "./SeverityCell";
import "../ui.css";

export type SeverityGridRow = {
  key: string;
  header: ReactNode;
  cells: { key: string; severity?: Severity; content?: ReactNode }[];
};

/**
 * A grid ranked by severity (the risk matrix; a tier or severity grid elsewhere may reuse it): a real table whose
 * first column names each row and whose other columns share the rest equally, with the cells a short gap apart and
 * each drawn as a `SeverityCell` (DESIGN.md, "Severity colour"). `corner` names the rows' axis (`Likelihood`) and
 * `columnAxis`, when given, names the columns' axis in a header over them (`Impact`), so neither axis is a riddle of
 * bare numbers; `isCompact` narrows the row-name column for a phone, where the row headers should say only their score.
 */
export function SeverityGrid({ label, corner, columnAxis, columns, rows, isCompact = false }: {
  label: string;
  corner: ReactNode;
  columnAxis?: ReactNode;
  columns: { key: string; header: ReactNode }[];
  rows: SeverityGridRow[];
  isCompact?: boolean;
}) {
  return (
    <table className="oc-severity-grid" aria-label={label} data-compact={isCompact ? "true" : undefined}>
      <colgroup>
        <col className="oc-severity-grid-axis" />
        {columns.map((column) => <col key={column.key} />)}
      </colgroup>
      <thead>
        {columnAxis !== undefined && (
          <tr className="oc-severity-grid-axis-row">
            <td />
            <th scope="colgroup" colSpan={columns.length}>{columnAxis}</th>
          </tr>
        )}
        <tr>
          <th scope="col">{corner}</th>
          {columns.map((column) => <th key={column.key} scope="col">{column.header}</th>)}
        </tr>
      </thead>
      <tbody>
        {rows.map((row) => (
          <tr key={row.key}>
            <th scope="row">{row.header}</th>
            {row.cells.map((cell) => (
              <td key={cell.key}><SeverityCell severity={cell.severity}>{cell.content}</SeverityCell></td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * The key to a severity grid's colours, one swatch and word per step, so the colour is never the only thing that says
 * a cell's band (DESIGN.md, "Severity colour"). One legend serves every grid it sits under.
 */
export function SeverityLegend({ label, steps }: { label: string; steps: { severity: Severity; label: string }[] }) {
  return (
    <ul className="oc-severity-legend" aria-label={label}>
      {steps.map((step) => (
        <li key={step.severity}>
          <span className="oc-severity-swatch" data-severity={step.severity} aria-hidden="true" />
          <Text type="supporting" color="secondary">{step.label}</Text>
        </li>
      ))}
    </ul>
  );
}
