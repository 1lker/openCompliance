import type { ReactNode } from "react";
import "../ui.css";

/** The three severity steps the product rates in: the risk register's low, medium and high bands. */
export type Severity = "low" | "medium" | "high";

/**
 * One cell of a severity grid (the risk matrix): a fill from the severity ramp, the one place outside notices where
 * severity takes colour (DESIGN.md, "Severity colour"). The ramp is Astryx's translucent muted fills, so body ink keeps
 * its contrast on every step in light and dark: an empty cell is the faintest neutral (the grid's shape, nothing more),
 * low the gray fill, medium the warning fill, high the error fill. Only a cell that holds something is coloured, so the
 * colour points at what needs attention instead of painting the grid. The cell keeps one height whether it holds
 * content or not.
 */
export function SeverityCell({ severity, children }: { severity?: Severity; children?: ReactNode }) {
  return <div className="oc-severity-cell" data-severity={severity}>{children}</div>;
}
