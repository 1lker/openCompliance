import type { ReactNode } from "react";
import "../ui.css";

/** The three severity steps the product rates in: the risk register's low, medium and high bands. */
export type Severity = "low" | "medium" | "high";

/**
 * One cell of a severity grid (the risk matrix): a fill from the severity ramp, the one place outside notices where
 * severity takes colour (DESIGN.md, "Severity colour"). The ramp is Astryx's translucent muted fills, so body ink keeps
 * its contrast on every step in light and dark: low is the neutral muted fill, medium the warning fill, high the error
 * fill. The cell holds its content (a count button) or nothing, and keeps one height either way.
 */
export function SeverityCell({ severity, children }: { severity: Severity; children?: ReactNode }) {
  return <div className="oc-severity-cell" data-severity={severity}>{children}</div>;
}
