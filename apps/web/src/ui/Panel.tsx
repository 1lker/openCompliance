import type { AriaAttributes, ReactNode } from "react";
import "./ui.css";

type PanelElement = "div" | "ul" | "ol" | "dl";
type PanelAria = Pick<AriaAttributes, "aria-label" | "aria-labelledby" | "aria-busy">;

/**
 * The one frame a region may draw (DESIGN.md 4.1): a bordered surface. A Panel never holds another Panel, a Card or
 * any bordered box; inside it, parts are separated by dividers.
 *
 * - `padded`: one block of content.
 * - `rows`: each child is a row, separated by a divider; the children of a `ul` or `ol` Panel are its `li` rows.
 * - `columns`: each child is a cell, in as many columns as the Panel's width allows, separated by dividers.
 * - `flush`: the content draws its own spacing, as a table does.
 */
export function Panel({
  as: Element = "div",
  layout = "padded",
  className,
  children,
  ...aria
}: {
  as?: PanelElement;
  layout?: "padded" | "rows" | "columns" | "flush";
  className?: string;
  children?: ReactNode;
} & PanelAria) {
  const classes = ["oc-panel", `oc-panel-${layout}`, className].filter(Boolean).join(" ");
  if (layout === "columns") {
    return (
      <div className={classes}>
        <Element className="oc-panel-grid" {...aria}>
          {children}
        </Element>
      </div>
    );
  }
  return (
    <Element className={classes} {...aria}>
      {children}
    </Element>
  );
}
