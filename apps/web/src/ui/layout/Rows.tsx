import { List } from "@astryxdesign/core/List";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { VStack } from "@astryxdesign/core/VStack";
import { Children, isValidElement, type ReactNode } from "react";
import "../ui.css";

export type RowsKind = "records" | "log" | "settings";

const densityByKind = {
  records: "balanced",
  log: "compact",
  settings: "spacious",
} as const;

export type RowsProps = {
  /**
   * Collection density (LAYOUT-SPEC §3 and §5):
   * - `"records"` (default): `balanced`
   * - `"log"`: `compact` with `sm` controls ([T:incident-console:369])
   * - `"settings"`: `spacious`
   */
  kind?: RowsKind;
  listStyle?: "none" | "disc" | "decimal" | "circle";
  start?: number;
  header?: ReactNode;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  children?: ReactNode;
};

/**
 * A single-line or ListItem collection with dividers (LAYOUT-SPEC §1 and §3, [structure]).
 * Always uses `hasDividers` and `edge="flush"` so row text aligns on the content line with zero extra box.
 */
export function Rows({
  kind = "records",
  listStyle,
  start,
  header,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  children,
}: RowsProps) {
  return (
    <SizeProvider value={kind === "log" ? "sm" : null}>
      <List
        density={densityByKind[kind]}
        hasDividers
        edge="flush"
        listStyle={listStyle}
        start={start}
        header={header}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabelledBy}
      >
        {children}
      </List>
    </SizeProvider>
  );
}

/**
 * Explicit list item for `DividerRows` when each `<li>` needs its own accessible name
 * (`aria-label` or `aria-labelledby`).
 */
export function DividerRow({
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  children,
}: {
  "aria-label"?: string;
  "aria-labelledby"?: string;
  children?: ReactNode;
}) {
  return (
    <li className="oc-divider-row" aria-label={ariaLabel} aria-labelledby={ariaLabelledBy}>
      {children}
    </li>
  );
}

/**
 * A semantic list of rich multi-line entries separated by full-width `Divider`s with no outer border
 * (replaces `Panel as="ul" layout="rows"` per LAYOUT-SPEC §3 and Q2).
 */
export function DividerRows({
  as = "ul",
  kind = "records",
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  children,
}: {
  as?: "ul" | "ol";
  kind?: RowsKind;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  children?: ReactNode;
}) {
  const items = Children.toArray(children).filter((child) => child !== "");
  return (
    <SizeProvider value={kind === "log" ? "sm" : null}>
      <VStack
        as={as}
        gap={0}
        aria-label={ariaLabel}
        aria-labelledby={ariaLabelledBy}
        className="oc-divider-rows"
        data-rows-kind={kind}
      >
        {items.map((child, index) => (
          isValidElement(child) && child.type === DividerRow
            ? child
            : <li key={isValidElement(child) && child.key != null ? child.key : index} className="oc-divider-row">{child}</li>
        ))}
      </VStack>
    </SizeProvider>
  );
}

/**
 * Trailing row controls (such as a row's "⋯" MoreMenu or one quiet row action on rows without a
 * page of their own) shown on row hover and focus-within on fine-pointer desktops, and always
 * visible on coarse pointers and narrow viewports (R5).
 */
export function RowHoverActions({ children }: { children?: ReactNode }) {
  return <div className="oc-row-hover-actions">{children}</div>;
}
