import { HStack } from "@astryxdesign/core/HStack";
import type { ReactNode } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import "../ui.css";

export type ActionsProps = {
  /** Horizontal alignment. Use `"end"` in drawer and dialog footers. */
  align?: "start" | "end" | "between";
  /** When set, stretches action buttons across the row below the named breakpoint. */
  stretchBelow?: "narrow" | "compact";
  /** Accessible label when the action row is a named group. */
  "aria-label"?: string;
  children?: ReactNode;
};

/**
 * Buttons in one row (LAYOUT-SPEC §1 and §3): `HStack gap={2} wrap="wrap"`,
 * end-aligned in drawer and dialog footers ([B:DrawerForm], [T:detail-page:242]).
 */
export function Actions({
  align = "start",
  stretchBelow,
  "aria-label": ariaLabel,
  children,
}: ActionsProps) {
  const narrow = useIsNarrow();
  const compact = useIsCompact();
  const stretched = (stretchBelow === "narrow" && narrow) || (stretchBelow === "compact" && compact);

  return (
    <HStack
      gap={2}
      wrap="wrap"
      vAlign="center"
      justify={align}
      aria-label={ariaLabel}
      className={stretched ? "oc-actions oc-actions-stretched" : "oc-actions"}
    >
      {children}
    </HStack>
  );
}
