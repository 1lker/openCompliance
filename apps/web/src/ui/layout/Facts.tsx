import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Children, type ReactNode } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";

export type FactItem = {
  label: string;
  value: ReactNode;
};

export type FactsProps = {
  /**
   * `"page"` (default): multi-column vertical MetadataList with top labels ([T:table-page:899-903]), no frame.
   * `"peek"`: single-column MetadataList with start labels at width 96 ([T:incident-console:461]), stacking below 640 px.
   */
  placement?: "page" | "peek";
  "aria-label"?: string;
  items?: readonly FactItem[];
  children?: ReactNode;
};

/**
 * Record-level and connection-level facts (LAYOUT-SPEC §2 and §3, DESIGN 5.1 `RecordFacts`).
 * Renders a frameless `MetadataList` with at most five facts on one row from 1024 px and reflowing below.
 */
export function Facts({
  placement = "page",
  "aria-label": ariaLabel,
  items,
  children,
}: FactsProps) {
  const narrow = useIsNarrow();
  const isCompact = useIsCompact();
  const content = items
    ? items.map((item) => (
      <MetadataListItem key={item.label} label={item.label}>
        {item.value}
      </MetadataListItem>
    ))
    : children;

  if (placement === "peek") {
    return (
      <MetadataList
        columns="single"
        orientation="vertical"
        label={narrow ? { position: "top" } : { position: "start", width: 96 }}
        aria-label={ariaLabel}
      >
        {content}
      </MetadataList>
    );
  }

  const itemCount = items ? items.length : Children.toArray(children).length;
  const pageColumns = narrow ? "single" : (!isCompact && itemCount >= 2 && itemCount <= 5 ? itemCount : "multi");

  return (
    <MetadataList
      columns={pageColumns}
      orientation="vertical"
      label={{ position: "top" }}
      aria-label={ariaLabel}
    >
      {content}
    </MetadataList>
  );
}
