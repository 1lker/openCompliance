import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Children, Fragment, isValidElement, type ReactNode } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";

export type FactItem = {
  label: string;
  value: ReactNode;
};

export type FactsProps = {
  /**
   * `"page"` (default): multi-column vertical MetadataList with top labels ([T:table-page:899-903]), no frame.
   * `"pane"`: auto-reflowing multi-column vertical MetadataList with top labels ([T:table-page:899-903],
   * `columns="multi"`), for split-view detail panes where fixed 4–5 equal columns would cramp labels and values;
   * stacks below 640 px.
   * `"peek"`: single-column MetadataList with start labels at width 96 ([T:incident-console:461]), stacking below 640 px.
   * `"stack"`: single-column vertical MetadataList with top labels at every width, for narrow panes, drawers, dialogs,
   * and wide multi-line detail facts.
   */
  placement?: "page" | "pane" | "peek" | "stack";
  "aria-label"?: string;
  items?: readonly FactItem[];
  children?: ReactNode;
};

function countFactChildren(nodes: ReactNode): number {
  let count = 0;
  Children.forEach(nodes, (child) => {
    if (child === null || child === undefined || typeof child === "boolean" || child === "") return;
    if (isValidElement<{ children?: ReactNode }>(child) && child.type === Fragment) {
      count += countFactChildren(child.props.children);
      return;
    }
    count += 1;
  });
  return count;
}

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

  if (placement === "stack") {
    return (
      <MetadataList
        columns="single"
        orientation="vertical"
        label={{ position: "top" }}
        aria-label={ariaLabel}
      >
        {content}
      </MetadataList>
    );
  }

  if (placement === "pane") {
    const itemCount = items ? items.length : countFactChildren(children);
    return (
      <MetadataList
        columns={narrow || itemCount <= 1 ? "single" : "multi"}
        orientation="vertical"
        label={{ position: "top" }}
        aria-label={ariaLabel}
      >
        {content}
      </MetadataList>
    );
  }

  const itemCount = items ? items.length : countFactChildren(children);
  const pageColumns = narrow || itemCount <= 1
    ? "single"
    : (!isCompact && itemCount <= 5 ? itemCount : "multi");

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
