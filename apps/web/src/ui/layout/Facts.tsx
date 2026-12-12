import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Children, Fragment, cloneElement, isValidElement, type ReactElement, type ReactNode } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import "../ui.css";

export type FactItem = {
  label: string;
  value: ReactNode;
};

export type FactsProps = {
  /**
   * `"page"` (default): multi-column vertical MetadataList with top labels ([T:table-page:899-903]), no frame.
   * Below 640 px the facts are inline "label value" pairs in one column, so five facts take about 150 px.
   * `"pane"`: auto-reflowing multi-column vertical MetadataList with top labels ([T:table-page:899-903],
   * `columns="multi"`), for split-view detail panes where fixed 4–5 equal columns would cramp labels and values;
   * inline pairs below 640 px.
   * `"peek"`: single-column MetadataList of inline "label value" pairs at every width. The label column is as wide as
   * the longest label, so a two-word label never wraps and the values share one left edge.
   * `"stack"`: single-column vertical MetadataList with top labels at every width, for narrow panes, drawers, dialogs,
   * and wide multi-line detail facts.
   * A fact whose value is empty (`null`, `undefined`, `false` or blank text) is not rendered and the facts close up.
   */
  placement?: "page" | "pane" | "peek" | "stack";
  "aria-label"?: string;
  items?: readonly FactItem[];
  children?: ReactNode;
};

/** True when a fact's value has something to show; an empty value means the fact is left out. */
function hasFactValue(value: ReactNode): boolean {
  if (value === null || value === undefined || typeof value === "boolean") return false;
  if (typeof value === "string") return value.trim() !== "";
  if (Array.isArray(value)) return value.some(hasFactValue);
  if (isValidElement<{ children?: ReactNode }>(value) && value.type === Fragment) {
    return hasFactValue(value.props.children);
  }
  return true;
}

/** The facts among `nodes` that have a value, flattened out of fragments and keyed so none collide. */
function filledFacts(nodes: ReactNode, keyPrefix = ""): ReactElement[] {
  const facts: ReactElement[] = [];
  for (const child of Children.toArray(nodes)) {
    if (!isValidElement<{ children?: ReactNode }>(child)) continue;
    if (child.type === Fragment) {
      facts.push(...filledFacts(child.props.children, `${keyPrefix}${child.key}/`));
      continue;
    }
    if (child.type === MetadataListItem && !hasFactValue(child.props.children)) continue;
    facts.push(cloneElement(child, { key: `${keyPrefix}${child.key}` }));
  }
  return facts;
}

/**
 * Record-level and connection-level facts (LAYOUT-SPEC §2 and §3, DESIGN 5.1 `RecordFacts`, facts-strip spec).
 * Renders a frameless `MetadataList` with at most five facts on one row from 1024 px and reflowing below.
 * Labels are secondary 12 px text over primary 14 px values (`.oc-facts` in `ui.css`); facts with no value are dropped.
 */
export function Facts({
  placement = "page",
  "aria-label": ariaLabel,
  items,
  children,
}: FactsProps) {
  const narrow = useIsNarrow();
  const isCompact = useIsCompact();
  const facts = items
    ? items
      .filter((item) => hasFactValue(item.value))
      .map((item) => (
        <MetadataListItem key={item.label} label={item.label}>
          {item.value}
        </MetadataListItem>
      ))
    : filledFacts(children);
  const itemCount = facts.length;
  if (itemCount === 0) return null;

  if (placement === "peek") {
    return (
      <MetadataList
        columns="single"
        orientation="vertical"
        label={{ position: "start" }}
        aria-label={ariaLabel}
        className="oc-facts"
      >
        {facts}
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
        className="oc-facts"
      >
        {facts}
      </MetadataList>
    );
  }

  if (narrow) {
    return (
      <MetadataList
        columns="single"
        orientation="vertical"
        label={{ position: "start" }}
        aria-label={ariaLabel}
        className="oc-facts"
      >
        {facts}
      </MetadataList>
    );
  }

  if (placement === "pane") {
    return (
      <MetadataList
        columns={itemCount <= 1 ? "single" : "multi"}
        orientation="vertical"
        label={{ position: "top" }}
        aria-label={ariaLabel}
        className="oc-facts"
      >
        {facts}
      </MetadataList>
    );
  }

  const pageColumns = itemCount <= 1
    ? "single"
    : (!isCompact && itemCount <= 5 ? itemCount : "multi");

  return (
    <MetadataList
      columns={pageColumns}
      orientation="vertical"
      label={{ position: "top" }}
      aria-label={ariaLabel}
      className="oc-facts"
    >
      {facts}
    </MetadataList>
  );
}
