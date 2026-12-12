import {
  MultiSelector,
  type MultiSelectorProps,
  type MultiSelectorSelectedItem,
} from "@astryxdesign/core/MultiSelector";
import { Selector, type SelectorProps } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { Children, cloneElement, Fragment, isValidElement, type ReactElement, type ReactNode } from "react";
import "../ui.css";

/**
 * Default trigger label for filter-bar `MultiSelector` controls: show the chosen option's own label when
 * one option is selected ("Open"), and the compact count when multiple options are checked ("2 selected").
 */
export function formatMultiFilterValue(items: readonly MultiSelectorSelectedItem[]): string {
  return items.length === 1 ? (items[0]?.label ?? "1 selected") : `${items.length} selected`;
}

function enhanceFilterChildren(nodes: ReactNode): ReactNode {
  return Children.map(nodes, (child) => {
    if (!isValidElement(child)) return child;
    if (child.type === Fragment) {
      const fragmentProps = child.props as { children?: ReactNode };
      return cloneElement(child, undefined, enhanceFilterChildren(fragmentProps.children));
    }
    if (child.type === Selector) {
      const props = child.props as SelectorProps;
      if (props.variant === undefined) {
        return cloneElement(child as ReactElement<SelectorProps>, {
          variant: "ghost",
        });
      }
    }
    if (child.type === MultiSelector) {
      const props = child.props as MultiSelectorProps;
      const patch: Partial<MultiSelectorProps> = {};
      if (props.variant === undefined) {
        patch.variant = "ghost";
      }
      if (props.formatValue === undefined && (props.triggerDisplay === undefined || props.triggerDisplay === "count")) {
        patch.formatValue = formatMultiFilterValue;
      }
      if (Object.keys(patch).length > 0) {
        return cloneElement(child as ReactElement<MultiSelectorProps>, patch);
      }
    }
    return child;
  });
}

export type FilterBarProps = {
  /** Accessible name for `role="search"`. */
  label?: string;
  /** Result count text shown at the trailing end (for example `Showing 30 controls`). */
  count?: ReactNode;
  /** Optional trailing controls kept beside the count text. */
  endContent?: ReactNode;
  children?: ReactNode;
};

/**
 * Register filter row (LAYOUT-SPEC §1, §2 and §3, DESIGN 5.1):
 * horizontal flex row (`gap: var(--spacing-3)`) holding search `TextInput`, `Selector`/`MultiSelector`s,
 * `SegmentedControl`, and trailing count text ([T:table-page:915], [T:incident-console:582]).
 * Keeps one stable DOM structure across the 640 px breakpoint and switches layout by CSS so typed text,
 * focus, and open filter controls survive window resizes.
 */
export function FilterBar({ label, count, endContent, children }: FilterBarProps) {
  const countNode = count !== undefined && count !== null && count !== false ? (
    typeof count === "string" || typeof count === "number"
      ? <Text type="supporting" color="secondary" role="status" hasTabularNumbers>{count}</Text>
      : count
  ) : null;

  return (
    <div role={label ? "search" : undefined} aria-label={label} className="oc-filter-bar">
      <div className="oc-filter-bar-controls">
        {enhanceFilterChildren(children)}
      </div>
      {(countNode || endContent) && (
        <div className="oc-filter-bar-end">
          {countNode}
          {endContent}
        </div>
      )}
    </div>
  );
}
