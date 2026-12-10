import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import "../ui.css";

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
        {children}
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
