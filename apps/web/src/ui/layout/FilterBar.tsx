import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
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
 * `HStack gap={3} wrap="wrap"` holding search `TextInput`, `Selector`/`MultiSelector`s,
 * `SegmentedControl`, and trailing count text ([T:table-page:915], [T:incident-console:582]).
 * Stacks cleanly below 640 px so inputs fill width without screens passing `width`.
 */
export function FilterBar({ label, count, endContent, children }: FilterBarProps) {
  const narrow = useIsNarrow();
  const countNode = count !== undefined && count !== null && count !== false ? (
    typeof count === "string" || typeof count === "number"
      ? <Text type="supporting" color="secondary" role="status" hasTabularNumbers>{count}</Text>
      : count
  ) : null;

  if (narrow) {
    return (
      <VStack gap={3} role={label ? "search" : undefined} aria-label={label} className="oc-filter-bar oc-filter-bar-narrow">
        <VStack gap={2} className="oc-filter-bar-controls">
          {children}
        </VStack>
        {(countNode || endContent) && (
          <HStack gap={3} wrap="wrap" vAlign="center" justify="between">
            {countNode}
            {endContent}
          </HStack>
        )}
      </VStack>
    );
  }

  return (
    <HStack gap={3} wrap="wrap" vAlign="end" justify="between" role={label ? "search" : undefined} aria-label={label} className="oc-filter-bar">
      <HStack gap={3} wrap="wrap" vAlign="end" className="oc-filter-bar-controls">
        {children}
      </HStack>
      {(countNode || endContent) && (
        <HStack gap={3} wrap="wrap" vAlign="center" className="oc-filter-bar-end">
          {countNode}
          {endContent}
        </HStack>
      )}
    </HStack>
  );
}
