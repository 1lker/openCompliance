import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

/** The words a search or filter that matched nothing shows when the caller names no record. */
const NO_RESULTS_LINE = "No results";

type EmptyStateBase = {
  /**
   * Where the line sits. `"page"` (default) is the place a list would start: primary ink. `"region"` is inside a
   * region or peek the reader could add to: secondary ink, so it reads below the region's own heading.
   */
  placement?: "page" | "region";
  /**
   * The one action, when the reader can change this and the page's primary does not already do it: `Clear filters`
   * for a search that matched nothing. Never a button that repeats the page's primary. Pass a ghost `Button` or a `Link`.
   */
  action?: ReactNode;
  /**
   * The outline level of the line, which is a heading so a screen reader can jump to it. It looks the same at every
   * level: the size and ink of the line do not change. Pick the level below the heading the state sits under.
   */
  headingLevel?: 1 | 2 | 3 | 4 | 5 | 6;
};

export type EmptyStateProps = EmptyStateBase & (
  | {
    /** A whole page, or a list place, with nothing recorded yet. */
    variant: "first-use";
    /** One line that names what will appear here. The action is the page's primary, so the line does not repeat it. */
    children: ReactNode;
    /** An optional second, muted line. Two lines are the most a first-use state shows. */
    hint?: ReactNode;
  }
  | {
    /** A search or filter that matched nothing. The toolbar stays where it is and stays usable. */
    variant: "no-results";
    /** `No controls match.` or `No results` (the default). */
    children?: ReactNode;
  }
  | {
    /** A whole view or a place the reader may not see or add to. `PageFailure kind="denied"` still draws the call sites that have not moved here. */
    variant: "no-permission";
    /** The line; defaults to the sentence that names who grants access. */
    children?: ReactNode;
    /** Who can grant access, for the default line. */
    grantedBy?: string;
  }
);

/**
 * The one empty state (DESIGN.md 4.5): a single quiet line where the first row would be, start-aligned on the
 * content line, with at most one action. No illustration, no icon, no box, no paragraph about the product. The line
 * is a heading (`headingLevel`, h3 by default) inside a live `status` region, so a search that finds nothing is
 * announced and the state can be reached by heading.
 *
 * Show it only after loading finished and without an error: an empty answer is not a failed one (`PageFailure`), and a
 * region the reader cannot act on while empty is hidden by its caller instead of drawn empty.
 */
export function EmptyState(props: EmptyStateProps) {
  const { variant, placement = "page", action, headingLevel = 3 } = props;
  const line = props.variant === "no-results"
    ? props.children ?? NO_RESULTS_LINE
    : props.variant === "no-permission"
      ? props.children ?? `Ask ${props.grantedBy ?? "an administrator of this workspace"} for access.`
      : props.children;
  const hint = props.variant === "first-use" ? props.hint : undefined;
  return (
    <HStack gap={3} vAlign="center" wrap="wrap" data-oc-empty-state={variant}>
      <VStack gap={0} role="status">
        <Text as="div" role="heading" aria-level={headingLevel} color={placement === "region" ? "secondary" : "primary"}>
          {line}
        </Text>
        {hint !== undefined && hint !== null && hint !== false && <Text color="secondary">{hint}</Text>}
      </VStack>
      {action}
    </HStack>
  );
}
