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
    /**
     * A record the URL or a link names that does not exist, or that the reader may not see (the server answers both
     * the same way). A record page keeps its header, breadcrumbs and back link and passes `Back to <list>` as the
     * action; a peek keeps its title and its own Close and passes no action. Never a permission or failure `Notice`.
     */
    variant: "not-found";
    /** One line naming the record: `Vendor not found`. */
    children: ReactNode;
    /** An optional second, muted line: `It may not exist, or it may not be shared with you.` */
    hint?: ReactNode;
    /**
     * The line's place in the outline, one level under the host's title: `2` on a record page (under its `h1`), `3` in
     * a peek (under its `h2`). The line keeps body size either way.
     */
    headingLevel: 2 | 3;
  }
);

/**
 * The one empty state (empty-state.md): a single quiet line where the first row would be, start-aligned on the
 * content line, with at most one action. No illustration, no icon, no box, no paragraph about the product. The line
 * is a live `status` region so a search that finds nothing is announced.
 *
 * Show it only after loading finished and without an error: an empty answer is not a failed one (`PageFailure`), a view
 * the reader may not see is `PageFailure kind="denied"`, and a region the reader cannot act on while empty is hidden
 * by its caller instead of drawn empty.
 */
export function EmptyState(props: EmptyStateProps) {
  return (
    <StateLine
      variant={props.variant}
      placement={props.placement}
      action={props.action}
      line={props.variant === "no-results" ? props.children ?? NO_RESULTS_LINE : props.children}
      hint={props.variant === "first-use" || props.variant === "not-found" ? props.hint : undefined}
      lineTag={props.variant === "not-found" ? (props.headingLevel === 3 ? "h3" : "h2") : undefined}
    />
  );
}

/** The line, its optional muted second line and its one action, as `EmptyState` and `NotFound` draw them. */
function StateLine({ variant, placement = "page", action, line, hint, lineTag }: EmptyStateBase & {
  variant: EmptyStateProps["variant"];
  line: ReactNode;
  hint?: ReactNode;
  lineTag?: "h2" | "h3";
}) {
  return (
    <HStack gap={3} vAlign="center" wrap="wrap" data-oc-empty-state={variant}>
      <VStack gap={0} role="status">
        <Text as={lineTag} color={placement === "region" ? "secondary" : "primary"}>{line}</Text>
        {hint !== undefined && hint !== null && hint !== false && <Text color="secondary">{hint}</Text>}
      </VStack>
      {action}
    </HStack>
  );
}

export type NotFoundProps = {
  /** `Vendor not found`. */
  children: ReactNode;
  /** An optional second, muted line. */
  hint?: ReactNode;
  /** `2` on a record page, `3` in a peek. */
  headingLevel: 2 | 3;
  /** `Back to vendors` on a record page; nothing in a peek, which has its own Close. */
  action?: ReactNode;
};

/**
 * A record the URL or a link names that does not exist or that the reader may not see: `EmptyState variant="not-found"`.
 * A record page keeps its header (the record kind as title, breadcrumbs ending in `Not found`) and puts this line where
 * the record would start; a peek keeps its title and Close. Never a denied or failure `Notice`, never a hidden header.
 */
export function NotFound({ children, hint, headingLevel, action }: NotFoundProps) {
  return (
    <StateLine variant="not-found" action={action} line={children} hint={hint} lineTag={headingLevel === 3 ? "h3" : "h2"} />
  );
}
