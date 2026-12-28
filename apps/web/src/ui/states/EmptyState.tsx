import { i18n } from "../../i18n";
import { Inbox, Lock, SearchX, type LucideIcon } from "lucide-react";
import { useAnnounce } from "@astryxdesign/core/hooks";
import { isValidElement, useContext, useEffect, useRef, type ReactNode } from "react";
import { EmptyStateHeadingLevel } from "../headingLevel";
import { useOffersCreateAction } from "../layout/PageSlot";

const t = i18n.getFixedT(null, "shell-home");

/** The words a search or filter that matched nothing shows when the caller names no record. */

/** The sign over the words on a page: nothing here yet, nothing matched, or not yours to see. */
const SIGNS: Record<EmptyStateProps["variant"], LucideIcon> = {
  "first-use": Inbox, "no-results": SearchX, "no-permission": Lock,
};

type EmptyStateBase = {
  /**
   * Where the state stands. `"page"` (default) is a blank slate where a list or a tab's content would start: a
   * solid hairline frame with the text centred. `"region"` is a quiet start-aligned block with no frame, for a region,
   * peek or drawer. Inside a `Region`, a drawer or a dialog the state takes the region placement on its own
   * (`states.css`), so pass `"region"` only where the host is none of those.
   */
  placement?: "page" | "region";
  /**
   * The one action. A first-run empty register shows the page's create action as a secondary `Button` for members
   * who may create (product owner, 18 Dec 2026); a filtered or paged-out empty state shows its own way out
   * (`Clear filters`, the first page). Pass a secondary `Button` or an `ActionLink`. A button marked
   * `data-create-action="true"` is the page's create action: while it shows, the page header leaves its own out, so
   * the same button never stands on the page twice (product owner, 23 Dec 2026).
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
    /** One line that names what will appear here. The action names what to do, so the line does not repeat it. */
    children: ReactNode;
    /** An optional second, muted line. Two lines are the most a first-use state shows. */
    hint?: ReactNode;
    /** Leaves the filter row above as the screen drew it, where `page.css` would hide its search and filters. */
    keepsFilters?: boolean;
  }
  | {
    /** A search or filter that matched nothing. The toolbar stays where it is and stays usable. */
    variant: "no-results";
    /** `No controls match.` or `No results` (the default). */
    children?: ReactNode;
    /** An optional second, muted line: what to change to see records again. */
    hint?: ReactNode;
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
 * Speaks the words of the element through Astryx's live region, which stays on the page: a region that arrives together
 * with its words is often not read. It speaks when the words appear or change, not when the page itself opens with them.
 */
function useAnnounceText<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const spoken = useRef("");
  const announce = useAnnounce({ hasReplace: true });
  // No dependency list: the words are the caller's nodes, so they are read from the page after each render.
  useEffect(() => {
    const words = [...(ref.current?.children ?? [])].map((line) => line.textContent.trim()).filter(Boolean).join(" ");
    if (words === spoken.current) return;
    spoken.current = words;
    if (document.readyState === "complete") announce(words);
  });
  return ref;
}

/**
 * The one empty state (DESIGN.md 4.5). On the page it is a blank slate: a solid hairline frame where the list would start,
 * a title, at most one muted sentence and at most one action, centred. Inside a region, peek or drawer it is the
 * same text start-aligned with no frame. No illustration and no paragraph about the product. The title is a heading
 * (`headingLevel`, by default the level that follows the heading above it, `EmptyStateHeadingLevel`), so the state can be reached by heading, and `useAnnounceText` speaks it, so a search
 * that finds nothing is announced. Astryx's `EmptyState` draws the same (`states.css`).
 *
 * Show it only after loading finished and without an error: an empty answer is not a failed one (`PageFailure`), and a
 * region the reader cannot act on while empty is hidden by its caller instead of drawn empty.
 */
export function EmptyState(props: EmptyStateProps) {
  const { variant, placement = "page", action } = props;
  const levelHere = useContext(EmptyStateHeadingLevel);
  const headingLevel = props.headingLevel ?? levelHere;
  const line = props.variant === "no-results"
    ? props.children ?? t("states.noResults")
    : props.variant === "no-permission"
      ? props.children ?? t("states.ask", { admin: props.grantedBy ?? t("states.anAdministratorOfThisWorkspace") })
      : props.children;
  const hint = props.variant === "no-permission" ? undefined : props.hint;
  const Sign = SIGNS[variant];
  const textRef = useAnnounceText<HTMLDivElement>();
  const hasAction = action !== undefined && action !== null && action !== false;
  useOffersCreateAction(variant === "first-use"
    && isValidElement<{ "data-create-action"?: string }>(action) && action.props["data-create-action"] === "true");
  return (
    <div className="oc-empty-state" data-placement={placement} data-oc-empty-state={variant}
      data-oc-keeps-filters={props.variant === "first-use" && props.keepsFilters ? "true" : undefined}>
      <div className="oc-empty-state-sign" aria-hidden="true"><Sign size={20} strokeWidth={1.75} /></div>
      <div className="oc-empty-state-text" ref={textRef}>
        <div className="oc-empty-state-title" role="heading" aria-level={headingLevel}>
          {line}
        </div>
        {hint !== undefined && hint !== null && hint !== false && <div className="oc-empty-state-description">{hint}</div>}
      </div>
      {hasAction && <div className="oc-empty-state-actions">{action}</div>}
    </div>
  );
}
