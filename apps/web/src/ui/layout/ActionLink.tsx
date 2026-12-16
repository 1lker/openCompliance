import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import type { MouseEvent } from "react";
import "../icons";
import "../ui.css";

export type ActionLinkProps = {
  /** Where the action goes: a route in the app, or an outside page with `isExternal`. */
  href: string;
  /** The verb and its object (`View all`, `Open Frameworks`, `Record applicability`). */
  label: string;
  /** Opens an outside page in a new tab. */
  isExternal?: boolean;
  /** A longer accessible name when the visible label repeats on a page (`Open the Change approval check`). */
  "aria-label"?: string;
  /** Runs before the shell follows the link, as on any `<a>` (keeping a page cursor, stamping an origin). */
  onClick?: (event: MouseEvent<HTMLElement>) => void;
  /**
   * The link starts a line of a stack (under a date in a table cell, at the foot of a section): its label lines up
   * with the text above it instead of sitting one button padding in.
   */
  isFlush?: boolean;
};

/**
 * An action that goes somewhere (DESIGN.md §4.4), drawn as the reference dashboard draws `View all`:
 * a quiet (ghost) button at the size of the row it sits in, with an arrow after its label, or before
 * it for a label that starts with `Back`. The arrow is what says it goes somewhere: the theme's link
 * colour is the text colour, so a bare `Link` in a title row, at a row's end or in an empty state
 * reads as plain text. A link inside a sentence is a `TextLink` (no underline at rest); a row title stays
 * a `Link`.
 */
export function ActionLink({ href, label, isExternal = false, "aria-label": ariaLabel, onClick, isFlush = false }: ActionLinkProps) {
  const back = /^Back\b/.test(label);
  // `oc-action-fixed`: an action row never stretches it across a narrow screen, where a full-width
  // quiet button would float its label in the middle; it keeps its own width at the row's end.
  return (
    <span className={isFlush ? "oc-action-link oc-action-fixed oc-action-flush" : "oc-action-link oc-action-fixed"}>
      <Button
        variant="ghost"
        href={href}
        label={label}
        icon={back ? <Icon icon="oc:goBack" /> : undefined}
        endContent={back ? undefined : <Icon icon={isExternal ? "externalLink" : "oc:goTo"} />}
        target={isExternal ? "_blank" : undefined}
        rel={isExternal ? "noopener noreferrer" : undefined}
        aria-label={ariaLabel ?? (isExternal ? `${label} (opens in a new tab)` : undefined)}
        onClick={onClick}
      />
    </span>
  );
}
