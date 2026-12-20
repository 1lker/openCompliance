import { Button } from "@astryxdesign/core/Button";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import type { MouseEvent } from "react";
import { useTranslation } from "react-i18next";
import { BackLink } from "./BackLink";
import "../icons";
import "../ui.css";
import "./actions.css";

export type ActionLinkProps = {
  /** The verb and its object (`View all`, `Open Frameworks`, `Review gaps`, `Show all 27`). */
  label: string;
  /** A longer accessible name, when the visible label leaves out what it acts on (`Show all 45 in Past due`). */
  "aria-label"?: string;
  /**
   * The link starts a line of a stack (under a date in a table cell, at the foot of a section): its label lines up
   * with the text above it instead of sitting one button padding in.
   */
  isFlush?: boolean;
  tone?: "accent";
} & (
  | {
    /** Where the action goes: a route in the app, or an outside page with `isExternal`. */
    href: string;
    /** Opens an outside page in a new tab. */
    isExternal?: boolean;
    /** Runs before the browser follows `href`, for a screen that handles a plain click itself (`isPlainLinkClick`). */
    onClick?: (event: MouseEvent<HTMLElement>) => void;
  }
  | {
    href?: never;
    isExternal?: never;
    /** Shows more of what is already on the page, in place (`Show all 27` under a list's first rows): a button. */
    onClick: () => void;
  }
);

type Direction = "forward" | "out" | "more";

const ICONS: Record<Direction, IconName | `oc:${string}`> = {
  forward: "oc:goTo",
  out: "externalLink",
  more: "chevronDown",
};

/**
 * A link that stands alone as a next step (DESIGN.md §4.4, actions spec): `View all`, `Review gaps`, `Back to vendors`,
 * an empty state's way out, and `Show all 27` under a list's first rows. It is drawn as shadcn's and Linear's
 * `View all`: a quiet (ghost) button at the size of the row it sits in, its label in primary ink at medium weight,
 * never underlined, with a secondary-ink mark after the label that says what happens: a trailing arrow for a destination,
 * a shared `BackLink` for a return, the outside-page mark for `isExternal`, and a chevron for one that shows
 * more in place (`onClick` with no `href`, a button). On hover and keyboard focus the ghost fill appears and the mark
 * takes primary ink; an arrow moves a step in its direction (`actions.css`). The theme's link colour is the text
 * colour, so a bare `Link` in a title row, at a row's end, under a list or in an empty state reads as plain text. A
 * link inside a sentence is a `Link` (`TextLink`); a row title stays a `Link`. Under text that starts at the content
 * line (a list's first rows), put it in `Actions isFlush` so its label starts on that line.
 */
export function ActionLink(props: ActionLinkProps) {
  const { label, href, isExternal = false, onClick, isFlush = false } = props;
  const { t } = useTranslation("common");
  // A label that says "Back …" in English or in the language shown (`link.backPattern`, such as "… dön" in Turkish).
  const isBack = /^Back\b/.test(label) || new RegExp(t("link.backPattern"), "u").test(label);
  if (href && isBack && !isExternal) {
    return <BackLink label={label} href={href} aria-label={props["aria-label"]} onClick={onClick} isFlush={isFlush} />;
  }
  const direction: Direction = href === undefined ? "more" : isExternal ? "out" : "forward";
  const mark = <Icon icon={ICONS[direction]} />;
  // Keep the last word with the mark even when the guide label spans two lines.
  const lastWord = label.lastIndexOf(" ") + 1;
  // `oc-action-fixed`: an action row never stretches it across a narrow screen, where a full-width
  // quiet button would float its label in the middle; it keeps its own width at the row's end.
  return (
    <span className={isFlush ? "oc-action-link oc-action-fixed oc-action-flush" : "oc-action-link oc-action-fixed"} data-oc-direction={direction} data-tone={props.tone}>
      <Button
        variant="ghost"
        href={href}
        label={label}
        aria-label={props["aria-label"] ?? (isExternal ? t("link.opensInNewTab", { label }) : undefined)}
        endContent={props.tone === "accent" ? undefined : mark}
        target={isExternal ? "_blank" : undefined}
        rel={isExternal ? "noopener noreferrer" : undefined}
        onClick={onClick}
      >
        {props.tone === "accent" ? (
          <span className="oc-guide-label">
            {label.slice(0, lastWord)}<span>{label.slice(lastWord)}{mark}</span>
          </span>
        ) : undefined}
      </Button>
    </span>
  );
}
