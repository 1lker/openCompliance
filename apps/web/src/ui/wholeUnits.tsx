import { Children, Fragment, isValidElement, type ReactNode } from "react";

/** CSS class for inline units that never split across lines (`Revision 1`, `force ·`, etc.). */
export const WHOLE_UNIT_CLASS = "oc-whole-unit";

/** CSS class for a person's name, kept whole across lines while a register shows columns. */
export const PERSON_WHOLE_CLASS = "oc-person-whole";

/**
 * A label with its number (`Revision 1`, `Version 2`, `SOC 2`, `ISO/IEC 27001`, `Control 14`) or a ratio (`0 of 1`).
 * Prose quantifiers like `Every 24 hours` or `and 2 more` are excluded because a lowercase counted word follows the number.
 */
export const LABEL_NUMBER_SOURCE =
  "\\b(?:[Rr]evision|[Vv]ersion|[Rr]ound|[Ss]tep|[Tt]ier|[Cc]lause|[Ll]evel|[Pp]art|[Pp]hase)\\s+\\d+\\b"
  + "|\\b\\d+\\s+of\\s+\\d+\\b"
  + "|\\b[A-Z]{2}[A-Z0-9/-]*\\s+\\d+(?:[.:]\\d+)*\\b"
  + "|\\b[A-Z][A-Za-z/-]*\\s+\\d+(?:\\.\\d+)*(?=$|[.,;)\\]·—–]|\\s+(?:[^a-z]|$))";

/** Any unit in plain text that must never split: a label with its number (and any trailing `·`), or any word with a trailing `·`. */
const WHOLE_UNIT_PATTERN = new RegExp(`(?:(?:${LABEL_NUMBER_SOURCE})(?: ·)?|\\S+ ·)`, "g");

/** The trailing unit of a status label before a `·` separator: a trailing label+number, or the final word. */
const TRAILING_UNIT_PATTERN = new RegExp(`((?:${LABEL_NUMBER_SOURCE})|\\S+)\\s*$`);

/** Wraps each non-splitting unit in `text` with a no-wrap inline span while keeping plain ASCII text intact. */
export function keepWholeUnits(text: string): ReactNode {
  const matches = [...text.matchAll(WHOLE_UNIT_PATTERN)];
  if (matches.length === 0) return text;
  const parts: ReactNode[] = [];
  let cursor = 0;
  for (const match of matches) {
    const start = match.index ?? 0;
    const value = match[0];
    if (start > cursor) parts.push(text.slice(cursor, start));
    parts.push(<span key={start} className={WHOLE_UNIT_CLASS}>{value}</span>);
    cursor = start + value.length;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return parts.length === 1 ? parts[0] : parts;
}

/** Splits `label` into the leading text and the trailing unit that must stay joined to a following `·`. */
export function splitTrailingUnit(label: string): { head: string; tail: string } | null {
  const match = TRAILING_UNIT_PATTERN.exec(label);
  if (!match) return null;
  return {
    head: label.slice(0, match.index),
    tail: match[1] ?? label.slice(match.index),
  };
}

/** Applies `keepWholeUnits` to a string or the direct text children of a Fragment. */
export function keepWholeUnitsInNode(node: ReactNode): ReactNode {
  if (typeof node === "string") return keepWholeUnits(node);
  if (isValidElement<{ children?: ReactNode }>(node) && node.type === Fragment) {
    const items = Children.toArray(node.props.children);
    return (
      <>
        {items.map((child, index) => {
          if (typeof child !== "string") return child;
          const glued = index > 0 ? child.replace(/^ ·(?=\s|$)/, "\u00a0·") : child;
          return <Fragment key={index}>{keepWholeUnits(glued)}</Fragment>;
        })}
      </>
    );
  }
  return node;
}
