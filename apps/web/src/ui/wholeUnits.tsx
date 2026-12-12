import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { Children, cloneElement, Fragment, isValidElement, type ReactNode } from "react";

/** CSS class for inline units that never split across lines (`Revision 1`, `force ·`, etc.). */
export const WHOLE_UNIT_CLASS = "oc-whole-unit";

/** CSS class for a person's name, kept whole across lines while a register shows columns. */
export const PERSON_WHOLE_CLASS = "oc-person-whole";

/**
 * A label with its number (`Revision 1`, `Version 2`, `SOC 2`, `ISO/IEC 27001`, `Control 14`) or a ratio (`0 of 1`).
 * Prose quantifiers like `Every 24 hours` or `and 2 more` are excluded because a lowercase counted word follows the number.
 */
export const LABEL_NUMBER_SOURCE =
  "\\b(?:[Rr]evision|[Vv]ersion|[Rr]ound|[Ss]tep|[Tt]ier|[Cc]lause|[Ll]evel|[Pp]art|[Pp]hase) +\\d+\\b"
  + "|\\b\\d+ +of +\\d+\\b"
  + "|\\b[A-Z]{2}[A-Z0-9/-]* +\\d+(?:[.:]\\d+)*\\b"
  + "|\\b[A-Z][A-Za-z/-]* +\\d+(?:\\.\\d+)*(?=$|[.,;)\\]·—–]| +(?:[^a-z]|$))";

/** Any unit in plain text that must never split: a label with its number (and any trailing `·`), or any word with a trailing `·`. */
const WHOLE_UNIT_PATTERN = new RegExp(`(?:(?:${LABEL_NUMBER_SOURCE})(?: ·)?|\\S+ ·)`, "g");

/** The trailing unit of a status label before a `·` separator: a trailing label+number, or the final word. */
const TRAILING_UNIT_PATTERN = new RegExp(`((?:${LABEL_NUMBER_SOURCE})|\\S+) *$`);

/** Inline phrasing wrappers whose children can safely be walked to keep whole units intact. */
const WRAPPABLE_TYPES = new Set<unknown>(["span", "bdi", "em", "strong", "small", "a", Text, Link]);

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

function transformChildList(children: ReactNode): ReactNode[] {
  return Children.toArray(children).map((child, index) => {
    if (typeof child !== "string") return keepWholeUnitsInNode(child);
    const glued = index > 0 ? child.replace(/^ ·(?=\s|$)/, "\u00a0·") : child;
    const next = keepWholeUnits(glued);
    return typeof next === "string" ? next : <Fragment key={index}>{next}</Fragment>;
  });
}

/** Applies `keepWholeUnits` to strings and walks safe inline phrasing wrappers (`Fragment`, `Text`, `Link`, `span`, `bdi`). */
export function keepWholeUnitsInNode(node: ReactNode): ReactNode {
  if (typeof node === "string") return keepWholeUnits(node);
  if (Array.isArray(node)) return transformChildList(node);
  if (isValidElement<{ children?: ReactNode }>(node)) {
    if (node.type === Fragment) {
      return <Fragment key={node.key}>{transformChildList(node.props.children)}</Fragment>;
    }
    if (WRAPPABLE_TYPES.has(node.type) && node.props.children !== undefined) {
      const current = node.props.children;
      if (typeof current === "string") {
        const next = keepWholeUnits(current);
        if (next === current) return node;
        return Array.isArray(next)
          ? cloneElement(node, undefined, ...next)
          : cloneElement(node, undefined, next);
      }
      return cloneElement(node, undefined, ...transformChildList(current));
    }
  }
  return node;
}
