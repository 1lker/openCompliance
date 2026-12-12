import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import {
  Children,
  cloneElement,
  createContext,
  Fragment,
  isValidElement,
  useContext,
  type ReactNode,
} from "react";

/** CSS class for inline units that never split across lines while a stackable register shows columns. */
export const WHOLE_UNIT_CLASS = "oc-whole-unit";

/** CSS class for a person's name, kept whole across lines while a stackable register shows columns. */
export const PERSON_WHOLE_CLASS = "oc-person-whole";

const WideRegisterContext = createContext(false);

/** Provided by `RegisterTable` with `true` only while a stackable register is showing columns. */
export const WideRegisterProvider = WideRegisterContext.Provider;

/** True only inside a stackable `RegisterTable` currently rendering wide columns. */
export function useInWideRegister(): boolean {
  return useContext(WideRegisterContext);
}

/**
 * A label with its number (`Revision 1`, `Version 2`, `Clause 5.1`, `SOC 2`, `ISO/IEC 27001`, `Control 14`)
 * or a ratio (`0 of 1`). Prose quantifiers like `Every 24 hours` or `and 2 more` are excluded because a
 * lowercase counted word follows the number.
 */
export const LABEL_NUMBER_SOURCE =
  "\\b(?:[Rr]evision|[Vv]ersion|[Rr]ound|[Ss]tep|[Tt]ier|[Cc]lause|[Ll]evel|[Pp]art|[Pp]hase) +\\d+(?:[.:]\\d+)*\\b"
  + "|\\b\\d+ +of +\\d+\\b"
  + "|\\b[A-Z]{2}[A-Z0-9/-]* +\\d+(?:[.:]\\d+)*\\b"
  + "|\\b[A-Z][A-Za-z/-]* +\\d+(?:\\.\\d+)*(?=$|[.,;)\\]·—–]| +(?:[^a-z]|$))";

/** Any unit in plain text that must never split: a label with its number (and any trailing `·`), or any word with a trailing `·`. */
const WHOLE_UNIT_PATTERN = new RegExp(`(?:(?:${LABEL_NUMBER_SOURCE})(?: ·)?|\\S+ ·)`, "g");

/** The trailing unit of a status label before a `·` separator: a trailing label+number, or the final word. */
const TRAILING_UNIT_PATTERN = new RegExp(`((?:${LABEL_NUMBER_SOURCE})|\\S+) *$`);

/** Inline phrasing and stack wrappers whose children can safely be walked inside wide register cells. */
const WRAPPABLE_TYPES = new Set<unknown>(["span", "bdi", "em", "strong", "small", "a", Text, Link, HStack, VStack]);

const SKIP_CLASSES = new Set<string>([WHOLE_UNIT_CLASS, PERSON_WHOLE_CLASS, "oc-break-at-separators"]);

function hasSkipClass(className: unknown): boolean {
  if (typeof className !== "string" || !className) return false;
  for (const token of className.split(/\s+/)) {
    if (SKIP_CLASSES.has(token)) return true;
  }
  return false;
}

/** Wraps each non-splitting unit in `text` with a no-wrap inline span. */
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

function flattenFragments(children: ReactNode, out: ReactNode[] = []): ReactNode[] {
  for (const child of Children.toArray(children)) {
    if (isValidElement<{ children?: ReactNode }>(child) && child.type === Fragment) {
      flattenFragments(child.props.children, out);
    } else {
      out.push(child);
    }
  }
  return out;
}

function transformChildList(children: ReactNode): { items: ReactNode[]; changed: boolean } {
  const raw = flattenFragments(children);
  const items: ReactNode[] = [];
  let changed = false;
  let index = 0;
  while (index < raw.length) {
    const child = raw[index];
    if (typeof child === "string" || typeof child === "number") {
      const startIndex = index;
      let combined = String(child);
      index += 1;
      while (index < raw.length) {
        const next = raw[index];
        if (typeof next !== "string" && typeof next !== "number") break;
        combined += String(next);
        index += 1;
      }
      const coalesced = index - startIndex > 1;
      const glued = startIndex > 0 ? combined.replace(/^ ·(?=\s|$)/, "\u00a0·") : combined;
      const wrapped = keepWholeUnits(glued);
      if (wrapped !== combined || glued !== combined || coalesced) {
        changed = true;
        items.push(typeof wrapped === "string" ? wrapped : <Fragment key={`u-${startIndex}`}>{wrapped}</Fragment>);
      } else {
        items.push(child);
      }
      continue;
    }
    const next = keepWholeUnitsInNode(child);
    if (next !== child) changed = true;
    items.push(next);
    index += 1;
  }
  return { items, changed };
}

/**
 * Applies `keepWholeUnits` across adjacent string/number children (handling JSX interpolation such as
 * `Revision {n}` and `{a} of {b}`) and walks safe inline/stack wrappers while skipping already-wrapped units.
 */
export function keepWholeUnitsInNode(node: ReactNode): ReactNode {
  if (typeof node === "string") return keepWholeUnits(node);
  if (Array.isArray(node)) {
    const { items, changed } = transformChildList(node);
    return changed ? items : node;
  }
  if (isValidElement<{ className?: string; children?: ReactNode }>(node)) {
    if (hasSkipClass(node.props.className)) return node;
    if (node.type === Fragment) {
      const { items, changed } = transformChildList(node.props.children);
      return changed ? <Fragment key={node.key}>{items}</Fragment> : node;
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
      const { items, changed } = transformChildList(current);
      if (!changed) return node;
      return cloneElement(node, undefined, ...items);
    }
  }
  return node;
}
