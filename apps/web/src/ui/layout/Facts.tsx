import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import {
  Children,
  Fragment,
  cloneElement,
  createContext,
  isValidElement,
  useContext,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from "react";
import { useIsNarrow } from "../breakpoints";
import { SCROLL_EPSILON_PX } from "../scrollRestore";
import { STATUS_BADGE_CLASS } from "../status/StatusMark";
import "../ui.css";

export type FactItem = {
  label: string;
  value: ReactNode;
};

export type FactsProps = {
  /**
   * `"page"` (default): one row of facts with top labels ([T:table-page:899-903]), no frame, each column as wide as
   * its fact needs. The strip measures its own box, not the window: when the row does not fit (a value would wrap
   * onto a second line), the facts are inline "label value" pairs in one column instead, so five facts take about
   * 150 px and no value is crushed. A wider box tries the row again. Inside `RecordHeaderFacts` (a record's strip above
   * its tabs) the row first tries equal columns, as many as facts (`MetadataList columns={count}`), so the facts start
   * at even steps; a value that would wrap there gives the row back its own widths before it turns into pairs, and
   * pairs never stay in a pinned header (`RecordHeaderFacts`).
   * `"pane"`: auto-reflowing multi-column vertical MetadataList with top labels ([T:table-page:899-903],
   * `columns="multi"`), for record regions where many facts line up in columns.
   * `"strip"`: one wrapping strip for a split-view detail pane: each fact a label over its value at its own width, side
   * by side, the next fact on a new line of the strip when the pane is too narrow.
   * Below 640 px these three are two even columns, label over value, so the facts sit two by two; a fact whose value
   * does not fit its column (a word or a status would break, or content would be cut) takes the whole row.
   * `"peek"`: single-column MetadataList of inline "label value" pairs at every width. The label column is as wide as
   * the longest label, so a two-word label never wraps and the values share one left edge. Below 640 px a list whose
   * longest label takes more than three tenths of its width ("Closure timeliness") puts every label over its value, so one
   * long label never squeezes the values.
   * `"stack"`: single-column vertical MetadataList with top labels at every width, for narrow panes, drawers, dialogs,
   * and wide multi-line detail facts.
   * A fact whose value is empty (`null`, `undefined`, `false` or blank text) is not rendered and the facts close up.
   */
  placement?: "page" | "pane" | "strip" | "peek" | "stack";
  "aria-label"?: string;
  items?: readonly FactItem[];
  children?: ReactNode;
};

/** Set on label and value pairs whose words do not fit beside their labels: `ui.css` puts each label over its value. */
const LABELS_TOP_ATTRIBUTE = "data-oc-facts-labels-top";
/** Below 640 px, a label column wider than this share of its list puts every label of that list over its value. */
const LONG_LABEL_SHARE = 0.3;

export type RecordHeaderFactsPlace = {
  /** `"header"`: between the title row and the tabs. `"content"`: opening the content, because they did not fit there. */
  place: "header" | "content";
  /** True while the header stays put and the content scrolls under it. */
  pinned: boolean;
  /** In a pinned header: the facts are label and value pairs, because one row did not fit a strip this wide. */
  onRowMisfit: (width: number) => void;
  /** In the content: one row fits a strip this wide again. */
  onRowFits: (width: number) => void;
};

/** Where a record's header facts sit (`RecordHeaderFacts`, set by `Page`); `null` for every other `Facts`. */
const RecordHeaderContext = createContext<RecordHeaderFactsPlace | null>(null);

/**
 * Marks the facts inside it as a record's header facts. Between the title row and the tabs they are one row of equal
 * columns, as many as facts, while every value fits there; then the row with each column as wide as its fact; then
 * label and value pairs. A pinned header keeps them only on one row: pairs there would hold a third of a tablet's screen
 * for good, so `Page` opens the content with them instead, where they scroll with the page, until one row fits again.
 */
export function RecordHeaderFacts({
  place,
  pinned,
  onRowMisfit,
  onRowFits,
  children,
}: RecordHeaderFactsPlace & { children: ReactNode }) {
  const value = useMemo(() => ({ place, pinned, onRowMisfit, onRowFits }), [place, pinned, onRowMisfit, onRowFits]);
  return <RecordHeaderContext.Provider value={value}>{children}</RecordHeaderContext.Provider>;
}

/**
 * True inside a record page's Properties panel (`Page`): the record's facts there are label and value pairs in one
 * column, as in a peek, whatever placement the screen asked for.
 */
export const RecordPropertiesContext = createContext(false);

/** Set on a fact of the narrow two-column grid whose value does not fit its column: `ui.css` gives it the whole row. */
const WIDE_FACT_ATTRIBUTE = "data-oc-fact-wide";

/** The narrow grid's two columns: the facts-strip spec's "two by two" below 640 px. */
const NARROW_COLUMNS = 2;

/** True when a fact's value has something to show; an empty value means the fact is left out. */
function hasFactValue(value: ReactNode): boolean {
  if (value === null || value === undefined || typeof value === "boolean") return false;
  if (typeof value === "string") return value.trim() !== "";
  if (Array.isArray(value)) return value.some(hasFactValue);
  if (isValidElement<{ children?: ReactNode }>(value) && value.type === Fragment) {
    return hasFactValue(value.props.children);
  }
  return true;
}

/** The facts among `nodes` that have a value, flattened out of fragments and keyed so none collide. */
function filledFacts(nodes: ReactNode, keyPrefix = ""): ReactElement[] {
  const facts: ReactElement[] = [];
  for (const child of Children.toArray(nodes)) {
    if (!isValidElement<{ children?: ReactNode }>(child)) continue;
    if (child.type === Fragment) {
      facts.push(...filledFacts(child.props.children, `${keyPrefix}${child.key}/`));
      continue;
    }
    if (child.type === MetadataListItem && !hasFactValue(child.props.children)) continue;
    facts.push(cloneElement(child, { key: `${keyPrefix}${child.key}` }));
  }
  return facts;
}

/** A record or connection page's facts strip holds at most this many facts (DESIGN.md 4.1). */
const STRIP_FACT_LIMIT = 5;

/**
 * A record's facts in reading order, split where its strip ends. `strip` is the first `STRIP_FACT_LIMIT` facts that
 * have a value, for the page's `facts`; `details` is every fact after them, for the record's Details tab or section, so
 * no fact is lost. Empty facts are left out before the split, so the strip is as full as the record allows. Each child
 * is one fact: a `MetadataListItem`, or a component that draws one.
 */
export function splitFacts(facts: ReactNode): { strip: ReactElement[]; details: ReactElement[] } {
  const filled = filledFacts(facts);
  return { strip: filled.slice(0, STRIP_FACT_LIMIT), details: filled.slice(STRIP_FACT_LIMIT) };
}

/** True when `rects`, the boxes of one run of content, stand on more than one line. */
function onSeveralLines(rects: DOMRect[]): boolean {
  rects.sort((a, b) => a.top - b.top);
  let lineBottom = Number.NEGATIVE_INFINITY;
  let lines = 0;
  for (const rect of rects) {
    if (rect.top >= lineBottom - SCROLL_EPSILON_PX) {
      lines += 1;
      if (lines > 1) return true;
      lineBottom = rect.bottom;
    } else {
      lineBottom = Math.max(lineBottom, rect.bottom);
    }
  }
  return false;
}

/** The box whose lines hold the text of `node`: its nearest ancestor that is not an inline box. */
function lineOwner(node: Node, boundary: Element): Element {
  let owner = node.parentElement;
  while (owner && owner !== boundary) {
    const { display } = getComputedStyle(owner);
    if (display !== "inline" && display !== "contents") break;
    owner = owner.parentElement;
  }
  return owner ?? boundary;
}

/**
 * True when a fact value in `root` runs onto a second line because its column is too narrow: one run of text breaks
 * over two lines, or a row of items that may wrap (`flex-wrap`) wraps. A value that stacks blocks on purpose, such
 * as a status over its supporting line, is not a wrapped value: each block is read on its own.
 */
function factValueWraps(root: Element): boolean {
  const range = document.createRange();
  for (const value of root.querySelectorAll("dd")) {
    const runs = new Map<Element, DOMRect[]>();
    const walker = document.createTreeWalker(value, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (!node.textContent?.trim()) continue;
      range.selectNodeContents(node);
      const owner = lineOwner(node, value);
      const rects = runs.get(owner) ?? [];
      for (const rect of range.getClientRects()) {
        // Visually hidden text is a one-pixel box; it is not a line the reader sees.
        if (rect.width > SCROLL_EPSILON_PX && rect.height > SCROLL_EPSILON_PX) rects.push(rect);
      }
      runs.set(owner, rects);
    }
    for (const rects of runs.values()) if (onSeveralLines(rects)) return true;
    for (const box of [value, ...value.querySelectorAll("*")]) {
      const { display, flexDirection, flexWrap } = getComputedStyle(box);
      if (!display.endsWith("flex") || flexWrap === "nowrap" || !flexDirection.startsWith("row")) continue;
      const items = [...box.children]
        .map((item) => item.getBoundingClientRect())
        .filter((rect) => rect.width > SCROLL_EPSILON_PX && rect.height > SCROLL_EPSILON_PX);
      if (onSeveralLines(items)) return true;
    }
  }
  return false;
}

/**
 * True when `element` is a box a reader does not see, or sits inside one below `cell`: visually hidden text is a one-pixel
 * box. A `display: contents` wrapper (an Astryx `Tooltip`'s) draws no box of its own, so only its children are measured.
 */
function isHidden(element: Element | null, cell: Element): boolean {
  for (let box = element; box && box !== cell; box = box.parentElement) {
    if (getComputedStyle(box).display === "contents") continue;
    const rect = box.getBoundingClientRect();
    if (rect.width <= SCROLL_EPSILON_PX || rect.height <= SCROLL_EPSILON_PX) return true;
  }
  return false;
}

/** The boxes of the visible text under `root`, line by line. */
function textRects(root: Element, cell: Element, range: Range): DOMRect[] {
  const rects: DOMRect[] = [];
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    if (!node.textContent?.trim() || isHidden(node.parentElement, cell)) continue;
    range.selectNodeContents(node);
    for (const rect of range.getClientRects()) {
      if (rect.width > SCROLL_EPSILON_PX && rect.height > SCROLL_EPSILON_PX) rects.push(rect);
    }
  }
  return rects;
}

/** True when the label column of side-by-side pairs is wider than `LONG_LABEL_SHARE` of the list. */
function labelColumnTooWide(root: Element): boolean {
  const list = root.querySelector("dl");
  const width = list?.getBoundingClientRect().width ?? 0;
  if (width <= 0) return false;
  const labels = [...root.querySelectorAll("dt")].map((label) => label.getBoundingClientRect().width);
  return labels.length > 0 && Math.max(...labels) > width * LONG_LABEL_SHARE;
}

/**
 * True when a label or value beside its label does not fit its column: a word (a run of letters or digits) breaks
 * over two lines, a status badge's label takes two lines, content is cut off (a name), or content reaches past the
 * value's edge. Large text on a narrow screen does this; the labels then go over their values (`Facts`).
 */
function pairWordDoesNotFit(root: Element): boolean {
  const range = document.createRange();
  for (const cell of root.querySelectorAll("dt, dd")) {
    const edge = cell.getBoundingClientRect().right + SCROLL_EPSILON_PX;
    for (const box of cell.querySelectorAll("*")) {
      if (isHidden(box, cell)) continue;
      if (box.getBoundingClientRect().right > edge) return true;
      const { overflowX } = getComputedStyle(box);
      if ((overflowX === "hidden" || overflowX === "clip") && box.scrollWidth > box.clientWidth + SCROLL_EPSILON_PX) return true;
    }
    for (const badge of cell.querySelectorAll(`.${STATUS_BADGE_CLASS}`)) {
      if (onSeveralLines(textRects(badge, cell, range))) return true;
    }
    const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      if (isHidden(node.parentElement, cell)) continue;
      for (const word of (node.textContent ?? "").matchAll(/[\p{L}\p{N}]{2,}/gu)) {
        range.setStart(node, word.index);
        range.setEnd(node, word.index + word[0].length);
        const rects = [...range.getClientRects()].filter(
          (rect) => rect.width > SCROLL_EPSILON_PX && rect.height > SCROLL_EPSILON_PX,
        );
        if (onSeveralLines(rects)) return true;
      }
    }
  }
  return false;
}

/**
 * Record-level and connection-level facts (LAYOUT-SPEC §2 and §3, DESIGN 5.1 `RecordFacts`, facts-strip spec).
 * Renders a frameless `MetadataList`: at most five facts on one row while they fit the strip's own width (equal columns
 * in a record's strip above its tabs), else inline label and value pairs; two by two below 640 px.
 * Labels are secondary 12 px text over primary 14 px values (`.oc-facts` in `ui.css`); facts with no value are dropped.
 */
export function Facts({
  placement: requestedPlacement = "page",
  "aria-label": ariaLabel,
  items,
  children,
}: FactsProps) {
  const narrow = useIsNarrow();
  const placement = useContext(RecordPropertiesContext) ? "peek" : requestedPlacement;
  const rootRef = useRef<HTMLDivElement | null>(null);
  // While the facts show as pairs because the row did not fit: the strip width at which it did not.
  const [rowMisfitAt, setRowMisfitAt] = useState<number | null>(null);
  // In a record's strip above its tabs, while the row shows each column as wide as its fact because equal columns
  // wrapped a value: the strip width at which they did. Its retry width works as `retryWidthRef` does for the row.
  const [equalMisfitAt, setEqualMisfitAt] = useState<number | null>(null);
  const equalRetryWidthRef = useRef(0);
  const headerPlace = useContext(RecordHeaderContext);
  const inRecordStrip = headerPlace?.place === "header";
  // The strip width that prompted the row to be tried again, so a try that still does not fit is not tried again
  // at that width (a strip whose width moves with its layout would otherwise flip between the two every frame).
  const retryWidthRef = useRef(0);
  const facts = items
    ? items
      .filter((item) => hasFactValue(item.value))
      .map((item) => (
        <MetadataListItem key={item.label} label={item.label}>
          {item.value}
        </MetadataListItem>
      ))
    : filledFacts(children);
  const itemCount = facts.length;
  const measuresRow = placement === "page" && !narrow && itemCount > 1;
  const triesEqualColumns = measuresRow && inRecordStrip;
  const showsEqualColumns = triesEqualColumns && equalMisfitAt === null && rowMisfitAt === null;
  // A peek's label and value pairs put each label over its value while a word does not fit beside its label. A CSS
  // switch on the same elements, so no value remounts.
  const pairs = placement === "peek";
  const [pairsMisfit, setPairsMisfit] = useState(false);
  const labelsOnTop = pairs && pairsMisfit;
  const hasFacts = itemCount > 0;
  // Below 640 px the facts sit two by two; a fact that does not fit its column takes the whole row.
  const narrowGrid = narrow && placement !== "peek" && placement !== "stack" && itemCount > 1;

  // Each fact of the narrow grid is measured in its own column, whatever it showed before; the facts whose words or
  // status do not fit there are given the whole row before the browser paints. Measured again when the grid's box or
  // its content changes. The attribute is set on the facts' own elements, so no value remounts.
  useLayoutEffect(() => {
    const root = rootRef.current;
    if (!narrowGrid || !root) return undefined;
    const check = () => {
      if (root.getBoundingClientRect().width <= 0) return;
      const cells = [...root.querySelectorAll(":scope > dl > *")];
      for (const cell of cells) cell.removeAttribute(WIDE_FACT_ATTRIBUTE);
      const wide = cells.filter((cell) => pairWordDoesNotFit(cell));
      for (const cell of wide) cell.setAttribute(WIDE_FACT_ATTRIBUTE, "true");
    };
    check();
    const resized = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(check);
    resized?.observe(root);
    const changed = typeof MutationObserver === "undefined" ? undefined : new MutationObserver(check);
    changed?.observe(root, { childList: true, characterData: true, subtree: true });
    return () => {
      resized?.disconnect();
      changed?.disconnect();
    };
  }, [narrowGrid]);

  // Watched once per mounted list: measured again when its box or its content changes. Each measure lays the pairs out
  // side by side first, whatever they show, so labels go back beside their values once the words fit again (a wider
  // box, smaller text). The attribute is put back before the browser paints, and React's own value stays the same.
  useLayoutEffect(() => {
    const root = rootRef.current;
    if (!pairs || !hasFacts || !root) return undefined;
    const check = () => {
      if (root.getBoundingClientRect().width <= 0) return;
      const shown = root.getAttribute(LABELS_TOP_ATTRIBUTE);
      root.removeAttribute(LABELS_TOP_ATTRIBUTE);
      const misfit = pairWordDoesNotFit(root) || (narrow && labelColumnTooWide(root));
      if (shown !== null) root.setAttribute(LABELS_TOP_ATTRIBUTE, shown);
      setPairsMisfit(misfit);
    };
    check();
    const resized = typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(check);
    resized?.observe(root);
    const list = root.querySelector("dl");
    if (list) resized?.observe(list);
    const changed = typeof MutationObserver === "undefined" ? undefined : new MutationObserver(check);
    changed?.observe(root, { childList: true, characterData: true, subtree: true });
    return () => {
      resized?.disconnect();
      changed?.disconnect();
    };
  }, [pairs, hasFacts, narrow]);

  // The row is checked before the browser paints, on every resize of the strip and whenever a value's height changes
  // (a late font, an async value). A row that wraps a value becomes pairs; the pairs try the row again only in a
  // strip wider than where it did not fit. Both are the same elements (the pairs are drawn by `ui.css`), so a switch
  // never remounts a value such as an open owner field.
  useLayoutEffect(() => {
    const root = rootRef.current;
    if (!measuresRow || !root) return undefined;
    const check = () => {
      const width = root.getBoundingClientRect().width;
      if (width <= 0) return;
      if (rowMisfitAt !== null) {
        if (width > rowMisfitAt) {
          retryWidthRef.current = width;
          setRowMisfitAt(null);
        }
        return;
      }
      if (triesEqualColumns && equalMisfitAt !== null && width > equalMisfitAt) {
        equalRetryWidthRef.current = width;
        setEqualMisfitAt(null);
        return;
      }
      if (factValueWraps(root)) {
        if (showsEqualColumns) setEqualMisfitAt(Math.max(width, equalRetryWidthRef.current));
        else setRowMisfitAt(Math.max(width, retryWidthRef.current));
      } else {
        retryWidthRef.current = 0;
        if (showsEqualColumns) equalRetryWidthRef.current = 0;
        if (headerPlace?.place === "content") headerPlace.onRowFits(width);
      }
    };
    check();
    if (typeof ResizeObserver === "undefined") return undefined;
    const observer = new ResizeObserver(check);
    observer.observe(root);
    const list = root.querySelector("dl");
    if (list) observer.observe(list);
    return () => observer.disconnect();
  });

  // Pairs in a pinned header go to the content (`RecordHeaderFacts`); `Page` moves them before the browser paints.
  useLayoutEffect(() => {
    if (headerPlace?.place === "header" && headerPlace.pinned && rowMisfitAt !== null) headerPlace.onRowMisfit(rowMisfitAt);
  }, [headerPlace, rowMisfitAt]);

  if (itemCount === 0) return null;

  if (placement === "peek") {
    return (
      <MetadataList
        ref={rootRef}
        columns="single"
        orientation="vertical"
        label={{ position: "start" }}
        aria-label={ariaLabel}
        className="oc-facts"
        data-oc-facts-labels-top={labelsOnTop ? "true" : undefined}
      >
        {facts}
      </MetadataList>
    );
  }

  if (placement === "stack") {
    return (
      <MetadataList
        columns="single"
        orientation="vertical"
        label={{ position: "top" }}
        aria-label={ariaLabel}
        className="oc-facts"
      >
        {facts}
      </MetadataList>
    );
  }

  if (narrow) {
    return (
      <MetadataList
        ref={rootRef}
        columns={narrowGrid ? NARROW_COLUMNS : "single"}
        orientation="vertical"
        label={{ position: "top" }}
        aria-label={ariaLabel}
        className="oc-facts"
        data-oc-facts-narrow-grid={narrowGrid ? "true" : undefined}
      >
        {facts}
      </MetadataList>
    );
  }

  if (placement === "strip") {
    return (
      <MetadataList
        orientation="horizontal"
        aria-label={ariaLabel}
        className="oc-facts"
        data-oc-facts-strip="true"
      >
        {facts}
      </MetadataList>
    );
  }

  if (placement === "pane") {
    return (
      <MetadataList
        columns={itemCount <= 1 ? "single" : "multi"}
        orientation="vertical"
        label={{ position: "top" }}
        aria-label={ariaLabel}
        className="oc-facts"
      >
        {facts}
      </MetadataList>
    );
  }

  return (
    <MetadataList
      ref={rootRef}
      columns={itemCount <= 1 ? "single" : itemCount}
      orientation="vertical"
      label={{ position: "top" }}
      aria-label={ariaLabel}
      className="oc-facts"
      data-oc-facts-row={itemCount > 1 && rowMisfitAt === null && !showsEqualColumns ? "true" : undefined}
      data-oc-facts-pairs={itemCount > 1 && rowMisfitAt !== null ? "true" : undefined}
    >
      {facts}
    </MetadataList>
  );
}
