import { translate } from "../../i18n/controlsFrameworks";
import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { pixel, Table, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import { VStack } from "@astryxdesign/core/VStack";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type HTMLAttributes,
  type ReactNode,
  type Ref,
} from "react";
import { GUTTER_SELECTION_QUERY, NARROW_BREAKPOINT_PX, useIsNarrow, useMediaQuery } from "../breakpoints";
import { STATUS_BADGE_CLASS } from "../status/StatusMark";
import {
  keepWholeUnitsInNode,
  LABEL_NUMBER_SOURCE,
  PERSON_WHOLE_CLASS,
  WHOLE_UNIT_CLASS,
  WideRegisterProvider,
} from "../wholeUnits";
import { usePageHostContext } from "./PageHostContext";
import { useListKeyboard } from "./useListKeyboard";
import { activateRowTarget, isSyntheticRowDelegation } from "./rowClick";
import { alignSortHeader, registerSortPlugin, type RegisterSort } from "./RegisterSort";
import { RowColumnNamesProvider, RowColumnsProvider, useRowColumnsScope } from "./Rows";
import "../ui.css";

export const SELECTION_COLUMN_KEY = "__xds_selection";

/**
 * Wide-table cells never break a word to fit a column (DESIGN.md 4.3). A word that does not fit
 * overflows its cell instead, which `wideTableOverflows` reads as the signal to stack.
 * The Astryx variable reaches `Text`, which sets its own `overflow-wrap`.
 */
const WHOLE_WORD_CELL_STYLE = {
  overflowWrap: "normal",
  wordBreak: "normal",
  "--_astryx-text-overflow-wrap": "normal",
} as CSSProperties;

/** Least room between the text of two neighbouring columns. */
const COLUMN_GAP = "var(--spacing-8)";

/** Astryx `Table`'s own inline cell padding for each density (`balanced` and `compact`). */
const CELL_PADDING: Record<RegisterTableKind, string> = {
  records: "var(--spacing-3)",
  log: "var(--spacing-2)",
};

/** How long a stacked register's box must stay the same size before it tries its columns again. */
const RESIZE_SETTLE_MS = 120;

/**
 * The one header cell of a stacked list keeps naming its column for screen readers but takes no height: the cell drops
 * its block padding and borders, and its name moves into an Astryx `VisuallyHidden` (the clip pattern screen readers,
 * VoiceOver in Safari included, read), not into zero-size text, which some screen readers skip.
 */
const ZERO_HEIGHT_HEADER_CELL_STYLE: CSSProperties = {
  paddingBlock: 0,
  borderBlockWidth: 0,
};

export type RegisterTableKind = "records" | "log";

export type RegisterTableProps<T extends Record<string, unknown>> = {
  /**
   * Density and in-row control size (LAYOUT-SPEC §3 and §5):
   * - `"records"` (default): `density="balanced"`, controls at default (md) size.
   * - `"log"`: `density="compact"`, in-row controls `size="sm"` for logs and run histories.
   */
  kind?: RegisterTableKind;
  data: readonly T[];
  columns: TableColumn<T>[];
  /**
   * Optional stacked layout (DESIGN 4.3, LAYOUT-SPEC §6). Shown when the box the table sits in is
   * narrower than 640 px, and when the wide columns would overflow that box or break a word.
   */
  narrowColumns?: TableColumn<T>[];
  idKey: (keyof T & string) | ((item: T) => string | number);
  plugins?: Record<string, TablePlugin<T>>;
  rowIndexStart?: number;
  rowCount?: number;
  emptyState?: ReactNode | false;
  verticalAlign?: "middle" | "top" | "bottom";
  textOverflow?: "wrap" | "truncate";
  isStriped?: boolean;
  hasHover?: boolean;
  "aria-label"?: string;
  "aria-labelledby"?: string;
  "aria-busy"?: boolean;
  /** Optional ref forwarded to the rendered `<table>` with `tabIndex={-1}` for programmatic focus return (DESIGN pattern 10). */
  tableRef?: Ref<HTMLTableElement>;
  /**
   * The register is one column of two-line rows (`RowSummary`, which adds a third note line only for a search match) at every width, optionally followed by
   * one figure column (a `ProgressFigure`); or, with `narrowColumns`, its stacked rows are one column, optionally followed
   * by their row menu column. As a one-column list its header row names nothing the rows do not show
   * (list-row spec): without select-all it takes no height; with select-all it keeps the checkbox and
   * hides the columns' labels. A screen reader still reads the column names.
   */
  isOneColumnList?: boolean;
  sortHeaders?: RegisterSort;
  /** Plain headings follow the same positions as sortable facts and are shown only in columns. */
  factHeaders?: { key: string; label: string }[];
  /**
   * The names of the rows' columns, for a table whose visible headings stand over another group of the same list. A
   * screen reader hears them before each fact; the default is `factHeaders`.
   */
  factNames?: { key: string; label: string }[];
  /**
   * Whether the header row offers select-all (default). A list drawn as several tables, one for each `RowSection`,
   * passes false and puts one `SelectAllRow` above its groups: each table's header row then holds no checkbox and,
   * as a one-column list, takes no height.
   */
  hasSelectAll?: boolean;
  /** Optional Pagination rendered directly under the table. */
  pagination?: ReactNode;
  /** Optional row ID that was just saved or added; receives one brief highlight via `src/ui/motion.css`. */
  recentlySavedRowId?: string | number | null;
  /** Called when the saved-row highlight animation finishes so the attribute clears cleanly. */
  onRecentlySavedEnd?: () => void;
};

type SavedRowHtmlProps = HTMLAttributes<HTMLTableRowElement> & {
  "data-oc-recently-saved"?: "true";
};

function findPrimaryRowTarget(row: HTMLTableRowElement): HTMLElement | null {
  const primary = row.querySelector<HTMLElement>('[data-oc-row-primary] :is(a[href], button:not(:disabled))');
  if (primary) return primary;
  // A leading status column can precede the title. Ordinary registers keep the first data cell.
  const titleCell = row.querySelector<HTMLElement>("[data-oc-row-title]")
    ?? row.querySelector<HTMLTableCellElement>(":scope > td:not(.oc-selection-cell)");
  if (!titleCell) return null;
  return titleCell.querySelector<HTMLElement>(
    'a[href], .oc-row-trigger, button:not([aria-haspopup="menu"]):not([disabled])',
  );
}

function getRowId<T extends Record<string, unknown>>(
  item: T,
  idKey: (keyof T & string) | ((item: T) => string | number),
): string | number {
  return typeof idKey === "function" ? idKey(item) : (item[idKey] as string | number);
}

/**
 * Aligns unmatched `narrowColumns` keys onto the wide `columns` keys so Astryx `Table`
 * updates existing cells in place across the 640 px breakpoint instead of remounting them
 * and losing focus or open row controls.
 */
function alignNarrowColumnKeys<T extends Record<string, unknown>>(
  columns: readonly TableColumn<T>[],
  narrowColumns: TableColumn<T>[],
): TableColumn<T>[] {
  if (columns.length === 0 || narrowColumns.length === 0) return narrowColumns;
  const wideKeys = new Set(columns.map((column) => column.key));
  const usedNarrowKeys = new Set(narrowColumns.map((column) => column.key));
  const availableWideKeys = [...wideKeys].filter((key) => !usedNarrowKeys.has(key));
  let nextWideIndex = 0;
  let changed = false;

  const aligned = narrowColumns.map((column) => {
    if (wideKeys.has(column.key) || !column.renderCell) return column;
    const targetKey = availableWideKeys[nextWideIndex];
    if (targetKey === undefined) return column;
    nextWideIndex += 1;
    changed = true;
    return { ...column, key: targetKey };
  });

  return changed ? aligned : narrowColumns;
}

/**
 * Below this box width a row never puts its facts in columns (`RowSummary columns`). From it up the register shows
 * them only while every fact fits its place whole: a register with more or longer facts (a vendor's certificate, a
 * long name, a date in another language) keeps two-line rows until its box is wide enough for them. A 1440 px window
 * with the sidebar open gives 1128 px, a 1366 px one 1054 px.
 */
const ROW_COLUMNS_MIN_PX = 1040;

/** Whether a fact of a row in columns is cut in its place. */
function factsAreCut(container: HTMLElement): boolean {
  const isCut = (fact: HTMLElement) => {
    if (fact.classList.contains("oc-list-row-status")) {
      // The status ends on the row's end, so what does not fit leaves its place at the start: measure its content.
      const first = fact.firstElementChild?.getBoundingClientRect();
      const last = fact.lastElementChild?.getBoundingClientRect();
      return first !== undefined && last !== undefined
        && Math.max(first.right, last.right) - Math.min(first.left, last.left) > fact.clientWidth + 1;
    }
    return fact.scrollWidth > fact.clientWidth + 1;
  };
  // An owner selector clips its own text, so its name is measured inside the trigger.
  const places = ".oc-list-row-column > *, .oc-list-row-column[data-size=\"owner\"] .oc-person-text, .oc-list-row-head[data-oc-row-columns] > .oc-list-row-status";
  return Array.from(container.querySelectorAll<HTMLElement>(places)).some(isCut);
}

/** Content width of the box the register sits in: its parent, which the table container stretches to fill. */
function boxWidth(container: HTMLElement): number {
  const box = container.parentElement;
  if (!box) return container.getBoundingClientRect().width;
  const style = window.getComputedStyle(box);
  return box.getBoundingClientRect().width
    - (Number.parseFloat(style.paddingInlineStart) || 0)
    - (Number.parseFloat(style.paddingInlineEnd) || 0)
    - (Number.parseFloat(style.borderInlineStartWidth) || 0)
    - (Number.parseFloat(style.borderInlineEndWidth) || 0);
}

const LABEL_NUMBER_UNIT = new RegExp(LABEL_NUMBER_SOURCE, "g");
const WHOLE_UNIT_SELECTOR = `.${WHOLE_UNIT_CLASS}, .${PERSON_WHOLE_CLASS}`;
const STATUS_BADGE_SELECTOR = `.${STATUS_BADGE_CLASS}`;

type BlockTextRun = {
  block: Element;
  nodes: Array<{ node: Text; start: number; end: number }>;
  full: string;
};

function isInsideTime(element: Element | null, cell: Element): boolean {
  for (let el = element; el && el !== cell; el = el.parentElement) {
    if (el.tagName === "TIME") return true;
  }
  return false;
}

function isFactMark(element: Element | null, cell: Element): boolean {
  for (let el = element; el && el !== cell; el = el.parentElement) {
    if (el.classList.contains("oc-fact-mark")) return true;
  }
  return false;
}

/**
 * True only when a `.oc-fact-mark` sits inside a clipping facts-line container (`.oc-facts-line` or
 * `.oc-status-facts`) AND is genuinely clipped past the container's start edge (invisible on screen).
 * Plain `aria-hidden="true"` never exempts a visible wrapped separator from `RegisterTable`'s guard.
 */
function isClippedFactMark(element: Element | null, cell: Element, dotRect: DOMRect): boolean {
  let factMark: Element | null = null;
  for (let el = element; el && el !== cell; el = el.parentElement) {
    if (el.classList.contains("oc-fact-mark")) factMark = el;
    if (factMark && (el.classList.contains("oc-facts-line") || el.classList.contains("oc-status-facts"))) {
      return dotRect.right <= el.getBoundingClientRect().left + 0.5;
    }
  }
  return false;
}

function previousInlineFlexSiblingRect(block: Element, cell: Element): DOMRect | null {
  for (let cur: Element | null = block; cur && cur !== cell; cur = cur.parentElement) {
    const parent = cur.parentElement;
    if (!parent) break;
    const parentStyle = window.getComputedStyle(parent);
    if (
      (parentStyle.display === "flex" || parentStyle.display === "inline-flex")
      && parentStyle.flexDirection.startsWith("row")
    ) {
      for (let prev = cur.previousElementSibling; prev; prev = prev.previousElementSibling) {
        const rect = prev.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0) return rect;
      }
    }
  }
  return null;
}

/** Reads visible table text while ignoring transient overlays such as open menus, tooltips, or dialogs. */
function tableCellText(table: HTMLTableElement | null): string {
  if (!table) return "";
  const parts: string[] = [];
  const walker = document.createTreeWalker(table, NodeFilter.SHOW_TEXT);
  for (let current = walker.nextNode(); current; current = walker.nextNode()) {
    const parent = current.parentElement;
    if (parent?.closest('[popover], [role="menu"], [role="tooltip"], [role="dialog"]')) continue;
    const text = current.textContent;
    if (text) parts.push(text);
  }
  return parts.join("");
}

function blockRunSplitsUnit(run: BlockTextRun, range: Range): boolean {
  if (!/\d/.test(run.full)) return false;
  for (const match of run.full.matchAll(LABEL_NUMBER_UNIT)) {
    const matchStart = match.index ?? 0;
    const matchEnd = matchStart + match[0].length;
    const tops = new Set<number>();
    for (const entry of run.nodes) {
      if (entry.end <= matchStart || entry.start >= matchEnd) continue;
      const localStart = Math.max(0, matchStart - entry.start);
      const localEnd = Math.min(entry.node.data.length, matchEnd - entry.start);
      range.setStart(entry.node, localStart);
      range.setEnd(entry.node, localEnd);
      for (const rect of range.getClientRects()) {
        if (rect.width > 0 && rect.height > 0) tops.add(Math.round(rect.top));
      }
    }
    if (tops.size > 1) return true;
  }
  return false;
}

function blockAncestor(node: Node, stopAt: Element): Element {
  for (let el = node.parentElement; el && el !== stopAt; el = el.parentElement) {
    const display = window.getComputedStyle(el).display;
    if (display !== "inline" && display !== "contents") return el;
  }
  return stopAt;
}

function clippingState(element: Element | null, cell: Element): { clip: Element | null; clipsText: boolean } {
  let clip: Element | null = null;
  let clipsText = false;
  for (let cur = element; cur && cur !== cell; cur = cur.parentElement) {
    if (window.getComputedStyle(cur).overflowX !== "visible") {
      clip = cur;
      // `.oc-facts-line` / `.oc-status-facts` use `overflow: hidden` only to hide a wrapped line's leading decorative "·" slot, never to truncate text.
      if (!cur.classList.contains("oc-facts-line") && !cur.classList.contains("oc-status-facts")) clipsText = true;
    }
  }
  return { clip, clipsText };
}

/**
 * True when a word or non-splitting unit in the cell reaches past its content box, or when a
 * non-splitting unit (a label with its number, or a "·" with the text before it) splits across
 * lines. A word can overflow into the cell's padding without growing `scrollWidth`, so this reads
 * each word's own edge. The space a line wraps at may hang past the edge, so only words count.
 * A word in a box that clips it (a truncated line) counts by that box's edge, not by the hidden text.
 */
function cellOverflows(cell: HTMLTableCellElement, range: Range): boolean {
  if (cell.getClientRects().length === 0) return false;
  const style = window.getComputedStyle(cell);
  const contentRight = cell.getBoundingClientRect().right
    - (Number.parseFloat(style.paddingRight) || 0)
    - (Number.parseFloat(style.borderRightWidth) || 0);
  range.selectNodeContents(cell);
  const overflowsRight = range.getBoundingClientRect().right > contentRight;

  for (const factsLine of cell.querySelectorAll<HTMLElement>(".oc-facts-line, .oc-status-facts")) {
    if (factsLine.scrollWidth > factsLine.clientWidth) return true;
  }

  // A status badge never truncates or crosses into the 32 px column gap: stack the register instead.
  for (const badge of cell.querySelectorAll<HTMLElement>(STATUS_BADGE_SELECTOR)) {
    if (badge.getClientRects().length === 0) continue;
    if (badge.getBoundingClientRect().right > contentRight + 0.5) return true;
    for (const child of badge.children) {
      if (child instanceof HTMLElement && child.scrollWidth > child.clientWidth + 0.5) return true;
    }
  }

  if (overflowsRight) {
    for (const unit of cell.querySelectorAll<HTMLElement>(WHOLE_UNIT_SELECTOR)) {
      if (unit.getClientRects().length === 0) continue;
      if (clippingState(unit, cell).clip) continue;
      if (unit.getBoundingClientRect().right > contentRight) return true;
    }
  }

  const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
  let prevVisible: { node: Text; index: number; block: Element } | null = null;
  let blockRun: BlockTextRun | null = null;
  for (let current = walker.nextNode(); current; current = walker.nextNode()) {
    const node = current as Text;
    const text = node.textContent ?? "";
    if (!text) continue;
    const { clip, clipsText } = clippingState(node.parentElement, cell);
    const factMark = isFactMark(node.parentElement, cell);
    const insideTime = isInsideTime(node.parentElement, cell);
    if (!text.trim()) {
      if (blockRun && !clipsText && !factMark && !insideTime && blockAncestor(node, cell) === blockRun.block) {
        const start = blockRun.full.length;
        blockRun.nodes.push({ node, start, end: start + text.length });
        blockRun.full += text;
      }
      continue;
    }
    if (clip) {
      if (overflowsRight && clip.getBoundingClientRect().right > contentRight) return true;
      if (clipsText) {
        if (blockRun && blockRunSplitsUnit(blockRun, range)) return true;
        blockRun = null;
        prevVisible = null;
        continue;
      }
    } else if (overflowsRight) {
      for (const word of text.matchAll(/\S+/g)) {
        const start = word.index ?? 0;
        range.setStart(node, start);
        range.setEnd(node, start + word[0].length);
        if (range.getBoundingClientRect().right > contentRight) return true;
      }
    }

    const block = blockAncestor(node, cell);
    if (prevVisible && prevVisible.block !== block) prevVisible = null;
    if (blockRun && blockRun.block !== block) {
      if (blockRunSplitsUnit(blockRun, range)) return true;
      blockRun = null;
    }

    if (text.includes("·")) {
      for (let i = 0; i < text.length; i += 1) {
        if (text[i] !== "·") continue;
        range.setStart(node, i);
        range.setEnd(node, i + 1);
        const dotRect = range.getBoundingClientRect();
        if (dotRect.width === 0 || dotRect.height === 0) continue;
        if (isClippedFactMark(node.parentElement, cell, dotRect)) continue;
        let beforeIndex = -1;
        for (let j = i - 1; j >= 0; j -= 1) {
          if (!/\s/.test(text[j]!)) {
            beforeIndex = j;
            break;
          }
        }
        let prevRect: DOMRect | null = null;
        if (beforeIndex >= 0) {
          range.setStart(node, beforeIndex);
          range.setEnd(node, beforeIndex + 1);
          prevRect = range.getBoundingClientRect();
        } else if (prevVisible) {
          range.setStart(prevVisible.node, prevVisible.index);
          range.setEnd(prevVisible.node, prevVisible.index + 1);
          prevRect = range.getBoundingClientRect();
        } else {
          prevRect = previousInlineFlexSiblingRect(block, cell);
        }
        if (prevRect && prevRect.width > 0 && prevRect.height > 0 && dotRect.top >= prevRect.bottom) {
          return true;
        }
      }
    }

    if (!factMark) {
      if (insideTime) {
        if (blockRun && blockRunSplitsUnit(blockRun, range)) return true;
        blockRun = null;
      } else {
        if (!blockRun) blockRun = { block, nodes: [], full: "" };
        const start = blockRun.full.length;
        blockRun.nodes.push({ node, start, end: start + text.length });
        blockRun.full += text;
      }

      for (let i = text.length - 1; i >= 0; i -= 1) {
        if (!/\s/.test(text[i]!)) {
          prevVisible = { node, index: i, block };
          break;
        }
      }
    }
  }
  if (blockRun && blockRunSplitsUnit(blockRun, range)) return true;
  return false;
}

/**
 * True when the wide table on screen does not fit its box: the table scrolls sideways, or a
 * header or cell holds a word wider than its column (cells render with `WHOLE_WORD_CELL_STYLE`).
 */
function wideTableOverflows(container: HTMLElement, checkCells: boolean): boolean {
  const table = container.querySelector("table");
  if (!table) return false;
  for (let element = table.parentElement; element && element !== container; element = element.parentElement) {
    if (element.scrollWidth > element.clientWidth) return true;
  }
  if (!checkCells) return false;
  const range = document.createRange();
  for (const cell of table.querySelectorAll<HTMLTableCellElement>(":scope > thead > tr > th, :scope > tbody > tr > td")) {
    if (cellOverflows(cell, range)) return true;
  }
  return false;
}

/**
 * Shared register and log table (LAYOUT-SPEC §1, §2, §3 and §5, DESIGN 5.1).
 * Owns `dividers="rows"`, `hasHover`, `density` (by `kind`), and in-row control size via `SizeProvider`.
 * Bleeds to `LayoutContent padding={6}` and returns it to the first and last cells so text sits on the content line.
 * The row fill for hover, focus and selection is drawn by `ui.css` from `data-oc-kind` and `data-oc-row-hover`
 * (records rows: rounded, on the cells, no dividers), not by Astryx's row hover.
 */
export function RegisterTable<T extends Record<string, unknown>>({
  kind = "records",
  data,
  columns,
  narrowColumns,
  idKey,
  plugins,
  rowIndexStart,
  rowCount,
  emptyState,
  verticalAlign = "middle",
  textOverflow,
  isStriped,
  hasHover = true,
  "aria-label": ariaLabel,
  "aria-labelledby": ariaLabelledBy,
  "aria-busy": ariaBusy,
  tableRef,
  pagination,
  isOneColumnList = false,
  sortHeaders: sortable,
  factHeaders,
  factNames,
  hasSelectAll = true,
  recentlySavedRowId,
  onRecentlySavedEnd,
}: RegisterTableProps<T>) {
  useListKeyboard();
  const canStack = Boolean(narrowColumns);
  const viewportNarrow = useIsNarrow();
  const narrowPane = Boolean(usePageHostContext()?.isNarrowPane);
  const forcedNarrow = viewportNarrow || narrowPane;
  // While the register is stacked: the box width at which the wide table did not fit.
  const [stackedAt, setStackedAt] = useState<number | null>(null);
  const stackedAtRef = useRef(stackedAt);
  stackedAtRef.current = stackedAt;
  const retryWidthRef = useRef(0);
  // Stacked table text recorded right after stacking; if content changes (e.g. shrinks after an
  // async query settles or filters narrow), the register tries the wide layout again at the same width.
  const stackedContentRef = useRef<string | null>(null);
  // What the wide table showed, and in how much room, when its cells were last checked.
  const checkedRef = useRef("");
  const columnKeys = columns.map((column) => column.key).join("\n");
  const columnKeysRef = useRef(columnKeys);
  const relayoutRef = useRef<() => void>(() => {});
  // Set when a web font finished loading: the text was measured in the fallback font, so the register checks again.
  const fontsChangedRef = useRef(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mountedRef = useRef(false);
  const seenSavedIdRef = useRef<string | number | null>(null);
  const onRecentlySavedEndRef = useRef(onRecentlySavedEnd);
  onRecentlySavedEndRef.current = onRecentlySavedEnd;

  // Whether the rows' facts stand in columns: the box is wide enough, and no fact of this table (or of another table
  // of the page, `RowColumnsScope`) is cut in its place. Measured before the first paint and on every resize of the
  // box; the first guess, from the window, is right for a page with the sidebar open. A table whose facts were cut
  // keeps two-line rows and tries its columns again in a wider box or once it holds other records.
  const [boxFitsColumns, setBoxFitsColumns] = useState(() => typeof window !== "undefined" && window.innerWidth >= ROW_COLUMNS_MIN_PX + 320);
  const [columnsCutAt, setColumnsCutAt] = useState<number | null>(null);
  const columnsCutTitlesRef = useRef("");
  // The box width that prompted the try in columns now on screen, or 0. Rows in columns can be taller where a fact
  // wraps, and the scrollbar they bring takes its width from the box: a try that fails in that narrower box counts as
  // cut at the width that prompted it, so the two layouts never take turns (the stacked table below does the same).
  const columnsTriedAtRef = useRef(0);
  const columnsScope = useRowColumnsScope();
  const columnsScopeId = useId();
  const reportColumns = columnsScope?.report;
  const showsRowColumns = boxFitsColumns && !forcedNarrow && columnsCutAt === null && !columnsScope?.isBlocked;
  const sortHeaders = useMemo(() => {
    if (!showsRowColumns || !factHeaders) return sortable;
    // Every column is named, in the columns' order; one the list sorts by keeps its sort button.
    const sorted = new Map(sortable?.facts.map((fact) => [fact.key, fact]));
    return { title: sortable?.title, facts: factHeaders.map((fact) => sorted.get(fact.key) ?? fact) };
  }, [sortable, showsRowColumns, factHeaders]);
  const columnNames = useMemo(
    () => new Map((factNames ?? sortHeaders?.facts)?.map((fact) => [fact.key, fact.label])),
    [factNames, sortHeaders],
  );
  const hasPagination = Boolean(pagination);
  const checkRowColumnsRef = useRef<() => void>(() => {});
  useLayoutEffect(() => {
    checkRowColumnsRef.current = () => {
      const container = containerRef.current;
      if (!container) return;
      const width = boxWidth(container);
      if (width <= 0) return;
      if (showsRowColumns) {
        const actions = container.querySelectorAll<HTMLElement>(".oc-list-row-action[data-reserved] > button");
        if (actions.length) {
          // Reserve only the widest translated action, including on rows without one.
          const width = Math.max(...Array.from(actions, (action) => action.offsetWidth));
          container.style.setProperty("--oc-row-action-width", `${width}px`);
        }
      }
      if (sortHeaders?.facts.length) alignSortHeader(container, showsRowColumns);
      // Anticipate a peek's final column width as soon as the filter row wraps.
      const limit = factHeaders && !sortable
        ? container.closest<HTMLElement>("[data-peek-column-limit]")?.dataset.peekColumnLimit
        : undefined;
      const wide = width >= ROW_COLUMNS_MIN_PX && (limit === undefined || Number(limit) >= ROW_COLUMNS_MIN_PX);
      // The rows' titles are the same in both layouts, so they say when the table holds other records. No titles
      // (the rows are loading, or the table is between two renders) says nothing.
      const titles = Array.from(container.querySelectorAll(".oc-list-row-title"), (title) => title.textContent).join("\n");
      const triedAt = columnsTriedAtRef.current;
      if (showsRowColumns && triedAt > width && (!wide || factsAreCut(container))) {
        columnsTriedAtRef.current = 0;
        columnsCutTitlesRef.current = titles;
        setColumnsCutAt(triedAt);
        return;
      }
      if (wide !== boxFitsColumns) {
        columnsTriedAtRef.current = wide ? width : 0;
        setBoxFitsColumns(wide);
      }
      if (columnsCutAt !== null) {
        if (!wide || width > columnsCutAt || (titles !== "" && titles !== columnsCutTitlesRef.current)) {
          if (wide) columnsTriedAtRef.current = width;
          setColumnsCutAt(null);
        }
        return;
      }
      if (!wide || !showsRowColumns) return;
      if (factsAreCut(container)) {
        columnsCutTitlesRef.current = titles;
        setColumnsCutAt(width);
      } else if (wide === boxFitsColumns) {
        columnsTriedAtRef.current = 0;
      }
    };
    checkRowColumnsRef.current();
  });
  useLayoutEffect(() => {
    reportColumns?.(columnsScopeId, columnsCutAt === null);
  }, [reportColumns, columnsScopeId, columnsCutAt]);
  useLayoutEffect(() => () => reportColumns?.(columnsScopeId, true), [reportColumns, columnsScopeId]);
  useLayoutEffect(() => {
    const container = containerRef.current;
    if (!container || typeof ResizeObserver === "undefined") return undefined;
    const observer = new ResizeObserver(() => checkRowColumnsRef.current());
    observer.observe(container.parentElement ?? container);
    const fonts = typeof document !== "undefined" ? document.fonts : undefined;
    const onMeasure = () => checkRowColumnsRef.current();
    const page = container.closest(".oc-page-layout");
    page?.addEventListener("oc:peek-columns", onMeasure);
    fonts?.addEventListener("loadingdone", onMeasure);
    return () => {
      observer.disconnect();
      page?.removeEventListener("oc:peek-columns", onMeasure);
      fonts?.removeEventListener("loadingdone", onMeasure);
    };
  }, [hasPagination]);

  const narrow = forcedNarrow || (canStack && stackedAt !== null);
  const keepsWholeWords = canStack && !narrow && textOverflow !== "truncate";

  // The wide table shows while its box is at least 640 px and the table fits it (DESIGN.md 4.3).
  // Its cells are checked again only when its text or its box changed, not on renders that leave
  // both alone. On stacking, the register keeps the box width and stacked text, and tries the wide
  // table again in a wider box, with new columns, or when its content changes (such as shrinking
  // once secondary queries settle) while focus is outside it. A try that does not fit keeps the
  // width that prompted it and snapshots the new stacked text, so neither scrollbars nor unchanged
  // content prompt a loop.
  // A try commits and is checked before the browser paints.
  useLayoutEffect(() => {
    relayoutRef.current = () => {
      const container = containerRef.current;
      if (!container || !canStack || forcedNarrow) return;
      const width = boxWidth(container);
      if (width <= 0) return;
      const table = container.querySelector("table");
      if (stackedAt !== null) {
        const stackedText = tableCellText(table);
        if (stackedContentRef.current === null) {
          stackedContentRef.current = stackedText;
        }
        // A try renders the wide columns in place of the stacked ones, so the control that holds focus
        // unmounts with its row. A content change made from inside the register, such as a new owner
        // picked in a row, is tried once focus is elsewhere; until then the rows stay as they are.
        const contentChanged = fontsChangedRef.current || stackedText !== stackedContentRef.current;
        const holdsFocus = container.contains(document.activeElement);
        if (width >= NARROW_BREAKPOINT_PX && (width > stackedAt || (contentChanged && !holdsFocus))) {
          fontsChangedRef.current = false;
          retryWidthRef.current = Math.max(width, stackedAt);
          stackedContentRef.current = null;
          setStackedAt(null);
        }
        return;
      }
      if (fontsChangedRef.current) {
        fontsChangedRef.current = false;
        checkedRef.current = "";
      }
      const shown = [width, container.offsetHeight, table?.tHead?.rows[0]?.cells.length, table?.textContent].join("\n");
      if (shown === checkedRef.current) return;
      checkedRef.current = shown;
      const retryWidth = retryWidthRef.current;
      retryWidthRef.current = 0;
      if (width < NARROW_BREAKPOINT_PX || wideTableOverflows(container, textOverflow !== "truncate")) {
        checkedRef.current = "";
        stackedContentRef.current = null;
        setStackedAt(Math.max(width, retryWidth));
      }
    };
    if (!canStack || forcedNarrow) return;
    const columnsChanged = columnKeysRef.current !== columnKeys;
    columnKeysRef.current = columnKeys;
    if (columnsChanged && stackedAt !== null) {
      retryWidthRef.current = 0;
      stackedContentRef.current = null;
      setStackedAt(null);
      return;
    }
    relayoutRef.current();
  });

  // Follows every resize of the box the register sits in, such as a rail toggle, and focus leaving it: a
  // stacked register whose content changed from inside it tries the wide table as soon as focus is
  // elsewhere, not at its next render. A callback ref, so the observer and listener move to the new
  // container when adding or removing `pagination` remounts it.
  const observeContainer = useCallback((container: HTMLDivElement | null) => {
    containerRef.current = container;
    if (!container || !canStack || typeof ResizeObserver === "undefined") return undefined;
    // A stacked register tries its columns again once its box has stopped growing, not at every step of a window
    // being dragged wider, where each try would render the wide table and stack it again before the next step.
    let settle: number | undefined;
    const observer = new ResizeObserver(() => {
      if (stackedAtRef.current === null) {
        relayoutRef.current();
        return;
      }
      window.clearTimeout(settle);
      settle = window.setTimeout(() => relayoutRef.current(), RESIZE_SETTLE_MS);
    });
    if (container.parentElement) observer.observe(container.parentElement);
    observer.observe(container);
    const onFocusOut = (event: FocusEvent) => {
      if (event.relatedTarget instanceof Node && container.contains(event.relatedTarget)) return;
      queueMicrotask(() => relayoutRef.current());
    };
    container.addEventListener("focusout", onFocusOut);
    // A web font that loads after the first measure changes every cell's width without resizing the box.
    const fonts = typeof document !== "undefined" ? document.fonts : undefined;
    const onFontsLoaded = () => {
      fontsChangedRef.current = true;
      relayoutRef.current();
    };
    fonts?.addEventListener("loadingdone", onFontsLoaded);
    return () => {
      observer.disconnect();
      window.clearTimeout(settle);
      container.removeEventListener("focusout", onFocusOut);
      fonts?.removeEventListener("loadingdone", onFontsLoaded);
      if (containerRef.current === container) containerRef.current = null;
    };
  }, [canStack]);

  const activeColumns = useMemo(() => {
    const base = narrow && narrowColumns ? alignNarrowColumnKeys(columns, narrowColumns) : columns;
    if (!keepsWholeWords) return base;
    return base.map((column) =>
      column.renderCell
        ? { ...column, renderCell: (item: T) => keepWholeUnitsInNode(column.renderCell!(item)) }
        : column,
    );
  }, [narrow, narrowColumns, columns, keepsWholeWords]);
  const stacked = narrow && Boolean(narrowColumns);
  // A list column may be followed by one figure column (a readiness bar) whose meaning the rows show in words, or by
  // its row menu column.
  const oneColumn = activeColumns.length === 1 ? (narrow || isOneColumnList) : isOneColumnList && activeColumns.length === 2;
  const sorting = isOneColumnList && activeColumns.length === 1 && (sortHeaders?.title || sortHeaders?.facts.length) ? sortHeaders : undefined;
  const hidesHeaderRow = !sorting && oneColumn && (!plugins || !hasSelectAll);
  const hidesHeaderLabel = !sorting && isOneColumnList && oneColumn && Boolean(plugins) && hasSelectAll;
  const dropsSelectAll = Boolean(plugins) && !hasSelectAll;
  const density = kind === "log" ? "compact" : "balanced";
  const controlSize = kind === "log" ? "sm" : null;
  // With a fine pointer on a wide screen the checkbox column is slim and sits inside the row, in its fill, before the
  // title (ui.css): the checkbox's hit box (--spacing-6) with --spacing-2 before it and --spacing-1 after. The checkbox
  // shows on hover, on focus and once a row is selected.
  const gutterSelection = useMediaQuery(GUTTER_SELECTION_QUERY);
  const selectionWidth = gutterSelection ? 36 : kind === "log" ? 52 : 56;

  const hasSavedRow =
    recentlySavedRowId !== undefined
    && recentlySavedRowId !== null
    && data.some((item) => getRowId(item, idKey) === recentlySavedRowId);

  useEffect(() => {
    if (recentlySavedRowId === undefined || recentlySavedRowId === null) {
      seenSavedIdRef.current = null;
      return;
    }
    if (hasSavedRow) {
      seenSavedIdRef.current = recentlySavedRowId;
    } else if (seenSavedIdRef.current === recentlySavedRowId) {
      seenSavedIdRef.current = null;
      onRecentlySavedEndRef.current?.();
    }
  }, [recentlySavedRowId, hasSavedRow]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (seenSavedIdRef.current !== null) {
        queueMicrotask(() => {
          if (!mountedRef.current) {
            seenSavedIdRef.current = null;
            onRecentlySavedEndRef.current?.();
          }
        });
      }
    };
  }, []);

  useEffect(() => {
    if (recentlySavedRowId === undefined || recentlySavedRowId === null) return;
    const container = containerRef.current;
    if (!container) return;
    const handleAnimationCancel = (event: AnimationEvent) => {
      if (
        event.animationName === "oc-row-saved-highlight"
        && event.target instanceof HTMLTableRowElement
        && event.target.hasAttribute("data-oc-recently-saved")
      ) {
        onRecentlySavedEndRef.current?.();
      }
    };
    container.addEventListener("animationcancel", handleAnimationCancel);
    return () => {
      container.removeEventListener("animationcancel", handleAnimationCancel);
    };
  }, [recentlySavedRowId]);
  const resolvedPlugins = useMemo<Record<string, TablePlugin<T>> | undefined>(() => {
    const nextPlugins: Record<string, TablePlugin<T>> = plugins ? { ...plugins } : {};
    if (plugins) {
      const alignSelection: TablePlugin<T> = {
        rowModel: "flat",
        transformColumns(cols) {
          if (cols[0]?.key !== SELECTION_COLUMN_KEY) return cols;
          return [{ ...cols[0], width: pixel(selectionWidth) }, ...cols.slice(1)];
        },
        transformHeaderCell(props, column) {
          if (column.key !== SELECTION_COLUMN_KEY) return props;
          return {
            ...props,
            // The list's one `SelectAllRow` selects; this table's header keeps no checkbox of its own, only the
            // column's name for a screen reader, so the header cell above the row checkboxes is not empty.
            ...(dropsSelectAll ? { content: <VisuallyHidden>{translate("selectColumn")}</VisuallyHidden> } : {}),
            htmlProps: {
              ...props.htmlProps,
              className: props.htmlProps.className
                ? `${props.htmlProps.className} oc-selection-cell`
                : "oc-selection-cell",
            },
          };
        },
        transformBodyCell(props, column) {
          if (column.key !== SELECTION_COLUMN_KEY) return props;
          return {
            ...props,
            htmlProps: {
              ...props.htmlProps,
              className: props.htmlProps.className
                ? `${props.htmlProps.className} oc-selection-cell`
                : "oc-selection-cell",
            },
          };
        },
      };
      nextPlugins.ocSelectionAlign = alignSelection;
    }
    if (recentlySavedRowId !== undefined && recentlySavedRowId !== null) {
      const highlightSaved: TablePlugin<T> = {
        rowModel: "flat",
        transformBodyRow(props, item) {
          if (getRowId(item, idKey) !== recentlySavedRowId) return props;
          const prevOnAnimationEnd = props.htmlProps.onAnimationEnd;
          const htmlProps: SavedRowHtmlProps = {
            ...props.htmlProps,
            "data-oc-recently-saved": "true",
            onAnimationEnd: onRecentlySavedEnd
              ? (event) => {
                prevOnAnimationEnd?.(event);
                if (event.target === event.currentTarget && event.animationName === "oc-row-saved-highlight") {
                  onRecentlySavedEndRef.current?.();
                }
              }
              : prevOnAnimationEnd,
          };
          return {
            ...props,
            htmlProps,
          };
        },
      };
      nextPlugins.ocRecentlySaved = highlightSaved;
    }
    if (keepsWholeWords) {
      const wholeWordCell = <P extends { htmlProps: HTMLAttributes<HTMLTableCellElement> }>(props: P): P => ({
        ...props,
        htmlProps: { ...props.htmlProps, style: { ...props.htmlProps.style, ...WHOLE_WORD_CELL_STYLE } },
      });
      nextPlugins.ocWholeWords = {
        rowModel: "flat",
        transformHeaderCell: (props) => ({
          ...wholeWordCell(props),
          content: keepWholeUnitsInNode(props.content),
        }),
        transformBodyCell: wholeWordCell,
      };
    }
    if (!stacked) {
      // Each column but the last ends with the room the next column's own padding leaves to `COLUMN_GAP`, so text
      // never comes closer to the next column's text. A word that no longer fits stacks the register (#558's check).
      const gapEnd = `calc(${COLUMN_GAP} - ${CELL_PADDING[kind]})`;
      const columnGapCell = <P extends { htmlProps: HTMLAttributes<HTMLTableCellElement> }>(
        props: P,
        column: TableColumn<T>,
        columnIndex: number,
        cols: ReadonlyArray<TableColumn<T>>,
      ): P => {
        if (column.key === SELECTION_COLUMN_KEY || columnIndex >= cols.length - 1) return props;
        return { ...props, htmlProps: { ...props.htmlProps, style: { ...props.htmlProps.style, paddingInlineEnd: gapEnd } } };
      };
      nextPlugins.ocColumnGap = {
        rowModel: "flat",
        transformHeaderCell: (props, column, columnIndex, cols) => columnGapCell(props, column, columnIndex, cols),
        transformBodyCell: (props, column, _item, columnIndex, cols) => columnGapCell(props, column, columnIndex, cols),
      };
    }
    if (hidesHeaderRow) {
      // A stacked list with one column and no select-all of its own has nothing for a visible header row to label.
      nextPlugins.ocHideHeaderRow = {
        rowModel: "flat",
        transformHeaderCell: (props) => ({
          ...props,
          content: <VisuallyHidden>{props.content}</VisuallyHidden>,
          htmlProps: { ...props.htmlProps, style: { ...props.htmlProps.style, ...ZERO_HEIGHT_HEADER_CELL_STYLE } },
        }),
      };
    }
    if (sorting) nextPlugins.ocSort = registerSortPlugin(sorting, showsRowColumns, SELECTION_COLUMN_KEY);
    if (hidesHeaderLabel) {
      // A one-column list's header row holds only the select-all checkbox, whose own accessible name says what it
      // does. Its column name stays for screen readers. On a wide screen the checkbox stays out of sight until a row
      // is selected; where it always shows, "Select all" stands beside it, as in `SelectAllRow`.
      nextPlugins.ocHideHeaderLabel = {
        rowModel: "flat",
        transformHeaderCell: (props, column) => (column.key === SELECTION_COLUMN_KEY
          ? props
          : {
            ...props,
            content: (
              <>
                <VisuallyHidden>{props.content}</VisuallyHidden>
                {!gutterSelection && (
                  <span
                    className="oc-select-all-label"
                    aria-hidden="true"
                    onClick={(event) => event.currentTarget.closest("tr")?.querySelector<HTMLInputElement>("input[type=checkbox]")?.click()}
                  >
                    {translate("selectAll")}
                  </span>
                )}
              </>
            ),
          }),
      };
    }
    // R5: The whole register row is the target; clicking non-interactive space activates the row's
    // primary link or trigger without breaking text selection, checkboxes, cell links, or row menus.
    nextPlugins.ocRowClick = {
      rowModel: "flat",
      transformBodyRow(props) {
        const prevOnClick = props.htmlProps.onClick;
        return {
          ...props,
          htmlProps: {
            ...props.htmlProps,
            onClick: (event) => {
              const row = event.currentTarget;
              if (isSyntheticRowDelegation(row)) return;
              prevOnClick?.(event);
              const target = findPrimaryRowTarget(row);
              if (!target) return;
              activateRowTarget(event, row, target);
            },
          },
        };
      },
    };
    return Object.keys(nextPlugins).length > 0 ? nextPlugins : undefined;
  }, [plugins, sorting, showsRowColumns, hasSelectAll, selectionWidth, dropsSelectAll, recentlySavedRowId, idKey, onRecentlySavedEnd, keepsWholeWords, hidesHeaderRow, hidesHeaderLabel, gutterSelection, stacked, kind]);

  const table = (
    <SizeProvider value={controlSize}>
      <div
        ref={observeContainer}
        className="oc-whole-times oc-register-table"
        data-oc-kind={kind}
        data-oc-column-headers={hidesHeaderRow || hidesHeaderLabel ? undefined : "true"}
        data-oc-gutter-selection={gutterSelection ? "true" : undefined}
        data-oc-select-all-only={hidesHeaderLabel ? "true" : undefined}
        data-oc-row-hover={hasHover ? "true" : undefined}
        data-oc-whole-words={keepsWholeWords ? "true" : undefined}
        data-oc-empty={data.length === 0 && emptyState ? "true" : undefined}
      >
        <WideRegisterProvider value={keepsWholeWords}>
          <RowColumnNamesProvider value={columnNames}>
          <RowColumnsProvider value={showsRowColumns}>
          <Table<T>
            ref={tableRef}
            tabIndex={tableRef ? -1 : undefined}
            aria-label={ariaLabel}
            aria-labelledby={ariaLabelledBy}
            aria-busy={ariaBusy}
            data={[...data]}
            columns={activeColumns}
            idKey={idKey}
            density={density}
            dividers="rows"
            hasHover={false}
            verticalAlign={verticalAlign}
            textOverflow={textOverflow}
            isStriped={isStriped}
            plugins={resolvedPlugins}
            rowIndexStart={rowIndexStart}
            rowCount={rowCount}
            emptyState={emptyState}
          />
          </RowColumnsProvider>
          </RowColumnNamesProvider>
        </WideRegisterProvider>
      </div>
    </SizeProvider>
  );

  if (!pagination) return table;

  return (
    <VStack gap={4}>
      {table}
      {pagination}
    </VStack>
  );
}
