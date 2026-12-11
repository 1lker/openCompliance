import { SizeProvider } from "@astryxdesign/core/SizeContext";
import { pixel, Table, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type HTMLAttributes, type ReactNode, type Ref } from "react";
import { NARROW_BREAKPOINT_PX, useIsNarrow } from "../breakpoints";
import { usePageHostContext } from "./PageHostContext";
import "../ui.css";

const SELECTION_COLUMN_KEY = "__xds_selection";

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
  /** Optional stacked single-column layout shown automatically below 640 px (or when an inner sidebar narrows the table below 640 px) (DESIGN 4.3, LAYOUT-SPEC §6). */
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
 * Shared register and log table (LAYOUT-SPEC §1, §2, §3 and §5, DESIGN 5.1).
 * Owns `dividers="rows"`, `hasHover`, `density` (by `kind`), and in-row control size via `SizeProvider`.
 * Bleeds to `LayoutContent padding={6}` and returns it to the first and last cells so text sits on the content line.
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
  recentlySavedRowId,
  onRecentlySavedEnd,
}: RegisterTableProps<T>) {
  const host = usePageHostContext();
  const hasInnerNav = Boolean(host?.hasInnerNav);
  const observeContainer = hasInnerNav && Boolean(narrowColumns);
  const viewportNarrow = useIsNarrow();
  const [containerNarrow, setContainerNarrow] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const mountedRef = useRef(false);
  const seenSavedIdRef = useRef<string | number | null>(null);
  const onRecentlySavedEndRef = useRef(onRecentlySavedEnd);
  onRecentlySavedEndRef.current = onRecentlySavedEnd;

  useLayoutEffect(() => {
    if (!observeContainer) {
      setContainerNarrow(false);
      return;
    }
    const container = containerRef.current;
    if (!container) return;

    const update = () => {
      const width = container.getBoundingClientRect().width;
      if (width > 0) {
        setContainerNarrow(width < NARROW_BREAKPOINT_PX);
      }
    };

    update();

    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(update);
    observer.observe(container);
    return () => {
      observer.disconnect();
    };
  }, [observeContainer]);

  const narrow = viewportNarrow || Boolean(host?.isNarrowPane) || (observeContainer && containerNarrow);
  const activeColumns = useMemo(
    () => (narrow && narrowColumns ? alignNarrowColumnKeys(columns, narrowColumns) : columns),
    [narrow, narrowColumns, columns],
  );
  const density = kind === "log" ? "compact" : "balanced";
  const controlSize = kind === "log" ? "sm" : null;
  const selectionWidth = kind === "log" ? 52 : 56;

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
    return Object.keys(nextPlugins).length > 0 ? nextPlugins : undefined;
  }, [plugins, selectionWidth, recentlySavedRowId, idKey, onRecentlySavedEnd]);

  const table = (
    <SizeProvider value={controlSize}>
      <div ref={containerRef} className="oc-whole-times oc-register-table">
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
          hasHover={hasHover}
          verticalAlign={verticalAlign}
          textOverflow={textOverflow}
          isStriped={isStriped}
          plugins={resolvedPlugins}
          rowIndexStart={rowIndexStart}
          rowCount={rowCount}
          emptyState={emptyState}
        />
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
