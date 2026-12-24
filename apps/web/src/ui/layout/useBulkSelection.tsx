import { translate } from "../../i18n/controlsFrameworks";
import { formatCount } from "../format";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { useTableSelection, type TablePlugin, type TableSelectionState } from "@astryxdesign/core/Table";
import { cloneElement, isValidElement, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { SELECTION_COLUMN_KEY } from "./RegisterTable";

export type BulkSelectionOptions<T> = {
  /** The rows the table shows now. Selected rows that leave it (another page, a filter) stay selected. */
  rows: readonly T[];
  idKey: keyof T & string;
  /** The name a selected row keeps while it is off screen, for the dialog and the result that follow. */
  getLabel: (row: T) => string;
  /** The most rows a bulk action takes. The selection never holds more, whatever page the rows are on. */
  limit: number;
  /** The selection is dropped when this changes (workspace, member, role). A route change is not one. */
  scopeKey: string;
};

export type BulkSelection<T extends Record<string, unknown>> = {
  /** The table's `plugins.selection`. */
  plugin: TablePlugin<T>;
  /** For `TableSelectionToolbar`: the count and the one command that clears every selected row. */
  state: TableSelectionState;
  /** Every selected row, on screen or not, in the order they were selected. */
  items: readonly { id: string; label: string }[];
  /** The toolbar's count, saying so when the limit stopped the selection. */
  countLabel: (count: number) => string;
  clear: () => void;
  /** The one select-all of a list drawn as several tables (`SelectAllRow`), the same as a single table's header checkbox. */
  selectAll: SelectAllState;
};

/** A select-all checkbox: it follows the rows on screen, and a click selects or clears all of them. */
export type SelectAllState = {
  value: boolean | "indeterminate";
  isDisabled: boolean;
  toggle: () => void;
};

/**
 * The selection of a register with a bulk action that takes at most `limit` rows:
 * - Select all, and a Shift-click range, select only as many rows as the limit leaves, and the rest of the rows
 *   stay unchecked; at the limit the unchecked rows' checkboxes are disabled.
 * - The header checkbox follows the rows on screen: checked when every one is selected, mixed when some are, and
 *   disabled when the limit is reached and a row on screen is still unselected, so a click could add nothing.
 * - A Shift-click on a row checkbox selects, or clears, every row between it and the row last clicked.
 * - The selection is kept by id, so it survives paging, searching and filtering; only `clear`, a changed
 *   `scopeKey` or the caller after its action empties it.
 */
export function useBulkSelection<T extends Record<string, unknown>>({
  rows,
  idKey,
  getLabel,
  limit,
  scopeKey,
}: BulkSelectionOptions<T>): BulkSelection<T> {
  const [selected, setSelected] = useState<ReadonlyMap<string, string>>(() => new Map());
  const [shownScope, setShownScope] = useState(scopeKey);
  if (shownScope !== scopeKey) {
    setShownScope(scopeKey);
    setSelected(new Map());
  }

  const rowsRef = useRef(rows);
  rowsRef.current = rows;
  const getLabelRef = useRef(getLabel);
  getLabelRef.current = getLabel;
  const anchor = useRef<string | null>(null);
  const shiftHeld = useRef(false);

  useEffect(() => {
    const noteModifier = (event: MouseEvent) => {
      shiftHeld.current = event.shiftKey;
    };
    // A Shift-click would also extend the text selection across the rows between the two checkboxes.
    const keepTextUnselected = (event: MouseEvent) => {
      if (event.shiftKey && isRowCheckbox(event.target)) event.preventDefault();
    };
    document.addEventListener("click", noteModifier, true);
    document.addEventListener("mousedown", keepTextUnselected, true);
    return () => {
      document.removeEventListener("click", noteModifier, true);
      document.removeEventListener("mousedown", keepTextUnselected, true);
    };
  }, []);

  const rowId = (row: T) => String(row[idKey]);

  function change(ids: readonly string[], on: boolean) {
    setSelected((previous) => {
      const next = new Map(previous);
      if (on) {
        const labels = new Map(rowsRef.current.map((row) => [String(row[idKey]), getLabelRef.current(row)]));
        for (const id of ids) {
          if (next.size >= limit) break;
          if (!next.has(id)) next.set(id, labels.get(id) ?? id);
        }
      } else {
        for (const id of ids) next.delete(id);
      }
      return next;
    });
  }

  const full = selected.size >= limit;
  const visibleSelected = rows.filter((row) => selected.has(rowId(row))).length;
  const allSelected = rows.length > 0 && visibleSelected === rows.length;
  const someSelected = visibleSelected > 0 && !allSelected;
  // At the limit a click could only clear rows, so the header is enabled only while every row on screen is selected.
  const headerDisabled = full && !allSelected;

  function selectVisible(on: boolean) {
    change(rowsRef.current.map(rowId), on);
    anchor.current = null;
  }
  const selectVisibleRef = useRef(selectVisible);
  selectVisibleRef.current = selectVisible;

  const selection = useTableSelection<T>({
    getIsItemSelected: (row) => selected.has(rowId(row)),
    getIsItemEnabled: (row) => !full || selected.has(rowId(row)),
    getIsAllSelected: () => allSelected,
    getIsIndeterminate: () => someSelected,
    getRowLabel: getLabel,
    hasRowHighlight: false,
    onSelectItem: ({ item, isSelected }) => {
      const id = rowId(item);
      const range = shiftHeld.current ? idsBetween(rowsRef.current.map(rowId), anchor.current, id) : null;
      shiftHeld.current = false;
      change(range ?? [id], isSelected);
      anchor.current = id;
    },
    onSelectAll: ({ isAllSelected }) => selectVisible(isAllSelected),
  });

  // Astryx's select-all checkbox cannot be disabled, so a column header takes the place of its checkbox.
  const plugin = useMemo<TablePlugin<T>>(() => ({
    ...selection,
    transformColumns(columns) {
      return (selection.transformColumns?.(columns) ?? columns).map((column) => {
        if (column.key !== SELECTION_COLUMN_KEY || !isValidElement<{ children?: ReactNode }>(column.header)) return column;
        const checkbox = (
          <CheckboxInput
            label={translate("allRows")}
            isLabelHidden
            value={allSelected ? true : someSelected ? "indeterminate" : false}
            isDisabled={headerDisabled}
            onChange={() => selectVisibleRef.current(!allSelected)}
            size="sm"
          />
        );
        return { ...column, header: cloneElement(column.header, undefined, checkbox) };
      });
    },
  }), [selection, allSelected, someSelected, headerDisabled]);

  const state = useMemo<TableSelectionState>(() => ({
    selectedKeys: new Set(selected.keys()),
    selectedCount: selected.size,
    hasSelection: selected.size > 0,
    clearSelection: () => {
      anchor.current = null;
      setSelected(new Map());
    },
  }), [selected]);

  const items = useMemo(() => [...selected].map(([id, label]) => ({ id, label })), [selected]);

  const selectAll = useMemo<SelectAllState>(() => ({
    value: allSelected ? true : someSelected ? "indeterminate" : false,
    isDisabled: headerDisabled,
    toggle: () => selectVisibleRef.current(!allSelected),
  }), [allSelected, someSelected, headerDisabled]);

  return {
    plugin,
    state,
    items,
    countLabel: (count) => bulkCountLabel(count, limit),
    clear: state.clearSelection,
    selectAll,
  };
}

/** A selection toolbar's count, saying so once as many rows are selected as one bulk action takes. */
export function bulkCountLabel(count: number, limit: number): string {
  return translate(count >= limit ? "selectionLimit" : "selectionTotal", { value: formatCount(count) });
}

/** The ids from `from` to `to`, both included, in the order the rows are shown; null when either is not shown. */
function idsBetween(shown: readonly string[], from: string | null, to: string): string[] | null {
  if (from === null || from === to) return null;
  const start = shown.indexOf(from);
  const end = shown.indexOf(to);
  if (start < 0 || end < 0) return null;
  return start < end ? shown.slice(start, end + 1) : shown.slice(end, start + 1).reverse();
}

function isRowCheckbox(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  const box = target instanceof HTMLInputElement ? target : target.closest("label")?.querySelector("input");
  return box instanceof HTMLInputElement && box.type === "checkbox" && box.closest("td, th, [role=\"cell\"], [role=\"columnheader\"]") !== null;
}
