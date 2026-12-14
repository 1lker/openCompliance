import { useTableSelection, type TablePlugin, type TableSelectionState } from "@astryxdesign/core/Table";
import { useEffect, useMemo, useRef, useState } from "react";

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
};

/**
 * The selection of a register with a bulk action that takes at most `limit` rows:
 * - Select all, and a Shift-click range, select only as many rows as the limit leaves, and the rest of the rows
 *   stay unchecked; at the limit the unchecked rows' checkboxes are disabled.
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
  const allSelected = visibleSelected > 0 && rows.every((row) => selected.has(rowId(row)) || full);

  const plugin = useTableSelection<T>({
    getIsItemSelected: (row) => selected.has(rowId(row)),
    getIsItemEnabled: (row) => !full || selected.has(rowId(row)),
    getIsAllSelected: () => allSelected,
    getIsIndeterminate: () => visibleSelected > 0 && !allSelected,
    getRowLabel: getLabel,
    hasRowHighlight: false,
    onSelectItem: ({ item, isSelected }) => {
      const id = rowId(item);
      const range = shiftHeld.current ? idsBetween(rowsRef.current.map(rowId), anchor.current, id) : null;
      shiftHeld.current = false;
      change(range ?? [id], isSelected);
      anchor.current = id;
    },
    onSelectAll: ({ isAllSelected }) => {
      change(rowsRef.current.map(rowId), isAllSelected);
      anchor.current = null;
    },
  });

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

  return {
    plugin,
    state,
    items,
    countLabel: (count) => (count >= limit ? `${count} selected, the most at once` : `${count} selected`),
    clear: state.clearSelection,
  };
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
