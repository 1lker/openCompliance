import { FilterBar } from "../layout/FilterBar";
import { translate } from "../../i18n/controlsFrameworks";
import { formatCount } from "../format";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import {
  proportional, Table, TableBody, TableCell, TableHeader, TableHeaderCell, TableRow, type TableColumn,
} from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { VStack } from "@astryxdesign/core/VStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { SEARCH_DEBOUNCE_MS } from "../../shared/limits";
import { WIDE_DRAWER_MIN_WIDTH_REM } from "../overlay/widths";
import { EmptyState } from "../states/EmptyState";
import { Notice } from "../states/Notice";
import "../ui.css";

/** Narrower than the narrowest wide drawer: the drawer fills the screen and a row stacks its columns. */
const NARROW_QUERY = `(width < ${WIDE_DRAWER_MIN_WIDTH_REM}rem)`;

/** Column headings for the shared record picker table. */
export type PickerColumns = {
  /** Heading for the record/checkbox column (used in wide and narrow modes). Defaults to "Record". */
  record?: string;
  /** Heading for the second column (`record.result`). Defaults to "Result". Pass `null` to omit on wide screens. */
  result?: string | null;
  /** Heading for the third column (`record.date`). Defaults to "Date". Pass `null` to omit on wide screens. */
  date?: string | null;
};

/** One row the record picker offers. */
export type PickerRecord = {
  key: string;
  title: string;
  /** The record type, said in words (`Check`). */
  kind: string;
  /** A shortened identifier, as supporting text. */
  reference?: string;
  /** The record's own result or state. */
  result?: ReactNode;
  /** The governing date, with the server's answer for it (outside the period, unavailable). */
  date?: ReactNode;
  /** When present on an unselected row, disables its checkbox with this explanation and excludes it from Select all. */
  disabledReason?: string;
  /** Optional mutual-exclusion group key; at most one unselected row per group is included in Select all room math and `onToggleAll` (first shown row wins). */
  conflictGroup?: string;
};

/** One filter above the list. The host applies it, on the server when the list is paged. */
export type PickerFilter = {
  label: string;
  options: readonly { value: string; label: string }[];
  value: string[];
  onChange: (value: string[]) => void;
  /** Defaults to "Any". */
  placeholder?: string;
};

/** One chosen record in the tray. `warning` is the server's answer the person should see before submitting. */
export type TrayItem = {
  key: string;
  label: string;
  /** Facts that tell the item apart from others of its kind, such as a scanner's verdict. */
  detail?: ReactNode;
  warning?: ReactNode;
  /** Marks the item the server refused on submit, so the form's banner can move focus to it. */
  isRefused?: boolean;
  onRemove: () => void;
};

/** `3 of 50 selected` against a documented limit, or `3 selected` when unbounded. */
export function selectionCountText(count: number, limit?: number): string {
  return limit === undefined ? translate("selectionTotal", { value: formatCount(count) }) : translate("selectedCount", { selected: formatCount(count), total: formatCount(limit) });
}

/** Why a record cannot be ticked once the limit is reached. */
export function limitReason(limit: number): string {
  return translate("limitReached", { limit: formatCount(limit) });
}

/** Why the rows shown cannot all be added at once while there is still room for some of them. */
export function roomReason(room: number, limit: number): string {
  return translate("roomRemaining", { room: formatCount(room), limit: formatCount(limit) });
}

/** Updates an ordered list of selected picker keys when one row is toggled. */
export function togglePickerKey(current: readonly string[], key: string, checked: boolean): string[] {
  if (checked) return current.includes(key) ? [...current] : [...current, key];
  return current.filter((item) => item !== key);
}

/** Updates an ordered list of selected picker keys when a batch of rows is toggled. */
export function togglePickerKeys(current: readonly string[], keys: readonly string[], checked: boolean): string[] {
  if (checked) {
    const next = [...current];
    for (const key of keys) {
      if (!next.includes(key)) next.push(key);
    }
    return next;
  }
  const removed = new Set(keys);
  return current.filter((item) => !removed.has(item));
}

/** Multi-select key state and row/batch toggle handlers for `RecordPicker`. */
export function usePickerSelection() {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds]);
  const toggleOne = useCallback(
    (record: PickerRecord, checked: boolean) =>
      setSelectedIds((current) => togglePickerKey(current, record.key, checked)),
    [],
  );
  const toggleMany = useCallback(
    (rows: PickerRecord[], checked: boolean) =>
      setSelectedIds((current) => togglePickerKeys(current, rows.map((row) => row.key), checked)),
    [],
  );
  const removeKey = useCallback(
    (key: string) => setSelectedIds((current) => current.filter((item) => item !== key)),
    [],
  );
  const clear = useCallback(() => setSelectedIds([]), []);
  return { selectedIds, selectedSet, setSelectedIds, toggleOne, toggleMany, removeKey, clear };
}

/** Skeleton rows while the first page loads, one row tall each. */
const LOADING_ROWS = ["first", "second", "third"] as const;

/**
 * The one record picker (pattern 9): search, filters, a table with a checkbox per row and, when more than
 * one record may be chosen, a select-all for the rows the search and filters show. It has no button of its
 * own to submit: the host's footer holds the one primary action, and the tray of chosen records is `SelectionTray`.
 */
export function RecordPicker({
  label,
  columns,
  selectAllLabel,
  compactFilters = false,
  resultKind = "status",
  records,
  selectedKeys,
  pendingKeys,
  count,
  limit,
  isSingleChoice = false,
  onToggle,
  onToggleAll,
  search,
  onSearch,
  searchLabel,
  searchDescription,
  filters = [],
  loading,
  error,
  onRetry,
  hasMore,
  loadingMore,
  onLoadMore,
  isDisabled = false,
  emptyText,
  noMatchText,
}: {
  /** Plural noun for the records (`Checks`). */
  label: string;
  /** Domain-specific headings for the table columns; omitted fields default to Record, Result, Date. */
  columns?: PickerColumns;
  /** Content kind of the second column (`record.result`). Default `"status"` sizes status and date columns to their content; `"prose"` gives a descriptive second column balanced width alongside the title. */
  resultKind?: "status" | "prose";
  /** Keep labeled search and facet controls together in the drawer. */
  compactFilters?: boolean;
  /** A drawer with a persistent selection count can use a plain select-all label. */
  selectAllLabel?: string;
  records: readonly PickerRecord[];
  selectedKeys: ReadonlySet<string>;
  /** Rows whose choice is still being confirmed by the server. */
  pendingKeys?: ReadonlySet<string>;
  count: number;
  limit?: number;
  /** One record is chosen: ticking another row moves the choice there, so no row waits for the first to be cleared. */
  isSingleChoice?: boolean;
  onToggle: (record: PickerRecord, checked: boolean) => void;
  onToggleAll: (records: PickerRecord[], checked: boolean) => void;
  search: string;
  /** Called while the user types, once typing settles, and at once on Enter or when the box is cleared. */
  onSearch: (search: string) => void;
  searchLabel: string;
  searchDescription?: string;
  filters?: readonly PickerFilter[];
  loading: boolean;
  error?: string;
  onRetry?: () => void;
  hasMore: boolean;
  loadingMore: boolean;
  onLoadMore: () => void;
  isDisabled?: boolean;
  emptyText: string;
  noMatchText: string;
}) {
  const [draft, setDraft] = useState(search);
  const lastSent = useRef(search);
  const send = (text: string) => {
    lastSent.current = text;
    onSearch(text);
  };
  const sendRef = useRef(send);
  sendRef.current = send;
  const isNarrow = useMediaQuery(NARROW_QUERY);
  // The host's answer to what was typed here is not written back: it is trimmed, and more may have been typed since.
  useEffect(() => {
    if (search === lastSent.current) return;
    lastSent.current = search;
    setDraft(search);
  }, [search]);
  useEffect(() => {
    const trimmed = draft.trim();
    if (trimmed === search) return;
    const timer = window.setTimeout(() => sendRef.current(trimmed), SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [draft, search]);
  const noun = label.toLowerCase();
  const atLimit = !isSingleChoice && limit !== undefined && count >= limit;
  // A row the server is still confirming reads as ticked, so a tick never seems to be lost.
  const isChosen = (key: string) => selectedKeys.has(key) || (pendingKeys?.has(key) ?? false);
  const selectable = records.filter((record) => isChosen(record.key) || record.disabledReason === undefined);
  const chosenOnPage = selectable.filter((record) => isChosen(record.key));
  const rawUnselected = selectable.filter((record) => !isChosen(record.key));
  const chosenGroups = new Set(chosenOnPage.flatMap((record) => (record.conflictGroup ? [record.conflictGroup] : [])));
  const seenGroups = new Set<string>(chosenGroups);
  const addable: PickerRecord[] = [];
  for (const record of rawUnselected) {
    if (record.conflictGroup) {
      if (seenGroups.has(record.conflictGroup)) continue;
      seenGroups.add(record.conflictGroup);
    }
    addable.push(record);
  }
  const shownSelected = chosenOnPage.length;
  const totalSelectable = shownSelected + addable.length;
  const allShown = totalSelectable > 0 && addable.length === 0;
  const roomLeft = limit === undefined ? Number.POSITIVE_INFINITY : Math.max(limit - count, 0);
  // The box adds the selectable unticked rows shown when they all fit; otherwise it clears the ticked ones.
  const canAddAll = addable.length > 0 && addable.length <= roomLeft;
  const narrowed = search.trim() !== "" || filters.some((filter) => filter.value.length > 0);
  const recordHeader = columns?.record ?? translate("record");
  const resultHeader = columns?.result === undefined ? translate("result") : columns.result;
  const dateHeader = columns?.date === undefined ? translate("date") : columns.date;

  const choose = (record: PickerRecord) => {
    const checked = isChosen(record.key);
    const visibleReason = !checked ? record.disabledReason : undefined;
    const rowDisabledReason = !checked
      ? (record.disabledReason ?? (atLimit && limit !== undefined ? limitReason(limit) : undefined))
      : undefined;
    const metadata = [record.kind, record.reference].filter(Boolean).join(" · ");
    const description = [metadata, visibleReason].filter(Boolean).join(" · ") || undefined;
    return (
      <CheckboxInput
        className="oc-picker-checkbox"
        label={record.title}
        description={description}
        value={checked}
        isDisabled={isDisabled || rowDisabledReason !== undefined}
        disabledMessage={visibleReason ? undefined : rowDisabledReason}
        onChange={(next) => onToggle(record, next)}
      />
    );
  };
  // On a narrow screen the result and the date wrap under the title instead of squeezing it.
  // On wide screens:
  // - default ("status") composes Astryx Table in children mode (table-layout: auto) so the status
  //   and date columns size to their content (badges and periods never clip) and the title takes the
  //   remaining width;
  // - "prose" (e.g. ScopeEntryPicker register mode's Description column) uses Astryx proportional
  //   columns so both the name and prose description read cleanly while the date stays compact.
  const useContentSizedColumns = !isNarrow && resultKind === "status";
  const tableColumns: TableColumn<PickerRecord>[] = [];
  if (isNarrow) {
    tableColumns.push({
      key: "title",
      header: recordHeader,
      width: proportional(1, { minWidth: 0 }),
      renderCell: (record) => (
        <VStack gap={1}>
          {choose(record)}
          {Boolean(record.result || record.date) && (
            <HStack className="oc-picker-record-facts" gap={2} vAlign="center" wrap="wrap">{record.result}{record.date}</HStack>
          )}
        </VStack>
      ),
    });
  } else if (!useContentSizedColumns) {
    tableColumns.push({
      key: "title",
      header: recordHeader,
      width: proportional(2, { minWidth: 0 }),
      renderCell: choose,
    });
    if (resultHeader !== null) {
      tableColumns.push({
        key: "result",
        header: resultHeader,
        width: proportional(2, { minWidth: 0 }),
        renderCell: (record) => record.result,
      });
    }
    if (dateHeader !== null) {
      tableColumns.push({
        key: "date",
        header: dateHeader,
        width: proportional(1, { minWidth: 0 }),
        renderCell: (record) => record.date,
      });
    }
  }

  const searchField = (
    <TextInput
      label={searchLabel}
      labelTooltip={searchDescription}
      type="search"
      enterKeyHint="search"
      startIcon="search"
      hasClear
      value={draft}
      isDisabled={isDisabled}
      onChange={(text) => {
        setDraft(text);
        if (text === "") send("");
      }}
      onEnter={() => send(draft.trim())}
      onKeyDown={(event) => {
        // The picker sits inside its host's form: Enter searches and never submits that form.
        if (event.key === "Enter") event.preventDefault();
      }}
    />
  );
  const facets = filters.map((filter) => (
    <MultiSelector
      key={filter.label}
      label={filter.label}
      options={filter.options.map((option) => ({ ...option }))}
      value={filter.value}
      onChange={filter.onChange}
      placeholder={filter.placeholder ?? translate("any")}
      hasClear
      isDisabled={isDisabled}
    />
  ));
  return (
    <VStack
      as="section"
      gap={3}
      aria-label={translate("chooseRecords", { noun })}
      data-compact-picker={compactFilters || undefined}
      data-has-query={compactFilters && draft.length > 0 ? "true" : undefined}
    >
      {compactFilters ? (
        <FilterBar label={label} committedSearch="">{searchField}{facets}</FilterBar>
      ) : (
        <>
          {searchField}
          {filters.length > 0 && <HStack gap={2} wrap="wrap">{facets}</HStack>}
        </>
      )}
      {error && (
        <Notice
          status="error"
          title={error}
          description={translate("keepSelection")}
          action={onRetry ? <Button label={translate("retry")} variant="secondary" isDisabled={isDisabled} onClick={onRetry} /> : undefined}
        />
      )}
      {loading ? (
        <VStack gap={2} role="status" aria-label={translate("loadingRecords", { noun })}>
          {LOADING_ROWS.map((row) => <Skeleton key={row} width="100%" height="var(--spacing-10)" />)}
        </VStack>
      ) : records.length === 0 ? (
        !error && (narrowed
          ? <EmptyState variant="no-results" placement={compactFilters ? "page" : "region"}>{noMatchText}</EmptyState>
          : <EmptyState variant="first-use" placement="region">{emptyText}</EmptyState>)
      ) : (
        <>
          {!isSingleChoice && totalSelectable > 0 && (
            <CheckboxInput
              className="oc-picker-checkbox"
              label={selectAllLabel ?? translate("selectShown", { value: formatCount(totalSelectable) })}
              value={allShown ? true : shownSelected > 0 ? "indeterminate" : false}
              isDisabled={isDisabled || (shownSelected === 0 && !canAddAll)}
              disabledMessage={shownSelected === 0 && !canAddAll && addable.length > 0 && limit !== undefined
                ? (roomLeft === 0 ? limitReason(limit) : roomReason(roomLeft, limit))
                : undefined}
              onChange={() => {
                if (canAddAll) onToggleAll(addable, true);
                else onToggleAll(chosenOnPage, false);
              }}
            />
          )}
          <div className="oc-whole-times oc-picker-table">
            {useContentSizedColumns ? (
              <Table
                aria-label={label}
                density={compactFilters ? "balanced" : "compact"}
                dividers="rows"
                hasHover
                verticalAlign="middle"
              >
                <TableHeader>
                  <TableRow isHeaderRow>
                    <TableHeaderCell scope="col">{recordHeader}</TableHeaderCell>
                    {resultHeader !== null && <TableHeaderCell scope="col">{resultHeader}</TableHeaderCell>}
                    {dateHeader !== null && <TableHeaderCell scope="col">{dateHeader}</TableHeaderCell>}
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {records.map((record) => (
                    <TableRow key={record.key}>
                      <TableCell>{choose(record)}</TableCell>
                      {resultHeader !== null && <TableCell>{record.result}</TableCell>}
                      {dateHeader !== null && <TableCell>{record.date}</TableCell>}
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            ) : (
              <Table
                aria-label={label}
                data={[...records]}
                columns={tableColumns}
                idKey="key"
                density={compactFilters ? "balanced" : "compact"}
                dividers="rows"
                hasHover
                verticalAlign="middle"
              />
            )}
          </div>
        </>
      )}
      {atLimit && limit !== undefined && <Text as="p" type="supporting" color="secondary">{limitReason(limit)}</Text>}
      {hasMore && !loading && (
        <Button
          label={translate("moreRecordsToLoad", { noun })}
          variant="secondary"
          size="sm"
          isLoading={loadingMore}
          isDisabled={isDisabled || loadingMore}
          onClick={onLoadMore}
        />
      )}
    </VStack>
  );
}

/**
 * The tray of chosen records, for the drawer's footer above its button (pattern 9): the count against the limit,
 * announced to screen readers, and the chosen records as removable tokens with the server's warning beside each.
 * The tokens are one line. When they do not fit it, at any width, the tray shows its count alone, and the count
 * opens the list. Removing an item moves focus to the next one.
 */
export function SelectionTray({
  items,
  count,
  limit,
  note,
  isDisabled = false,
}: {
  items: readonly TrayItem[];
  count: number;
  limit?: number;
  note?: string;
  isDisabled?: boolean;
}) {
  const section = useRef<HTMLElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const listId = useId();
  const [focusAfterRemove, setFocusAfterRemove] = useState<string | null>(null);
  // The tokens do not fit one line. The line stays laid out, unseen, so a wider drawer or fewer items can show it again.
  const [overflowing, setOverflowing] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const layout = !overflowing ? "line" : expanded ? "list" : "folded";
  const layoutRef = useRef(layout);
  layoutRef.current = layout;
  const hasRefused = items.some((item) => item.isRefused);

  const measure = () => {
    const line = list.current;
    if (!line) setOverflowing(false);
    else if (layoutRef.current !== "list") setOverflowing(line.scrollWidth > line.clientWidth);
  };
  useLayoutEffect(measure);
  useEffect(() => {
    const frame = section.current;
    if (!frame) return undefined;
    const observer = new ResizeObserver(measure);
    observer.observe(frame);
    return () => observer.disconnect();
  }, []);
  useEffect(() => {
    if (!overflowing) setExpanded(false);
  }, [overflowing]);
  // The form's banner sends focus to the first refused item, which has to be on the screen.
  useEffect(() => {
    if (hasRefused && overflowing) setExpanded(true);
  }, [hasRefused, overflowing]);

  useEffect(() => {
    if (focusAfterRemove === null) return;
    const remove = (key: string) => list.current?.querySelector<HTMLElement>(`[data-tray-key="${CSS.escape(key)}"] button`);
    (remove(focusAfterRemove) ?? list.current?.querySelector<HTMLElement>("[data-tray-key] button"))?.focus();
    setFocusAfterRemove(null);
  }, [focusAfterRemove, items]);

  const countText = selectionCountText(count, limit);
  return (
    <VStack as="section" ref={section} gap={1} className="oc-tray" aria-label={translate("selectedItems")}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <div role="status" aria-live="polite">
          {overflowing ? (
            <Button
              label={countText}
              variant="ghost"
              size="sm"
              icon={<Icon icon={expanded ? "chevronDown" : "chevronRight"} size="sm" />}
              aria-expanded={expanded}
              aria-controls={listId}
              onClick={() => setExpanded((open) => !open)}
            />
          ) : (
            <Text type="supporting" color="secondary">{countText}</Text>
          )}
        </div>
        {note && <Text type="supporting" color="secondary">{note}</Text>}
      </HStack>
      {items.length > 0 && (
        <div
          id={listId}
          ref={list}
          role="list"
          className={`oc-tray-items ${layout === "list" ? "oc-tray-list" : layout === "folded" ? "oc-tray-folded" : "oc-tray-line"}`}
        >
          {items.map((item, index) => (
            <HStack
              role="listitem"
              key={item.key}
              gap={2}
              vAlign="center"
              wrap={layout === "list" ? "wrap" : "nowrap"}
              data-tray-key={item.key}
              data-refused-row={item.isRefused ? "" : undefined}
              tabIndex={item.isRefused ? -1 : undefined}
            >
              <Token
                label={item.label}
                isDisabled={isDisabled}
                onRemove={() => {
                  setFocusAfterRemove(items[index + 1]?.key ?? items[index - 1]?.key ?? null);
                  item.onRemove();
                }}
              />
              {item.detail}
              {item.warning}
            </HStack>
          ))}
        </div>
      )}
    </VStack>
  );
}
