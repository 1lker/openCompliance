import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ActivityScopeError } from "../activity/transport";
import { sameAccess, sessionScopeKey } from "../shared/access";
import { isAuthError, type ApiError } from "../shared/apiError";
import { Actions, ContentStack, PageFailure } from "../ui/layout";
import { FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import {
  RecordPicker,
  SelectionTray,
  type PickerColumns,
  type PickerRecord,
  type TrayItem,
} from "../ui/pickers/RecordPicker";

const SINGLE_RECORD_LIMIT = 1;

export type PagedBrowseResult<Item, Cursor> = {
  access: WorkspaceAccess | undefined;
  items: Item[];
  nextCursor: Cursor | null;
};

type PagedBrowseError<Cursor> = {
  message: string;
  term: string;
  cursor: Cursor | null;
};

export type DsrSinglePagedTargetPickerProps<Item, Cursor> = {
  access: WorkspaceAccess;
  open: boolean;
  canBrowse: boolean;
  value: string;
  onChange: (nextRecordId: string) => void;
  status?: { type: "error"; message: string };
  isDisabled: boolean;
  onAccessChange: (error?: ApiError) => void;
  getKey: (item: Item) => string;
  toPickerRecord: (item: Item) => PickerRecord;
  canSelectItem?: (item: Item) => boolean;
  trayLabel: (item: Item) => string;
  fetchPage: (
    access: WorkspaceAccess,
    term: string,
    cursor: Cursor | null,
    signal: AbortSignal,
  ) => Promise<PagedBrowseResult<Item, Cursor>>;
  onSelectItem?: (item: Item | null) => void;
  onReset?: () => void;
  resetSignal?: number;
  children?: ReactNode;
  label: string;
  noun: string;
  columns: PickerColumns;
  searchLabel: string;
  searchDescription: string;
  emptyText: string;
  noMatchText: string;
  loadErrorMessage: string;
  deniedTitle: string;
  deniedDescription: string;
  manualDescription: string;
  manualPlaceholder: string;
};

function ManualRecordFallback({
  noun,
  description,
  placeholder,
  value,
  onChange,
  onRetry,
  status,
  isDisabled,
}: {
  noun: string;
  description: string;
  placeholder: string;
  value: string;
  onChange: (next: string) => void;
  onRetry: () => void;
  status?: { type: "error"; message: string };
  isDisabled: boolean;
}) {
  const { t } = useTranslation("privacy");
  return (
    <ContentStack>
      <Text color="secondary">
        {t("dsr.browseFailed", { noun })}
      </Text>
      <Actions>
        <Button label={t("actions.retry")} variant="secondary" isDisabled={isDisabled} onClick={onRetry} />
      </Actions>
      <TextInput
        label={t("dsr.recordId")}
        description={description}
        placeholder={placeholder}
        value={value}
        onChange={onChange}
        status={status}
        isDisabled={isDisabled}
      />
    </ContentStack>
  );
}

/**
 * Shared single-select cursor-paged picker for DSR erasure evidence classes.
 * Owns capability gating, `sameAccess` / `ActivityScopeError` scope enforcement,
 * abort handling, exact cursor-preserving retries, and `RecordPicker` + `SelectionTray` plumbing.
 */
export function DsrSinglePagedTargetPicker<Item, Cursor>({
  access,
  open,
  canBrowse,
  value,
  onChange,
  status,
  isDisabled,
  onAccessChange,
  getKey,
  toPickerRecord,
  canSelectItem,
  trayLabel,
  fetchPage,
  onSelectItem,
  onReset,
  resetSignal = 0,
  children,
  label,
  noun,
  columns,
  searchLabel,
  searchDescription,
  emptyText,
  noMatchText,
  loadErrorMessage,
  deniedTitle,
  deniedDescription,
  manualDescription,
  manualPlaceholder,
}: DsrSinglePagedTargetPickerProps<Item, Cursor>) {
  const { t } = useTranslation("privacy");
  const scopeKey = sessionScopeKey(access).join("\0");
  const [searchState, setSearchState] = useState<{ scopeKey: string; term: string }>({
    scopeKey,
    term: "",
  });
  const search = searchState.scopeKey === scopeKey ? searchState.term : "";
  const setSearch = (term: string) => setSearchState({ scopeKey, term });

  const [items, setItems] = useState<Item[]>();
  const [nextCursor, setNextCursor] = useState<Cursor | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [initialError, setInitialError] = useState(false);
  const [loadError, setLoadError] = useState<PagedBrowseError<Cursor> | null>(null);
  const [selectedItem, setSelectedItem] = useState<Item | null>(null);

  const listAbort = useRef<AbortController | null>(null);
  const itemsRef = useRef<Item[] | undefined>(undefined);
  itemsRef.current = items;
  const prevScopeKeyRef = useRef(scopeKey);
  const prevResetSignalRef = useRef(resetSignal);

  const accessRef = useRef(access);
  accessRef.current = access;
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;
  const fetchPageRef = useRef(fetchPage);
  fetchPageRef.current = fetchPage;
  const getKeyRef = useRef(getKey);
  getKeyRef.current = getKey;
  const canSelectItemRef = useRef(canSelectItem);
  canSelectItemRef.current = canSelectItem;
  const onSelectItemRef = useRef(onSelectItem);
  onSelectItemRef.current = onSelectItem;
  const onResetRef = useRef(onReset);
  onResetRef.current = onReset;
  const loadErrorMessageRef = useRef(loadErrorMessage);
  loadErrorMessageRef.current = loadErrorMessage;

  function clearState() {
    listAbort.current?.abort();
    itemsRef.current = undefined;
    setItems(undefined);
    setNextCursor(null);
    setSelectedItem(null);
    setLoading(false);
    setLoadingMore(false);
    setInitialError(false);
    setLoadError(null);
    onResetRef.current?.();
    onChangeRef.current("");
  }

  function fetchRows(term: string, cursor: Cursor | null) {
    listAbort.current?.abort();
    const controller = new AbortController();
    listAbort.current = controller;
    const requestAccess = accessRef.current;
    if (cursor === null) {
      setLoading(true);
      setInitialError(false);
      setLoadError(null);
      setNextCursor(null);
    } else {
      setLoadingMore(true);
      setLoadError(null);
    }
    fetchPageRef.current(requestAccess, term, cursor, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (
          !page.access
          || !sameAccess(requestAccess, page.access)
          || !sameAccess(accessRef.current, page.access)
        ) {
          clearState();
          onAccessChangeRef.current();
          return;
        }
        const keyOf = getKeyRef.current;
        setItems((current) => {
          const next = cursor !== null && current
            ? [...current, ...page.items.filter((item) => !current.some((existing) => keyOf(existing) === keyOf(item)))]
            : page.items;
          itemsRef.current = next;
          return next;
        });
        setNextCursor(page.nextCursor);
        setInitialError(false);
        setLoadError(null);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (failure instanceof ActivityScopeError) {
          clearState();
          onAccessChangeRef.current();
          return;
        }
        if (isAuthError(failure)) {
          clearState();
          onAccessChangeRef.current(failure);
          return;
        }
        const nextError: PagedBrowseError<Cursor> = {
          message: loadErrorMessageRef.current,
          term,
          cursor,
        };
        if (cursor === null && itemsRef.current === undefined) {
          setInitialError(true);
          setLoadError(nextError);
        } else {
          setLoadError(nextError);
        }
      },
    ).finally(() => {
      if (!controller.signal.aborted) {
        setLoading(false);
        setLoadingMore(false);
      }
    });
    return controller;
  }

  useEffect(() => {
    if (prevResetSignalRef.current === resetSignal) return;
    prevResetSignalRef.current = resetSignal;
    clearState();
  }, [resetSignal]);

  useEffect(() => {
    if (prevScopeKeyRef.current !== scopeKey) {
      prevScopeKeyRef.current = scopeKey;
      clearState();
    }
    if (!open || !canBrowse) {
      listAbort.current?.abort();
      return;
    }
    const controller = fetchRows(search, null);
    return () => controller.abort();
  }, [open, canBrowse, search, scopeKey]);

  useEffect(() => () => listAbort.current?.abort(), []);

  const records = (items ?? []).map(toPickerRecord);

  const selectedKeys = useMemo(
    () => new Set(selectedItem ? [getKey(selectedItem)] : []),
    [getKey, selectedItem],
  );

  function clearSelection() {
    setSelectedItem(null);
    if (onSelectItemRef.current) {
      onSelectItemRef.current(null);
    } else {
      onChangeRef.current("");
    }
  }

  function handleToggle(record: PickerRecord, checked: boolean) {
    if (!checked) {
      clearSelection();
      return;
    }
    const keyOf = getKeyRef.current;
    const found = items?.find((item) => keyOf(item) === record.key)
      ?? (selectedItem && keyOf(selectedItem) === record.key ? selectedItem : null);
    if (!found) return;
    if (canSelectItemRef.current && !canSelectItemRef.current(found)) return;
    setSelectedItem(found);
    if (onSelectItemRef.current) {
      onSelectItemRef.current(found);
    } else {
      onChangeRef.current(keyOf(found));
    }
  }

  if (!canBrowse) {
    return (
      <ContentStack>
        <PageFailure
          kind="denied"
          announcement="status"
          title={deniedTitle}
          description={deniedDescription}
        />
        <TextInput
          label={t("dsr.recordId")}
          description={manualDescription}
          placeholder={manualPlaceholder}
          value={value}
          onChange={onChange}
          status={status}
          isDisabled={isDisabled}
        />
      </ContentStack>
    );
  }

  if (initialError && items === undefined) {
    return (
      <ManualRecordFallback
        noun={noun}
        description={manualDescription}
        placeholder={manualPlaceholder}
        value={value}
        onChange={onChange}
        onRetry={() => {
          onChangeRef.current("");
          fetchRows(search, null);
        }}
        status={status}
        isDisabled={isDisabled}
      />
    );
  }

  const trayItems: TrayItem[] = selectedItem
    ? [{
      key: getKey(selectedItem),
      label: trayLabel(selectedItem),
      onRemove: clearSelection,
    }]
    : [];

  return (
    <ContentStack>
      <RecordPicker
        label={label}
        columns={columns}
        records={records}
        selectedKeys={selectedKeys}
        count={selectedKeys.size}
        limit={SINGLE_RECORD_LIMIT}
        onToggle={handleToggle}
        onToggleAll={(rows, checked) => {
          if (checked) {
            const firstSelectable = rows.find((row) => row.disabledReason === undefined);
            if (firstSelectable) handleToggle(firstSelectable, true);
          } else {
            clearSelection();
          }
        }}
        search={search}
        onSearch={setSearch}
        searchLabel={searchLabel}
        searchDescription={searchDescription}
        loading={loading}
        error={loadError?.message}
        onRetry={() => {
          if (loadError) fetchRows(loadError.term, loadError.cursor);
          else fetchRows(search, null);
        }}
        hasMore={nextCursor !== null}
        loadingMore={loadingMore}
        onLoadMore={() => { if (nextCursor !== null) fetchRows(search, nextCursor); }}
        isDisabled={isDisabled}
        emptyText={emptyText}
        noMatchText={noMatchText}
      />

      {children}

      <FormDrawerFooterContent>
        <SelectionTray
          items={trayItems}
          count={selectedKeys.size}
          limit={SINGLE_RECORD_LIMIT}
          isDisabled={isDisabled}
        />
      </FormDrawerFooterContent>
    </ContentStack>
  );
}
