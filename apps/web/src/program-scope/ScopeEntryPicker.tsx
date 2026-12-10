import { Text } from "@astryxdesign/core/Text";
import { useInfiniteQuery, useQueryClient, type QueryKey } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineRow, TightStack } from "../ui/layout";
import { FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import {
  RecordPicker, SelectionTray, type PickerColumns, type PickerRecord, type TrayItem,
} from "../ui/pickers/RecordPicker";
import { TimeNoteText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { ScopeDates, ScopeLifecycle } from "./ScopeStatus";
import {
  isScopeKind, listScopeEntries, listScopeInPeriod, listScopeRegister, scopeKinds,
  type ScopeEntry, type ScopePage, type ScopeRegisterEntry, type ScopeStatus,
} from "./transport";
import { isScopeFailure, merge } from "./useScopeRecords";

export type ScopeEntryPickerMode = "register" | "engagement";
export type ScopeTrayPlacement = "inline" | "drawer-footer" | "none";

/** Minimal scope entry summary retained across paging, search, and filtering. */
export type ScopeSelectionItem = {
  id: string;
  kind: ScopeRegisterEntry["kind"];
  name: string;
  description?: string;
  createdAt?: string;
  createdByMemberId?: string;
  status?: ScopeStatus;
  inScopeFrom?: string;
  retiredOn?: string | null;
};

/** TanStack Query keys for the shared scope entry picker, scoped to the active session and mode. */
export const scopePickerKeys = {
  all: (access: WorkspaceAccess) => ["program-scope", ...sessionScopeKey(access), "picker"] as const,
  search: (
    access: WorkspaceAccess,
    params: {
      mode: ScopeEntryPickerMode;
      search: string;
      kinds: readonly string[];
      period?: { from: string; until: string };
    },
  ) => [
    ...scopePickerKeys.all(access),
    params.mode,
    params.search.trim(),
    [...new Set(params.kinds)].sort().join(","),
    params.period?.from ?? null,
    params.period?.until ?? null,
  ] as const,
};

const KIND_OPTIONS = Object.entries(scopeKinds).map(([value, label]) => ({ value, label }));

const REGISTER_COLUMNS: PickerColumns = {
  record: "Scope entry",
  result: "Description",
  date: "Added",
};

const ENGAGEMENT_COLUMNS: PickerColumns = {
  record: "Scope entry",
  result: "Status",
  date: "In scope",
};

function isRegisterEntry(entry: ScopeEntry | ScopeRegisterEntry): entry is ScopeRegisterEntry {
  return "status" in entry && "inScopeFrom" in entry;
}

function toSelectionItem(entry: ScopeEntry | ScopeRegisterEntry): ScopeSelectionItem {
  const item: ScopeSelectionItem = {
    id: entry.id,
    kind: entry.kind,
    name: entry.name,
    description: entry.description,
    createdAt: entry.createdAt,
    createdByMemberId: entry.createdByMemberId,
  };
  if (isRegisterEntry(entry)) {
    item.status = entry.status;
    item.inScopeFrom = entry.inScopeFrom;
    item.retiredOn = entry.retiredOn;
  }
  return item;
}

/**
 * Shared server-searched scope entry picker backed by `GET /api/program/scope` and `RecordPicker`.
 * Selections persist across paging, search, and type filters via `ScopeSelectionItem` snapshots.
 */
export function ScopeEntryPicker({
  access,
  mode = "register",
  selected,
  onChange,
  limit,
  count,
  period,
  refusedIds,
  trayPlacement = "inline",
  disabled = false,
  emptyText,
  onAccessError,
}: {
  access: WorkspaceAccess;
  mode?: ScopeEntryPickerMode;
  selected: readonly ScopeSelectionItem[];
  onChange: (next: ScopeSelectionItem[]) => void;
  limit: number;
  /** Combined selection count when sharing a limit across pickers; defaults to `selected.length`. */
  count?: number;
  /** Engagement period filter; used only in `"engagement"` mode. */
  period?: { from: string; until: string };
  /** Refused scope entry IDs mapped to server explanation text. */
  refusedIds?: ReadonlyMap<string, string>;
  trayPlacement?: ScopeTrayPlacement;
  disabled?: boolean;
  emptyText?: string;
  onAccessError: (failure: unknown) => void;
}) {
  const queryClient = useQueryClient();
  const [search, setSearch] = useState("");
  const [kinds, setKinds] = useState<ScopeRegisterEntry["kind"][]>([]);
  const [unavailable, setUnavailable] = useState(false);

  const scopeSession = sessionScopeKey(access).join("|");
  const periodFrom = mode === "engagement" ? period?.from : undefined;
  const periodUntil = mode === "engagement" ? period?.until : undefined;
  const activePeriod = useMemo(
    () => (periodFrom !== undefined && periodUntil !== undefined ? { from: periodFrom, until: periodUntil } : undefined),
    [periodFrom, periodUntil],
  );
  const queryKey = useMemo(
    () => scopePickerKeys.search(access, { mode, search, kinds, period: activePeriod }),
    [access, activePeriod, kinds, mode, search],
  );
  const queryKeyId = JSON.stringify(queryKey);
  const keyRef = useRef(queryKey);
  keyRef.current = queryKey;
  const onAccessErrorRef = useRef(onAccessError);
  onAccessErrorRef.current = onAccessError;
  const handledFailure = useRef<unknown>(null);
  const withdrawnKeyRef = useRef<QueryKey | null>(null);

  const cachedError = queryClient.getQueryState(queryKey)?.error;
  const cachedScopeFailure = cachedError != null && isScopeFailure(cachedError) ? cachedError : null;

  const query = useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }): Promise<ScopePage<ScopeEntry | ScopeRegisterEntry>> => {
      const options = { search, kinds };
      if (mode === "engagement") {
        return activePeriod
          ? listScopeInPeriod(access, pageParam, withRequestTimeout(signal), activePeriod, options)
          : listScopeRegister(access, pageParam, withRequestTimeout(signal), "active", options);
      }
      return listScopeEntries(access, pageParam, withRequestTimeout(signal), options);
    },
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.nextBefore,
    enabled: !unavailable && cachedScopeFailure === null,
  });

  const prevScopeSessionRef = useRef({ scopeSession, queryClient });
  useEffect(() => {
    const previous = prevScopeSessionRef.current;
    if (previous.scopeSession === scopeSession && previous.queryClient === queryClient) return;
    prevScopeSessionRef.current = { scopeSession, queryClient };
    if (withdrawnKeyRef.current) {
      const targetKey = withdrawnKeyRef.current;
      withdrawnKeyRef.current = null;
      queryClient.removeQueries({ queryKey: targetKey, exact: true });
    }
    handledFailure.current = null;
    setUnavailable(false);
  }, [scopeSession, queryClient]);

  // Changing or clearing search/filters drops the prior filter's cached pages once inactive, so
  // returning to an earlier search starts cleanly from page 1.
  const prevQueryKeyRef = useRef({ id: queryKeyId, key: queryKey });
  useEffect(() => {
    const previous = prevQueryKeyRef.current;
    prevQueryKeyRef.current = { id: queryKeyId, key: queryKey };
    if (previous.id !== queryKeyId) {
      queryClient.removeQueries({ queryKey: previous.key, exact: true, type: "inactive" });
    }
  }, [queryClient, queryKey, queryKeyId]);

  const failure = query.error ?? cachedScopeFailure;
  useLayoutEffect(() => {
    if (unavailable || !failure || handledFailure.current === failure) return;
    if (!isScopeFailure(failure)) return;
    handledFailure.current = failure;
    withdrawnKeyRef.current = keyRef.current;
    setUnavailable(true);
    // Cancel in-flight reads now; purge in the passive effect below (or unmount cleanup) once
    // useInfiniteQuery's observer has applied `enabled: false`, so removal never refetches page 1.
    void queryClient.cancelQueries({ queryKey: keyRef.current, exact: true });
    onAccessErrorRef.current(failure);
  }, [failure, queryClient, unavailable]);

  // Runs after useInfiniteQuery's passive effect has disabled the observer (`enabled: false`),
  // safely purging the active query without triggering a page-1 refetch.
  useEffect(() => {
    if (!unavailable) return;
    const targetKey = withdrawnKeyRef.current;
    if (!targetKey) return;
    withdrawnKeyRef.current = null;
    void queryClient.cancelQueries({ queryKey: targetKey, exact: true });
    queryClient.removeQueries({ queryKey: targetKey, exact: true });
  }, [unavailable, queryClient]);

  useEffect(() => () => {
    if (withdrawnKeyRef.current) {
      const targetKey = withdrawnKeyRef.current;
      withdrawnKeyRef.current = null;
      queryClient.removeQueries({ queryKey: targetKey, exact: true });
    }
  }, [queryClient]);

  const scopeFailed = unavailable || (failure !== null && isScopeFailure(failure));
  const data = scopeFailed ? undefined : query.data;
  const loaded = useMemo<readonly (ScopeEntry | ScopeRegisterEntry)[]>(
    () => (data ? data.pages.reduce<(ScopeEntry | ScopeRegisterEntry)[]>((items, next) => merge(items, next.items), []) : []),
    [data],
  );
  const byId = useMemo(() => new Map(loaded.map((entry) => [entry.id, entry])), [loaded]);
  const selectedKeys = useMemo(() => new Set(selected.map(({ id }) => id)), [selected]);
  const effectiveCount = count ?? selected.length;

  const pickerRecords: PickerRecord[] = useMemo(() => loaded.map((entry) => {
    const refusalReason = refusedIds?.get(entry.id);
    const registerEntry = mode === "engagement" && isRegisterEntry(entry) ? entry : undefined;
    const baseDate = registerEntry
      ? <Text><ScopeDates from={registerEntry.inScopeFrom} retiredOn={registerEntry.retiredOn} /></Text>
      : <DateText value={entry.createdAt} />;
    const dateCell = refusalReason !== undefined ? (
      <TightStack>
        {baseDate}
        <TimeNoteText note="refused_on_submit" />
        {refusalReason && <Text type="supporting" color="secondary">{refusalReason}</Text>}
      </TightStack>
    ) : baseDate;

    return {
      key: entry.id,
      title: entry.name,
      kind: scopeKinds[entry.kind],
      result: registerEntry
        ? <ScopeLifecycle entry={registerEntry} />
        : <WrittenText color="secondary">{entry.description}</WrittenText>,
      date: dateCell,
    };
  }), [loaded, mode, refusedIds]);

  const trayItems: TrayItem[] = useMemo(() => selected.map((entry) => {
    const refusalReason = refusedIds?.get(entry.id);
    return {
      key: entry.id,
      label: entry.name,
      detail: <Text type="supporting" color="secondary">{scopeKinds[entry.kind]}</Text>,
      warning: refusalReason !== undefined ? (
        <InlineRow>
          <TimeNoteText note="refused_on_submit" />
          {refusalReason && <Text type="supporting" color="secondary">{refusalReason}</Text>}
        </InlineRow>
      ) : undefined,
      isRefused: refusalReason !== undefined,
      onRemove: () => onChange(selected.filter(({ id }) => id !== entry.id)),
    };
  }), [onChange, refusedIds, selected]);

  function toggleOne(record: PickerRecord, checked: boolean) {
    if (checked) {
      if (effectiveCount >= limit || selectedKeys.has(record.key)) return;
      const entry = byId.get(record.key);
      if (!entry) return;
      const item = toSelectionItem(entry);
      onChange(limit === 1 ? [item] : [...selected, item]);
    } else {
      onChange(selected.filter(({ id }) => id !== record.key));
    }
  }

  function toggleMany(rows: PickerRecord[], checked: boolean) {
    if (checked) {
      const room = Math.max(limit - effectiveCount, 0);
      const additions: ScopeSelectionItem[] = [];
      for (const row of rows) {
        if (additions.length >= room) break;
        if (selectedKeys.has(row.key)) continue;
        const entry = byId.get(row.key);
        if (entry) additions.push(toSelectionItem(entry));
      }
      if (additions.length > 0) onChange([...selected, ...additions]);
    } else {
      const removed = new Set(rows.map(({ key }) => key));
      onChange(selected.filter(({ id }) => !removed.has(id)));
    }
  }

  const hasPages = data !== undefined;
  const loading = !scopeFailed && !hasPages && (query.isPending || query.isFetching);
  const loadingMore = !scopeFailed && query.isFetchingNextPage;
  const loadError = scopeFailed
    ? "Could not load scope entries."
    : !query.isFetching && (query.isError || query.isFetchNextPageError)
      ? (query.isFetchNextPageError ? "Could not load more scope entries." : "Could not load scope entries.")
      : undefined;
  const hasMore = !scopeFailed && Boolean(query.hasNextPage);
  const resolvedEmptyText = emptyText ?? (
    mode === "engagement" && activePeriod
      ? "No scope entries were in scope during these dates."
      : "No scope entries are recorded in this workspace."
  );

  const picker = (
    <RecordPicker
      label="Scope entries"
      columns={mode === "engagement" ? ENGAGEMENT_COLUMNS : REGISTER_COLUMNS}
      resultKind={mode === "register" ? "prose" : "status"}
      records={pickerRecords}
      selectedKeys={selectedKeys}
      count={effectiveCount}
      limit={limit}
      onToggle={toggleOne}
      onToggleAll={toggleMany}
      search={search}
      onSearch={setSearch}
      searchLabel="Search scope entries"
      searchDescription="Matches name or description. Press Enter to search."
      filters={[{
        label: "Type",
        options: KIND_OPTIONS,
        value: kinds,
        onChange: (values) => setKinds(values.filter(isScopeKind)),
      }]}
      loading={loading}
      error={loadError}
      onRetry={scopeFailed
        ? undefined
        : query.isFetchNextPageError
          ? () => void query.fetchNextPage()
          : () => void query.refetch()}
      hasMore={hasMore}
      loadingMore={loadingMore}
      onLoadMore={() => {
        if (!query.isFetchingNextPage && query.hasNextPage) void query.fetchNextPage();
      }}
      isDisabled={disabled}
      emptyText={resolvedEmptyText}
      noMatchText="No scope entries match this search."
    />
  );

  const tray = trayPlacement === "none" ? null : (
    <SelectionTray items={trayItems} count={effectiveCount} limit={limit} isDisabled={disabled} />
  );

  if (trayPlacement === "inline") {
    return (
      <ContentStack>
        {picker}
        {tray}
      </ContentStack>
    );
  }

  return (
    <>
      {picker}
      {trayPlacement === "drawer-footer" && (
        <FormDrawerFooterContent>{tray}</FormDrawerFooterContent>
      )}
    </>
  );
}
