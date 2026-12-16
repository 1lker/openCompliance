import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE, SCOPE_DESCRIPTION_MAX, SEARCH_DEBOUNCE_MS } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import { ContentStack, FilterBar, FilterSelector, Page, PageFailure } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Pager } from "../ui/states";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import CorrectScopeFirstDayDialog from "./CorrectScopeFirstDayDialog";
import RetireScopeDialog from "./RetireScopeDialog";
import { buildScopeSearch, parseScopeRoute, type ScopeRoute } from "./route";
import ScopeEntryDetail, { type DetailState } from "./ScopeEntryDetail";
import ScopeEntryForm from "./ScopeEntryForm";
import ScopeTable from "./ScopeTable";
import {
  correctScopeFirstDay, createScopeEntry, listScopeRegister, listScopeRevisions, readScopeEntry, readScopeOpenWork, reenterScopeEntry, retireScopeEntry,
  reviseScopeEntry, type ScopeDefinition, type ScopeFilter, type ScopeOpenWork, type ScopeRegisterEntry,
} from "./transport";
import { usePagedScopeRecords } from "./useScopeRecords";
import { PageUnavailable } from "../routes/ViewUnavailable";

const filterOptions = [
  { value: "active", label: "Active and upcoming" },
  { value: "retired", label: "Retired" },
];

function sameRoute(left: ScopeRoute | null, right: ScopeRoute) {
  return left?.filter === right.filter && left.entryId === right.entryId;
}

function sanitizeScopeSearchInput(value: string): string {
  return value.replace(/\0/g, "").slice(0, SCOPE_DESCRIPTION_MAX);
}

function normalizeScopeSearch(value: string): string {
  return sanitizeScopeSearchInput(value).trim();
}

function entryMatchesSearch(entry: ScopeRegisterEntry, query: string): boolean {
  const needle = normalizeScopeSearch(query).toLowerCase();
  if (!needle) return true;
  return entry.name.toLowerCase().includes(needle) || entry.description.toLowerCase().includes(needle);
}

export default function ProgramScope({ access, search, verifyingNavigation, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation: boolean;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation();
  const requested = useMemo(() => parseScopeRoute(search), [search]);
  // The filter and selected entry follow the URL once its navigation is verified.
  const [route, setRoute] = useState<ScopeRoute | null>(verifyingNavigation ? null : requested);
  if (!verifyingNavigation && !sameRoute(route, requested)) setRoute(requested);
  const filter: ScopeFilter = route?.filter ?? requested.filter;
  const selectedId = route?.entryId ?? null;
  const listFilter = route?.filter ?? null;
  const [searchDraft, setSearchDraft] = useState("");
  const [committedSearch, setCommittedSearch] = useState("");
  const debounceTimerRef = useRef<number | null>(null);
  const cancelPendingSearch = useCallback(() => {
    if (debounceTimerRef.current !== null) {
      window.clearTimeout(debounceTimerRef.current);
      debounceTimerRef.current = null;
    }
  }, []);
  const searchInputRef = useCallback((input: HTMLInputElement | null) => {
    if (input) input.maxLength = SCOPE_DESCRIPTION_MAX;
  }, []);
  useEffect(() => () => {
    cancelPendingSearch();
  }, [cancelPendingSearch]);

  function handleSearchChange(value: string) {
    const next = sanitizeScopeSearchInput(value);
    setSearchDraft(next);
    cancelPendingSearch();
    const trimmed = next.trim();
    if (trimmed === "") {
      setCommittedSearch("");
      return;
    }
    debounceTimerRef.current = window.setTimeout(() => {
      debounceTimerRef.current = null;
      setCommittedSearch(trimmed);
    }, SEARCH_DEBOUNCE_MS);
  }

  function clearSearch() {
    cancelPendingSearch();
    setSearchDraft("");
    setCommittedSearch("");
  }

  const read = useMemo(() => listFilter
    ? (before: string | null, signal: AbortSignal) => listScopeRegister(
      access,
      before,
      signal,
      listFilter,
      committedSearch ? { search: committedSearch } : undefined,
    )
    : null, [access, committedSearch, listFilter]);
  const accessFailure = useCallback((failure: unknown) => {
    if (isAuthError(failure)) onAccessChange(failure);
  }, [onAccessChange]);
  const records = usePagedScopeRecords(read, accessFailure);
  const [detail, setDetail] = useState<DetailState>({ status: "loading" });
  const [form, setForm] = useState<"create" | "edit" | null>(null);
  const [dayAction, setDayAction] = useState<"correct" | "reenter" | null>(null);
  const [retiring, setRetiring] = useState(false);
  const [openWork, setOpenWork] = useState<ScopeOpenWork | "loading" | "error">("loading");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(filter);
  const [lastSelectedId, setLastSelectedId] = useState<string | null>(selectedId);
  if (selectedId !== lastSelectedId) {
    setLastSelectedId(selectedId);
    setDayAction(null);
    setRetiring(false);
    setError("");
    if (form === "edit") setForm(null);
  }
  const toast = useActionToast();
  const busyRef = useRef(false);
  const staleConflictRef = useRef(false);
  const requests = useRef(new Map<string, string>());
  const detailRequest = useRef<AbortController | null>(null);
  const openWorkRequest = useRef<AbortController | null>(null);

  const loadDetail = useCallback(async (id: string) => {
    detailRequest.current?.abort();
    const controller = new AbortController();
    detailRequest.current = controller;
    setDetail({ status: "loading" });
    try {
      const signal = withRequestTimeout(controller.signal);
      const [entry, history] = await Promise.all([
        readScopeEntry(access, id, signal), listScopeRevisions(access, id, null, signal),
      ]);
      if (controller.signal.aborted) return;
      setDetail({ status: "ready", detail: entry, revisions: history.items });
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (isNotFoundError(failure)) setDetail({ status: "missing" });
      else if (!records.rejectScope(failure)) setDetail({ status: "error" });
    }
  }, [access, records.rejectScope]);

  useEffect(() => {
    staleConflictRef.current = false;
    openWorkRequest.current?.abort();
  }, [selectedId]);

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId);
    else detailRequest.current?.abort();
  }, [selectedId, loadDetail]);

  useEffect(() => () => {
    detailRequest.current?.abort();
    openWorkRequest.current?.abort();
  }, []);

  function navigate(next: ScopeRoute, options?: NavigateSearchOptions) {
    onNavigateSearch(buildScopeSearch(next), options);
  }

  function openEntry(entry: ScopeRegisterEntry, nextFilter: ScopeFilter = filter) {
    if (entry.id === selectedId && nextFilter === filter) void loadDetail(entry.id);
    else navigate({ filter: nextFilter, entryId: entry.id }, { replace: selectedId !== null, settled: true });
  }

  function stepEntry(entryId: string) {
    staleConflictRef.current = false;
    setDayAction(null);
    setRetiring(false);
    setError("");
    openWorkRequest.current?.abort();
    navigate({ filter, entryId }, { replace: true, settled: true });
  }

  function closePeek() {
    if (!selectedId) return;
    staleConflictRef.current = false;
    setDayAction(null);
    setRetiring(false);
    setError("");
    openWorkRequest.current?.abort();
    navigate({ filter, entryId: null }, { unwindPeek: true, settled: true });
  }

  async function write<T>(key: string, run: (requestId: string, signal: AbortSignal) => Promise<T>, done: (value: T) => void) {
    const signal = records.mutationSignal();
    if (verifyingNavigation || !signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    staleConflictRef.current = false;
    setBusy(true);
    setError("");
    let requestId = requests.current.get(key);
    if (!requestId) {
      requestId = createRequestId();
      requests.current.set(key, requestId);
    }
    try {
      const value = await run(requestId, withRequestTimeout(signal));
      if (signal.aborted) return;
      requests.current.delete(key);
      done(value);
    } catch (failure) {
      if (signal.aborted || records.rejectScope(failure)) return;
      const conflictCode = failure instanceof ApiError && failure.status === 409 ? failure.code : undefined;
      if (conflictCode) requests.current.delete(key);
      const stale = conflictCode === "revision_changed" || conflictCode === "period_changed" || conflictCode === "scope_entry_in_scope";
      if (stale) {
        staleConflictRef.current = true;
      }
      const apiCode = failure instanceof ApiError ? failure.code : undefined;
      setError(stale
        ? "The record changed since you opened it. Close this and try again."
        : conflictCode === "request_id_reused" ? "This request conflicts with an earlier one. Try again."
          : apiCode === "retirement_before_in_scope_from"
            ? "Choose a day on or after the day the entry entered scope."
            : apiCode === "in_scope_from_after_retirement"
              ? "Choose a day on or before the first period's retirement day."
              : apiCode === "in_scope_from_unchanged"
                ? "Choose a different day from the current first day in scope."
                : apiCode === "reason_required"
                  ? "Enter a reason."
                  : "Could not save the change. Try again.");
    } finally {
      if (!signal.aborted) {
        busyRef.current = false;
        setBusy(false);
      }
    }
  }

  const selected = detail.status === "ready" && detail.detail.entry.id === selectedId ? detail.detail.entry : undefined;
  const firstPeriod = detail.status === "ready" && detail.detail.entry.id === selectedId ? detail.detail.firstPeriod : undefined;

  function save(input: ScopeDefinition, inScopeFrom?: string) {
    if (form === "edit" && selected) {
      const target = selected;
      void write(`edit:${target.id}:${target.revision}:${JSON.stringify(input)}`,
        (requestId, signal) => reviseScopeEntry(access, target, input, requestId, signal),
        (entry) => { records.remember(entry); markSaved(entry.id); setForm(null); toast.done("Revision saved."); void loadDetail(entry.id); });
    } else {
      void write(`create:${JSON.stringify({ ...input, inScopeFrom })}`,
        (requestId, signal) => createScopeEntry(access, input, requestId, signal, inScopeFrom),
        (entry) => {
          const hadCommittedSearch = Boolean(committedSearch);
          const willClearSearch = Boolean(
            (committedSearch || searchDraft.trim()) && !entryMatchesSearch(entry, committedSearch || searchDraft),
          );
          if (willClearSearch) {
            clearSearch();
          }
          if (filter === "active" && !(willClearSearch && hadCommittedSearch)) {
            if (records.pageNumber > 1) {
              void records.load(null);
            } else {
              records.remember(entry);
            }
          }
          markSaved(entry.id, "active");
          setForm(null);
          openEntry(entry, "active");
          toast.done("Scope entry saved.");
        });
    }
  }

  function openDayDialog(action: "correct" | "reenter") {
    if (!selected || !firstPeriod) return;
    staleConflictRef.current = false;
    setError("");
    setDayAction(action);
  }

  function closeDayDialog() {
    setDayAction(null);
    if (staleConflictRef.current && selectedId) {
      staleConflictRef.current = false;
      void loadDetail(selectedId);
    }
  }

  function reenter(input: { inScopeFrom: string; reason: string }) {
    if (selected?.status !== "retired") return;
    const target = selected;
    void write(`reenter:${target.id}:${target.latestPeriodId}:${JSON.stringify(input)}`,
      (requestId, signal) => reenterScopeEntry(access, target, input, requestId, signal),
      (entry) => {
        setDayAction(null);
        toast.done(t("scopeReturn.saved", { name: entry.name }));
        void records.load(null);
        void loadDetail(entry.id);
      });
  }

  function correctFirstDay(input: { inScopeFrom: string; reason: string }) {
    if (!selected || !firstPeriod) return;
    const target = selected;
    const targetPeriod = firstPeriod;
    void write(`first-day:${target.id}:${targetPeriod.id}:${targetPeriod.inScopeFrom}:${JSON.stringify(input)}`,
      (requestId, signal) => correctScopeFirstDay(access, target, targetPeriod, input, requestId, signal),
      (entry) => {
        setDayAction(null);
        toast.done(`First day in scope updated to ${formatDate(input.inScopeFrom)}.`);
        if ((entry.status === "retired") === (filter === "retired")) {
          records.remember(entry);
          markSaved(entry.id);
        } else {
          void records.load(null);
        }
        void loadDetail(entry.id);
      });
  }

  const loadOpenWork = useCallback((entryId: string) => {
    setOpenWork("loading");
    openWorkRequest.current?.abort();
    const controller = new AbortController();
    openWorkRequest.current = controller;
    readScopeOpenWork(access, entryId, withRequestTimeout(controller.signal))
      .then(
        (result) => { if (!controller.signal.aborted) setOpenWork(result); },
        (failure: unknown) => { if (!controller.signal.aborted && !records.rejectScope(failure)) setOpenWork("error"); },
      );
  }, [access, records.rejectScope]);

  function openRetire() {
    if (!selected) return;
    staleConflictRef.current = false;
    setError("");
    setRetiring(true);
    loadOpenWork(selected.id);
  }

  function closeRetire() {
    openWorkRequest.current?.abort();
    setRetiring(false);
    if (staleConflictRef.current && selectedId) {
      staleConflictRef.current = false;
      void loadDetail(selectedId);
    }
  }

  function retire(input: { retiredOn: string; reason: string }) {
    if (!selected) return;
    const target = selected;
    void write(`retire:${target.id}:${target.latestPeriodId}:${JSON.stringify(input)}`,
      (requestId, signal) => retireScopeEntry(access, target, input, requestId, signal),
      (entry) => {
        setRetiring(false);
        if (entry.status !== "retired" || filter === "retired") markSaved(entry.id);
        toast.done(entry.status === "retired" ? `${entry.name} is retired.` : `${entry.name} retires on ${formatDate(input.retiredOn)}.`);
        records.remember(entry);
        void loadDetail(entry.id);
      });
  }

  if (records.status === "unavailable") {
    return (
      <Page type="register">
        <PageUnavailable />
      </Page>
    );
  }
  if (!route || (!records.page && records.status === "loading" && !committedSearch)) {
    return <WorkspacePending view="program-scope" />;
  }
  // Rows read for an earlier search or filter are not this list's rows: none show while the new list loads or after
  // it fails, and Retry reads the new list from its first page.
  const page = records.isPageCurrent ? records.page : undefined;
  const items = page?.items ?? [];
  const preview = selectedId ? items.find((item) => item.id === selectedId) : undefined;
  const peekIndex = selectedId ? items.findIndex((item) => item.id === selectedId) : -1;
  const previousId = peekIndex > 0 ? items[peekIndex - 1]?.id : undefined;
  const nextId = peekIndex >= 0 && peekIndex < items.length - 1 ? items[peekIndex + 1]?.id : undefined;
  const activeDetail: DetailState = detail.status === "ready" && detail.detail.entry.id !== selectedId
    ? { status: "loading" }
    : detail;

  const hasSearch = committedSearch.length > 0;
  const isPaged = records.pageNumber > 1 || records.hasMore;
  const countText = items.length > 0
    ? `${items.length} ${hasSearch ? "matching " : ""}${items.length === 1 ? "entry" : "entries"}`
    : undefined;

  const toolbar = (
    <FilterBar
      label="Filter scope entries"
      count={countText}
    >
      <TextInput
        ref={searchInputRef}
        label="Search scope entries"
        isLabelHidden
        placeholder="Search scope entries"
        type="search"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchDraft}
        onChange={handleSearchChange}
        onKeyDown={(event) => {
          if (event.key === "Enter") {
            event.preventDefault();
            cancelPendingSearch();
            setCommittedSearch(normalizeScopeSearch(searchDraft));
          }
        }}
      />
      <FilterSelector
        label="Show"
        isLabelHidden
        options={filterOptions}
        value={filter}
        defaultValue="active"
        onChange={(value) => navigate({ filter: value === "retired" ? "retired" : "active", entryId: null }, { replace: true })}
      />
    </FilterBar>
  );

  const notice = records.status === "error" ? (
    <PageFailure
      kind="load"
      headingLevel={2}
      title={records.failedOnOlderPage ? "Could not load older scope entries." : "Could not load scope entries."}
      onRetry={records.retry}
    />
  ) : undefined;

  const pageActions = isPaged ? (
    <Pager
      label="Scope entry pages"
      page={records.pageNumber}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={items.length}
      hasMore={records.hasMore}
      isDisabled={!records.settled}
      onChange={records.goTo}
    />
  ) : undefined;

  const overlays = (
    <>
      <ScopeEntryDetail
        access={access}
        isOpen={Boolean(selectedId) && !form && !dayAction}
        focusKey={selectedId}
        state={activeDetail}
        preview={preview}
        busy={busy}
        onClose={closePeek}
        onPrevious={previousId ? () => stepEntry(previousId) : undefined}
        onNext={nextId ? () => stepEntry(nextId) : undefined}
        hasNavigation={peekIndex >= 0 && items.length > 1}
        onRetry={() => { if (selectedId) void loadDetail(selectedId); }}
        onEdit={() => { setError(""); setForm("edit"); }}
        onCorrectFirstDay={() => openDayDialog("correct")}
        onReenter={() => openDayDialog("reenter")}
        onRetire={openRetire}
      />
      <OverlayPresence value={form ? { form, editing: form === "edit" ? selected : undefined } : null}>
        {(active) => (
          <ScopeEntryForm key={active.form === "edit" ? `edit-${active.editing?.id}` : "create"} editing={active.editing}
            busy={busy} error={error} save={save} close={() => setForm(null)} />
        )}
      </OverlayPresence>
      <OverlayPresence value={selected && firstPeriod && dayAction ? { entry: selected, firstPeriod, dayAction } : null}>
        {(active) => (
          <CorrectScopeFirstDayDialog
            key={`${active.entry.id}-${active.firstPeriod.id}`}
            isOpen
            entry={active.entry}
            firstPeriod={active.firstPeriod}
            busy={busy}
            error={error}
            reenter={active.dayAction === "reenter"}
            confirm={active.dayAction === "reenter" ? reenter : correctFirstDay}
            close={closeDayDialog}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={selected && retiring ? selected : null}>
        {(activeSelected) => (
          <RetireScopeDialog
            key={activeSelected.id}
            isOpen
            entry={activeSelected}
            openWork={openWork}
            busy={busy}
            error={error}
            onRetryOpenWork={() => loadOpenWork(activeSelected.id)}
            confirm={retire}
            close={closeRetire}
          />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="register"
      primaryAction={(
        <Button label="Add scope entry" variant="primary" isDisabled={records.status === "loading" && !records.page}
          onClick={() => { setError(""); setForm("create"); }} />
      )}
      toolbar={toolbar}
      notice={notice}
      overlays={overlays}
    >
      {items.length > 0 ? (
        <ScopeTable
          entries={items}
          filter={filter}
          selectedId={selectedId}
          pagination={pageActions}
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={clearSaved}
        />
      ) : (
        <ContentStack>
          {page && (records.pageNumber > 1 ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No scope entries on this page"
              description="Return to the previous page to see scope entries."
            />
          ) : hasSearch ? (
            <EmptyState
              isCompact
              headingLevel={2}
              title="No scope entries match"
              description="Change or clear the search to see more scope entries."
              actions={<Button label="Clear search" variant="secondary" onClick={clearSearch} />}
            />
          ) : (
            <EmptyState headingLevel={2}
              title={filter === "active" ? "No scope entries yet" : "No retired scope entries"}
              description={filter === "active"
                ? "Add the systems, organizational entities and environments the program covers."
                : "Entries you retire appear here with their in-scope dates."} />
          ))}
          {pageActions}
        </ContentStack>
      )}
    </Page>
  );
}
