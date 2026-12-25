import { useQueryClient } from "@tanstack/react-query";
import { scopedEvidenceKeys } from "../scoped-control-evidence/queries";
import type { Control } from "../controls/transport";
import LinkScopeControl from "./LinkScopeControl";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { apiErrorCode, ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE, SCOPE_DESCRIPTION_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DescriptionTip } from "../ui/DescriptionTip";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { formatDate } from "../ui/format";
import { ContentStack, FilterBar, FilterSelector, Page, PageFailure } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Pager, EmptyState as OcEmptyState } from "../ui/states";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import CorrectScopeFirstDayDialog from "./CorrectScopeFirstDayDialog";
import RetireScopeDialog from "./RetireScopeDialog";
import { buildScopeSearch, parseScopeRoute, type ScopeRoute } from "./route";
import ScopeEntryDetail, { type DetailState } from "./ScopeEntryDetail";
import ScopeEntryForm from "./ScopeEntryForm";
import ScopeTable from "./ScopeTable";
import {
  assignScopeEntry, correctScopeFirstDay, createScopeEntry, listScopeRegister, listScopeRevisions, readScopeEntry, readScopeOpenWork, reenterScopeEntry, retireScopeEntry,
  reviseScopeEntry, type ScopeDefinition, type ScopeFilter, type ScopeOpenWork, type ScopeRegisterEntry,
} from "./transport";
import { usePagedScopeRecords } from "./useScopeRecords";
import { PageUnavailable } from "../routes/ViewUnavailable";

function sameRoute(left: ScopeRoute | null, right: ScopeRoute) {
  return left?.filter === right.filter && left.entryId === right.entryId && left.query === right.query;
}

function entryMatchesSearch(entry: ScopeRegisterEntry, query: string): boolean {
  const needle = query.trim().toLowerCase();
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
  const { t } = useTranslation("workspace-admin");
  const queryClient = useQueryClient();
  const filterOptions = [
    { value: "active", label: t("scope.activeUpcoming") },
    { value: "retired", label: t("scope.retired") },
  ];
  const requested = useMemo(() => parseScopeRoute(search), [search]);
  // The filter and selected entry follow the URL once its navigation is verified.
  const [route, setRoute] = useState<ScopeRoute | null>(verifyingNavigation ? null : requested);
  if (!verifyingNavigation && !sameRoute(route, requested)) setRoute(requested);
  const filter: ScopeFilter = route?.filter ?? requested.filter;
  const selectedId = route?.entryId ?? null;
  const listFilter = route?.filter ?? null;
  const committedSearch = route?.query ?? "";
  const box = useDebouncedSearch(
    committedSearch,
    (query) => navigate({ filter, entryId: selectedId, query }, { replace: true, settled: true }),
    { maxLength: SCOPE_DESCRIPTION_MAX, discardOn: selectedId ?? "" },
  );
  const searchInputRef = useCallback((input: HTMLInputElement | null) => {
    if (input) input.maxLength = SCOPE_DESCRIPTION_MAX;
  }, []);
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
  const [form, setForm] = useState<"create" | "edit" | "link" | null>(null);
  const [dayAction, setDayAction] = useState<"correct" | "reenter" | null>(null);
  const [retiring, setRetiring] = useState(false);
  const [openWork, setOpenWork] = useState<ScopeOpenWork | "loading" | "error">("loading");
  const [busy, setBusy] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey ? t(errorKey) : "";
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(filter);
  const [lastSelectedId, setLastSelectedId] = useState<string | null>(selectedId);
  if (selectedId !== lastSelectedId) {
    setLastSelectedId(selectedId);
    setDayAction(null);
    setRetiring(false);
    setErrorKey("");
    if (form === "edit" || form === "link") setForm(null);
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
    onNavigateSearch(buildScopeSearch({ query: committedSearch, ...next }), options);
  }

  function openEntry(entry: ScopeRegisterEntry, nextFilter: ScopeFilter, query: string) {
    if (entry.id === selectedId && nextFilter === filter) void loadDetail(entry.id);
    else navigate({ filter: nextFilter, query, entryId: entry.id }, { replace: selectedId !== null, settled: true });
  }

  function stepEntry(entryId: string) {
    staleConflictRef.current = false;
    setDayAction(null);
    setRetiring(false);
    setErrorKey("");
    openWorkRequest.current?.abort();
    navigate({ filter, entryId }, { replace: true, settled: true });
  }

  function closePeek() {
    if (!selectedId) return;
    staleConflictRef.current = false;
    setDayAction(null);
    setRetiring(false);
    setErrorKey("");
    openWorkRequest.current?.abort();
    navigate({ filter, entryId: null }, { unwindPeek: true, settled: true });
  }

  async function write<T>(
    key: string,
    run: (requestId: string, signal: AbortSignal) => Promise<T>,
    done: (value: T) => void,
    /** Reads the entry again after someone else saved it first; the form that was refused stays open on it. */
    readNewer?: (signal: AbortSignal) => Promise<void>,
  ) {
    const signal = records.mutationSignal();
    if (verifyingNavigation || !signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    staleConflictRef.current = false;
    setBusy(true);
    setErrorKey("");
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
    } catch (refused) {
      let failure: unknown = refused;
      if (readNewer && !signal.aborted && apiErrorCode(refused) === "revision_changed") {
        requests.current.delete(key);
        try {
          await readNewer(withRequestTimeout(signal));
          return;
        } catch (unread) {
          if (signal.aborted) return;
          if (!isAuthError(unread)) {
            setErrorKey("scope.saveFailed");
            return;
          }
          failure = unread;
        }
      }
      if (signal.aborted || records.rejectScope(failure)) return;
      const conflictCode = failure instanceof ApiError && failure.status === 409 ? failure.code : undefined;
      if (conflictCode) requests.current.delete(key);
      const stale = conflictCode === "revision_changed" || conflictCode === "period_changed" || conflictCode === "scope_entry_in_scope";
      if (stale) {
        staleConflictRef.current = true;
      }
      const apiCode = failure instanceof ApiError ? failure.code : undefined;
      setErrorKey(stale
        ? "scope.stale"
        : conflictCode === "request_id_reused" ? "scope.conflict"
          : apiCode === "retirement_before_in_scope_from"
            ? "scope.afterEntry"
            : apiCode === "in_scope_from_after_retirement"
              ? "scope.beforeRetirement"
              : apiCode === "in_scope_from_unchanged"
                ? "scope.differentDay"
                : apiCode === "reason_required"
                  ? "scope.reasonRequired"
                  : "scope.saveFailed");
    } finally {
      if (!signal.aborted) {
        busyRef.current = false;
        setBusy(false);
      }
    }
  }

  const selected = detail.status === "ready" && detail.detail.entry.id === selectedId ? detail.detail.entry : undefined;
  const firstPeriod = detail.status === "ready" && detail.detail.entry.id === selectedId ? detail.detail.firstPeriod : undefined;

  function linkControl(control: Control) {
    if (!selected) return;
    const entry = selected;
    void write(`link:${entry.id}:${control.id}:${control.revision}`,
      (_, signal) => assignScopeEntry(access, control.id, control.revision, entry, signal),
      () => {
        void queryClient.invalidateQueries({ queryKey: scopedEvidenceKeys.entry(access, entry.id), exact: true });
        setForm(null);
        toast.done(t("scope.link.saved", { value: control.title }));
        void loadDetail(entry.id);
      });
  }

  function save(input: ScopeDefinition, inScopeFrom?: string) {
    if (form === "edit" && selected) {
      const target = selected;
      void write(`edit:${target.id}:${target.revision}:${JSON.stringify(input)}`,
        (requestId, signal) => reviseScopeEntry(access, target, input, requestId, signal),
        (entry) => { records.remember(entry); markSaved(entry.id); setForm(null); toast.done(t("scope.revisionSaved")); void loadDetail(entry.id); },
        async (signal) => {
          const [entry, history] = await Promise.all([
            readScopeEntry(access, target.id, signal), listScopeRevisions(access, target.id, null, signal),
          ]);
          if (signal.aborted) return;
          records.remember(entry.entry);
          setDetail({ status: "ready", detail: entry, revisions: history.items });
        });
    } else {
      void write(`create:${JSON.stringify({ ...input, inScopeFrom })}`,
        (requestId, signal) => createScopeEntry(access, input, requestId, signal, inScopeFrom),
        (entry) => {
          const hadCommittedSearch = Boolean(committedSearch);
          const willClearSearch = Boolean(
            (committedSearch || box.draft.trim()) && !entryMatchesSearch(entry, committedSearch || box.draft),
          );
          if (willClearSearch) {
            box.reset();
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
          openEntry(entry, "active", willClearSearch ? "" : committedSearch);
          toast.done(t("scope.entrySaved"));
        });
    }
  }

  function openDayDialog(action: "correct" | "reenter") {
    if (!selected || !firstPeriod) return;
    staleConflictRef.current = false;
    setErrorKey("");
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
        toast.done(t("translation:scopeReturn.saved", { name: entry.name }));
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
        toast.done(t("scope.dayUpdated", { date: formatDate(input.inScopeFrom) }));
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
    setErrorKey("");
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
        toast.done(entry.status === "retired"
          ? t("scope.retiredNow", { name: entry.name })
          : t("scope.retiresOn", { name: entry.name, date: formatDate(input.retiredOn) }));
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
    ? t(hasSearch ? "scope.matching" : "scope.count", { count: items.length, value: formatInlineCount(items.length) })
    : undefined;

  const toolbar = (
    <FilterBar foldOnNarrow
      label={t("scope.filter")}
      count={countText}
    >
      <TextInput
        ref={searchInputRef}
        label={t("scope.search")}
        isLabelHidden
        placeholder={t("scope.search")}
        type="search"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={box.draft}
        onChange={box.onChange}
        onKeyDown={box.onKeyDown}
      />
      <FilterSelector
        label={t("scope.show")}
        isLabelHidden
        options={filterOptions}
        value={filter}
        defaultValue="active"
        isViewSwitch
        onChange={(value) => navigate({ filter: value === "retired" ? "retired" : "active", entryId: null, query: box.takeCommittedDraft() }, { replace: true })}
      />
    </FilterBar>
  );

  const notice = records.status === "error" ? (
    <PageFailure
      kind="load"
      headingLevel={2}
      title={records.failedOnOlderPage ? t("scope.olderFailed") : t("scope.loadFailed")}
      onRetry={records.retry}
    />
  ) : undefined;

  const pageActions = isPaged ? (
    <Pager
      label={t("scope.pages")}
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
        onLink={() => { setErrorKey(""); setForm("link"); }}
        onEdit={() => { setErrorKey(""); setForm("edit"); }}
        onCorrectFirstDay={() => openDayDialog("correct")}
        onReenter={() => openDayDialog("reenter")}
        onRetire={openRetire}
      />
      <OverlayPresence value={form === "link" ? selected : undefined}>
        {(entry) => (
          <LinkScopeControl
            access={access}
            entry={entry}
            busy={busy}
            error={error}
            onAccessError={records.rejectScope}
            save={linkControl}
            close={() => setForm(null)}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={form && form !== "link" ? { form, editing: form === "edit" ? selected : undefined } : null}>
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
        <Button data-create-action="true" label={t("scope.add")} variant="primary" icon={<Icon icon="oc:add" />} isDisabled={records.status === "loading" && !records.page}
          onClick={() => { setErrorKey(""); setForm("create"); }} />
      )}
      toolbar={toolbar}
      notice={notice}
      overlays={overlays}
    >
      {items.length > 0 ? (
        <ScopeTable
          entries={items}
          filter={filter}
          query={committedSearch}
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
              title={t("scope.emptyPage")}
              description={t("scope.emptyPageHint")}
            />
          ) : hasSearch ? (
            <OcEmptyState variant="no-results"
              headingLevel={2}
              action={<Button label={t("scope.clearSearch")} variant="secondary" onClick={() => box.onChange("")} />}>
              {t("scope.noMatches")}
            </OcEmptyState>
          ) : (
            <OcEmptyState variant="first-use" headingLevel={2}>
              {t(filter === "active" ? "scope.empty" : "scope.emptyRetired")}
              <DescriptionTip
                inline
                title={t(filter === "active" ? "scope.empty" : "scope.emptyRetired")}
                description={t(filter === "active" ? "scope.emptyHint" : "scope.emptyRetiredHint")}
              />
            </OcEmptyState>
          ))}
          {pageActions}
        </ContentStack>
      )}
    </Page>
  );
}
