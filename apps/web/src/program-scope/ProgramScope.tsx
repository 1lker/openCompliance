import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { WorkspacePending } from "../WorkspaceFeedback";
import { formatDate } from "../ui/format";
import RetireScopeDialog from "./RetireScopeDialog";
import { buildScopeSearch, parseScopeRoute, type ScopeRoute } from "./route";
import ScopeEntryDetail, { type DetailState } from "./ScopeEntryDetail";
import ScopeEntryForm from "./ScopeEntryForm";
import { ScopePageActions } from "./ScopeRecords";
import ScopeTable from "./ScopeTable";
import {
  createScopeEntry, listScopeRegister, listScopeRevisions, readScopeEntry, readScopeOpenWork, retireScopeEntry,
  reviseScopeEntry, type ScopeDefinition, type ScopeRegisterEntry, type ScopeFilter, type ScopeOpenWork,
} from "./transport";
import { bounded, useScopeRecords } from "./useScopeRecords";
import "./program-scope.css";
import { useActionToast } from "../ui/feedback";
import { PageHeaderActions } from "../ui/PageHeader";

const filterOptions = [
  { value: "active", label: "Active and upcoming" },
  { value: "retired", label: "Retired" },
];

function newRequestId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function sameRoute(left: ScopeRoute | null, right: ScopeRoute) {
  return left?.filter === right.filter && left.entryId === right.entryId;
}

export default function ProgramScope({ access, search, verifyingNavigation, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation: boolean;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const requested = useMemo(() => parseScopeRoute(search), [search]);
  // The filter and selected entry follow the URL once its navigation is verified.
  const [route, setRoute] = useState<ScopeRoute | null>(verifyingNavigation ? null : requested);
  if (!verifyingNavigation && !sameRoute(route, requested)) setRoute(requested);
  const filter: ScopeFilter = route?.filter ?? requested.filter;
  const selectedId = route?.entryId ?? null;
  const listFilter = route?.filter ?? null;
  const read = useMemo(() => listFilter
    ? (before: string | null, signal: AbortSignal) => listScopeRegister(access, before, signal, listFilter)
    : null, [access, listFilter]);
  const accessFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [onAccessChange]);
  const records = useScopeRecords(read, accessFailure);
  const [detail, setDetail] = useState<DetailState>({ status: "loading" });
  const [form, setForm] = useState<"create" | "edit" | null>(null);
  const [retiring, setRetiring] = useState(false);
  const [openWork, setOpenWork] = useState<ScopeOpenWork | "loading" | "error">("loading");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const busyRef = useRef(false);
  const requests = useRef(new Map<string, string>());
  const addButton = useRef<HTMLButtonElement>(null);
  const selectedButton = useRef<HTMLButtonElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const detailRequest = useRef<AbortController | null>(null);
  const focusDetail = useRef(false);
  const focusRow = useRef(false);
  const [anchorId, setAnchorId] = useState<string | null>(null);
  if (selectedId && selectedId !== anchorId) setAnchorId(selectedId);

  const loadDetail = useCallback(async (id: string) => {
    detailRequest.current?.abort();
    const controller = new AbortController();
    detailRequest.current = controller;
    setDetail({ status: "loading" });
    try {
      const signal = bounded(controller.signal);
      const [entry, history] = await Promise.all([
        readScopeEntry(access, id, signal), listScopeRevisions(access, id, null, signal),
      ]);
      if (controller.signal.aborted) return;
      setDetail({ status: "ready", detail: entry, revisions: history.items });
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 404) setDetail({ status: "missing" });
      else if (!records.rejectScope(failure)) setDetail({ status: "error" });
    }
  }, [access, records.rejectScope]);

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId);
    else detailRequest.current?.abort();
  }, [selectedId, loadDetail]);

  useEffect(() => () => detailRequest.current?.abort(), []);

  useLayoutEffect(() => {
    if (!focusRow.current || selectedId || !records.page) return;
    focusRow.current = false;
    (selectedButton.current ?? addButton.current)?.focus();
  }, [selectedId, records.page]);

  useLayoutEffect(() => {
    if (focusDetail.current && detail.status === "ready") {
      focusDetail.current = false;
      detailHeading.current?.focus();
    }
  }, [detail]);

  function navigate(next: ScopeRoute) {
    onNavigateSearch(buildScopeSearch(next));
  }

  function select(entry: ScopeRegisterEntry, nextFilter: ScopeFilter = filter) {
    focusDetail.current = window.matchMedia("(width < 64rem)").matches;
    if (entry.id === selectedId && nextFilter === filter) void loadDetail(entry.id);
    else navigate({ filter: nextFilter, entryId: entry.id });
  }

  function back() {
    focusRow.current = true;
    navigate({ filter, entryId: null });
  }

  async function write<T>(key: string, run: (requestId: string, signal: AbortSignal) => Promise<T>, done: (value: T) => void) {
    const signal = records.mutationSignal();
    if (verifyingNavigation || !signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError("");
    let requestId = requests.current.get(key);
    if (!requestId) {
      requestId = newRequestId();
      requests.current.set(key, requestId);
    }
    try {
      const value = await run(requestId, bounded(signal));
      if (signal.aborted) return;
      requests.current.delete(key);
      done(value);
    } catch (failure) {
      if (signal.aborted || records.rejectScope(failure)) return;
      const code = failure instanceof ControlApiError && failure.status === 409 ? failure.code : undefined;
      if (code) requests.current.delete(key);
      setError(code === "revision_changed" || code === "period_changed"
        ? "The record changed since you opened it. Close this and try again."
        : code === "request_id_reused" ? "This request conflicts with an earlier one. Try again."
          : failure instanceof ControlApiError && failure.code === "retirement_before_in_scope_from"
            ? "Choose a day on or after the day the entry entered scope."
            : "Could not save the change. Try again.");
    } finally {
      if (!signal.aborted) {
        busyRef.current = false;
        setBusy(false);
      }
    }
  }

  const selected = detail.status === "ready" && detail.detail.entry.id === selectedId ? detail.detail.entry : undefined;

  function save(input: ScopeDefinition, inScopeFrom?: string) {
    if (form === "edit" && selected) {
      const target = selected;
      void write(`edit:${target.id}:${target.revision}:${JSON.stringify(input)}`,
        (requestId, signal) => reviseScopeEntry(access, target, input, requestId, signal),
        (entry) => { records.remember(entry); setForm(null); toast.done("Revision saved."); void loadDetail(entry.id); });
    } else {
      void write(`create:${JSON.stringify({ ...input, inScopeFrom })}`,
        (requestId, signal) => createScopeEntry(access, input, requestId, signal, inScopeFrom),
        (entry) => { records.remember(entry); setForm(null); select(entry, "active"); toast.done("Scope entry saved."); });
    }
  }

  function openRetire() {
    if (!selected) return;
    setError("");
    setRetiring(true);
    setOpenWork("loading");
    const controller = new AbortController();
    readScopeOpenWork(access, selected.id, bounded(controller.signal))
      .then(setOpenWork, (failure: unknown) => { if (!records.rejectScope(failure)) setOpenWork("error"); });
  }

  function retire(input: { retiredOn: string; reason: string }) {
    if (!selected) return;
    const target = selected;
    void write(`retire:${target.id}:${target.latestPeriodId}:${JSON.stringify(input)}`,
      (requestId, signal) => retireScopeEntry(access, target, input, requestId, signal),
      (entry) => {
        setRetiring(false);
        toast.done(entry.status === "retired" ? `${entry.name} is retired.` : `${entry.name} retires on ${formatDate(input.retiredOn)}.`);
        records.remember(entry);
        focusDetail.current = true;
        void loadDetail(entry.id);
      });
  }

  if (records.status === "unavailable") {
    return <EmptyState title="Program scope unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!route || (!records.page && records.status === "loading")) return <WorkspacePending view="program-scope" />;
  const cursor = records.page?.nextBefore ?? null;
  const items = records.page?.items ?? [];

  return (
    <VStack gap={4} className="scope-workspace">
      <HStack gap={3} wrap="wrap" vAlign="end" hAlign="between" className="scope-toolbar">
        <Selector label="Show" options={filterOptions} value={filter} width="16rem"
          onChange={(value) => navigate({ filter: value === "retired" ? "retired" : "active", entryId: null })} />
      </HStack>
      <PageHeaderActions>
        <Button ref={addButton} label="Add scope entry" variant="primary" isDisabled={records.status === "loading" && !records.page}
          onClick={() => { setError(""); setForm("create"); }} />
      </PageHeaderActions>
      <div className={`scope-layout${selectedId ? " has-selection" : ""}`}>
        <VStack gap={3} className="scope-list-panel">
          {items.length > 0 && (
            <>
              <Text type="supporting">Showing {items.length} {items.length === 1 ? "entry" : "entries"}</Text>
              <ScopeTable entries={items} selectedId={selectedId} anchorId={anchorId} anchorRef={selectedButton}
                onSelect={(entry) => select(entry)} />
            </>
          )}
          {records.page && items.length === 0 && (
            <EmptyState headingLevel={2}
              title={filter === "active" ? "No scope entries yet" : "No retired scope entries"}
              description={filter === "active"
                ? "Add the systems, organizational entities and environments the program covers."
                : "Entries you retire appear here with their in-scope dates."} />
          )}
          <ScopePageActions label="scope entries" status={records.status} hasOlder={cursor !== null}
            load={() => void records.load(cursor)} />
        </VStack>
        {selectedId && (
          <ScopeEntryDetail state={detail} headingRef={detailHeading} onBack={back} onRetry={() => void loadDetail(selectedId)}
            onEdit={() => { setError(""); setForm("edit"); }} onRetire={openRetire} />
        )}
        {!selectedId && items.length > 0 && (
          <VStack className="scope-detail scope-detail-placeholder" hAlign="center" vAlign="center">
            <Heading level={2}>Select a scope entry</Heading>
            <Text type="supporting">Its in-scope periods and history open here.</Text>
          </VStack>
        )}
      </div>
      {form && (
        <ScopeEntryForm key={form === "edit" ? `edit-${selected?.id}` : "create"} editing={form === "edit" ? selected : undefined}
          busy={busy} error={error} save={save} close={() => setForm(null)} />
      )}
      {selected && (
        <RetireScopeDialog key={selected.id} isOpen={retiring} entry={selected} openWork={openWork} busy={busy} error={error}
          confirm={retire} close={() => setRetiring(false)} />
      )}
    </VStack>
  );
}
