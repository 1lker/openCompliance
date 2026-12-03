import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { WorkspacePending } from "../WorkspaceFeedback";
import RetireScopeDialog from "./RetireScopeDialog";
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

const filterOptions = [
  { value: "active", label: "Active and upcoming" },
  { value: "retired", label: "Retired" },
];

function newRequestId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export default function ProgramScope({ access, onAccessChange }: {
  access: WorkspaceAccess; onAccessChange: (error?: ApiError) => void;
}) {
  const [filter, setFilter] = useState<ScopeFilter>("active");
  const read = useCallback((before: string | null, signal: AbortSignal) => listScopeRegister(access, before, signal, filter), [access, filter]);
  const accessFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [onAccessChange]);
  const records = useScopeRecords(read, accessFailure);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<DetailState>({ status: "loading" });
  const [form, setForm] = useState<"create" | "edit" | null>(null);
  const [retiring, setRetiring] = useState(false);
  const [openWork, setOpenWork] = useState<ScopeOpenWork | "loading" | "error">("loading");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const busyRef = useRef(false);
  const requests = useRef(new Map<string, string>());
  const addButton = useRef<HTMLButtonElement>(null);
  const selectedButton = useRef<HTMLButtonElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const detailRequest = useRef<AbortController | null>(null);
  const focusDetail = useRef(false);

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
      if (controller.signal.aborted || records.rejectScope(failure)) return;
      setDetail({ status: "error" });
    }
  }, [access, records.rejectScope]);

  useEffect(() => () => detailRequest.current?.abort(), []);

  useLayoutEffect(() => {
    if (focusDetail.current && detail.status === "ready") {
      focusDetail.current = false;
      detailHeading.current?.focus();
    }
  }, [detail]);

  function select(entry: ScopeRegisterEntry) {
    setSelectedId(entry.id);
    setNotice("");
    focusDetail.current = window.matchMedia("(width < 64rem)").matches;
    void loadDetail(entry.id);
  }

  function back() {
    detailRequest.current?.abort();
    setSelectedId(null);
    requestAnimationFrame(() => (selectedButton.current ?? addButton.current)?.focus());
  }

  async function write<T>(key: string, run: (requestId: string, signal: AbortSignal) => Promise<T>, done: (value: T) => void) {
    const signal = records.mutationSignal();
    if (!signal || signal.aborted || busyRef.current) return;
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

  function save(input: ScopeDefinition) {
    if (form === "edit" && selected) {
      const target = selected;
      void write(`edit:${target.id}:${target.revision}:${JSON.stringify(input)}`,
        (requestId, signal) => reviseScopeEntry(access, target, input, requestId, signal),
        (entry) => { records.remember(entry); setForm(null); setNotice("Revision saved."); void loadDetail(entry.id); });
    } else {
      void write(`create:${JSON.stringify(input)}`, (requestId, signal) => createScopeEntry(access, input, requestId, signal),
        (entry) => { records.remember(entry); setForm(null); setNotice("Scope entry saved."); select(entry); });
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
        setNotice(entry.status === "retired" ? `${entry.name} is retired.` : `${entry.name} retires on ${input.retiredOn}.`);
        records.remember(entry);
        focusDetail.current = true;
        void loadDetail(entry.id);
      });
  }

  if (records.status === "unavailable") {
    return <EmptyState title="Program scope unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!records.page && records.status === "loading" && filter === "active") return <WorkspacePending view="program-scope" />;
  const cursor = records.page?.nextBefore ?? null;
  const items = records.page?.items ?? [];

  return (
    <VStack gap={4} className="scope-workspace">
      <HStack gap={3} wrap="wrap" vAlign="end" hAlign="between" className="scope-toolbar">
        <Selector label="Show" options={filterOptions} value={filter} width="16rem"
          onChange={(value) => { setFilter(value === "retired" ? "retired" : "active"); setSelectedId(null); }} />
        <Button ref={addButton} label="Add scope entry" isDisabled={records.status === "loading" && !records.page}
          onClick={() => { setError(""); setForm("create"); }} />
      </HStack>
      {notice && <Text as="p" role="status">{notice}</Text>}
      <div className={`scope-layout${selectedId ? " has-selection" : ""}`}>
        <VStack gap={3} className="scope-list-panel">
          {items.length > 0 && (
            <ScopeTable entries={items} selectedId={selectedId} selectedRef={selectedButton} onSelect={select} />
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
      {retiring && selected && (
        <RetireScopeDialog entry={selected} openWork={openWork} busy={busy} error={error} confirm={retire}
          close={() => setRetiring(false)} />
      )}
    </VStack>
  );
}
