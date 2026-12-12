import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ApiError,
  loadCheckPage,
  type CheckCursor,
  type CheckSummary,
  type WorkspaceAccess,
} from "../api";
import { actionLabel, eventActor, namedTargets, systemActorLabel } from "../activity/eventLabels";
import { DEFAULT_ACTIVITY_FILTERS } from "../activity/filters";
import { listActivity, type ActivityEvent } from "../activity/transport";
import { DocumentVersionField } from "../controls/DocumentVersionPicker";
import {
  classificationLabels,
  listDocuments,
  loadDocument,
  type DocumentVersion,
  type EvidenceDocument,
} from "../evidence-documents/transport";
import { PeopleRecordField } from "../evidence-retention/PlaceLegalHoldDrawer";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack } from "../ui/layout";
import { FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { RecordPicker, SelectionTray, type PickerRecord, type TrayItem } from "../ui/pickers/RecordPicker";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import type { DsrEvidenceClass } from "./types";

const SINGLE_RECORD_LIMIT = 1;

export type DsrErasureTargetFieldProps = {
  access: WorkspaceAccess;
  open: boolean;
  evidenceClass: DsrEvidenceClass;
  value: string;
  onChange: (nextRecordId: string) => void;
  onWaitingChange?: (waiting: boolean) => void;
  status?: { type: "error"; message: string };
  isDisabled?: boolean;
  onAccessChange: (error?: ApiError) => void;
};

function isUnauthorized(failure: unknown): failure is ApiError {
  return failure instanceof ApiError && failure.status === 401;
}

function activityActorText(event: ActivityEvent): string {
  const actor = eventActor(event);
  if (typeof actor === "string") {
    return systemActorLabel(actor) ?? "Workspace member";
  }
  return actor.displayName.trim() || systemActorLabel(actor.id) || "Workspace member";
}

function activityReferenceText(event: ActivityEvent): string | undefined {
  const targets = namedTargets(event);
  const first = targets.find((target) => !target.supporting) ?? targets[0];
  return first ? `${first.label}: ${first.value}` : undefined;
}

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
  return (
    <ContentStack>
      <Text color="secondary">
        Could not load {noun} to browse right now. Retry browsing or enter the record ID manually.
      </Text>
      <Actions>
        <Button label="Retry" variant="secondary" isDisabled={isDisabled} onClick={onRetry} />
      </Actions>
      <TextInput
        label="Record ID"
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

function UploadedDocumentTargetPicker({
  open,
  value,
  onChange,
  onWaitingChange,
  status,
  isDisabled,
  onAccessChange,
}: {
  open: boolean;
  value: string;
  onChange: (nextRecordId: string) => void;
  onWaitingChange?: (waiting: boolean) => void;
  status?: { type: "error"; message: string };
  isDisabled: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [search, setSearch] = useState("");
  const [documents, setDocuments] = useState<EvidenceDocument[]>();
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [initialError, setInitialError] = useState(false);
  const [loadMoreError, setLoadMoreError] = useState("");
  const [reloadTick, setReloadTick] = useState(0);

  const [selectedDoc, setSelectedDoc] = useState<EvidenceDocument | null>(null);
  const [versions, setVersions] = useState<DocumentVersion[]>();
  const [olderVersions, setOlderVersions] = useState<string | null>(null);
  const [selectedVersion, setSelectedVersion] = useState<number>();
  const [loadingVersions, setLoadingVersions] = useState(false);
  const [versionsError, setVersionsError] = useState("");

  const listAbort = useRef<AbortController | null>(null);
  const versionsAbort = useRef<AbortController | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onWaitingChangeRef = useRef(onWaitingChange);
  onWaitingChangeRef.current = onWaitingChange;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  function fetchDocuments(term: string, before: string | null) {
    listAbort.current?.abort();
    const controller = new AbortController();
    listAbort.current = controller;
    if (before === null) {
      setLoading(true);
      setInitialError(false);
      setLoadMoreError("");
    } else {
      setLoadingMore(true);
      setLoadMoreError("");
    }
    listDocuments({ search: term, classification: null }, before, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        setDocuments((current) => (before && current
          ? [...current, ...page.documents.filter((doc) => !current.some((existing) => existing.id === doc.id))]
          : page.documents));
        setNextBefore(page.nextBefore);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isUnauthorized(failure)) {
          onAccessChangeRef.current(failure);
          return;
        }
        if (before === null && documents === undefined) {
          setInitialError(true);
        } else {
          setLoadMoreError("Could not load uploaded documents.");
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

  function fetchVersions(docId: string, before: string | null) {
    versionsAbort.current?.abort();
    const controller = new AbortController();
    versionsAbort.current = controller;
    setLoadingVersions(true);
    setVersionsError("");
    loadDocument(docId, before, controller.signal).then(
      (detail) => {
        if (controller.signal.aborted) return;
        setVersions((current) => (before && current
          ? [...current, ...detail.versions.filter((item) => !current.some((existing) => existing.version === item.version))]
          : detail.versions));
        setOlderVersions(detail.nextBefore);
        if (before === null) {
          const preferred = detail.versions.find((item) => !item.tombstonedAt) ?? detail.versions[0];
          if (preferred) {
            setSelectedVersion(preferred.version);
            onChangeRef.current(`${docId}:v${preferred.version}`);
          } else {
            setSelectedVersion(undefined);
            onChangeRef.current("");
          }
        }
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isUnauthorized(failure)) {
          onAccessChangeRef.current(failure);
          return;
        }
        setVersionsError("Could not load versions for this document.");
      },
    ).finally(() => {
      if (!controller.signal.aborted) {
        setLoadingVersions(false);
      }
    });
  }

  useEffect(() => {
    if (!open) return;
    const controller = fetchDocuments(search, null);
    return () => controller.abort();
  }, [open, search, reloadTick]);

  useEffect(() => {
    onWaitingChangeRef.current?.(Boolean(selectedDoc) && loadingVersions && selectedVersion === undefined);
  }, [loadingVersions, selectedDoc, selectedVersion]);

  useEffect(() => () => {
    listAbort.current?.abort();
    versionsAbort.current?.abort();
    onWaitingChangeRef.current?.(false);
  }, []);

  const records = useMemo<PickerRecord[]>(
    () => (documents ?? []).map((doc) => ({
      key: doc.id,
      title: doc.title,
      kind: "Uploaded document",
      reference: `Version ${doc.currentVersion.version} · ${doc.currentVersion.fileName}`,
      result: <Text color="secondary">{classificationLabels[doc.classification]}</Text>,
      date: <DateText value={doc.currentVersion.uploadedAt} />,
    })),
    [documents],
  );

  const selectedKeys = useMemo(
    () => new Set(selectedDoc ? [selectedDoc.id] : []),
    [selectedDoc],
  );

  function clearSelection() {
    versionsAbort.current?.abort();
    setSelectedDoc(null);
    setVersions(undefined);
    setOlderVersions(null);
    setSelectedVersion(undefined);
    setLoadingVersions(false);
    setVersionsError("");
    onChangeRef.current("");
  }

  function handleToggle(record: PickerRecord, checked: boolean) {
    if (!checked) {
      clearSelection();
      return;
    }
    const found = documents?.find((doc) => doc.id === record.key)
      ?? (selectedDoc?.id === record.key ? selectedDoc : null);
    if (!found) return;
    setSelectedDoc(found);
    setVersions(undefined);
    setOlderVersions(null);
    setSelectedVersion(undefined);
    setVersionsError("");
    onChangeRef.current("");
    fetchVersions(found.id, null);
  }

  if (initialError && documents === undefined) {
    return (
      <ManualRecordFallback
        noun="uploaded documents"
        description="Format: <documentId>:v<version>, for example 12:v1."
        placeholder="12:v1"
        value={value}
        onChange={onChange}
        onRetry={() => setReloadTick((tick) => tick + 1)}
        status={status}
        isDisabled={isDisabled}
      />
    );
  }

  const trayItems: TrayItem[] = selectedDoc
    ? [{
      key: selectedDoc.id,
      label: selectedVersion !== undefined
        ? `${selectedDoc.title} (Version ${selectedVersion})`
        : selectedDoc.title,
      onRemove: clearSelection,
    }]
    : [];

  return (
    <ContentStack>
      <RecordPicker
        label="Documents"
        columns={{ record: "Document", result: "Classification", date: "Uploaded" }}
        records={records}
        selectedKeys={selectedKeys}
        count={selectedKeys.size}
        limit={SINGLE_RECORD_LIMIT}
        onToggle={handleToggle}
        onToggleAll={(rows, checked) => {
          if (checked && rows[0]) handleToggle(rows[0], true);
          else clearSelection();
        }}
        search={search}
        onSearch={setSearch}
        searchLabel="Search uploaded documents"
        searchDescription="Search by document title. Press Enter to search."
        loading={loading && documents === undefined}
        error={loadMoreError || undefined}
        onRetry={() => {
          if (nextBefore && documents !== undefined) fetchDocuments(search, nextBefore);
          else setReloadTick((tick) => tick + 1);
        }}
        hasMore={nextBefore !== null}
        loadingMore={loadingMore}
        onLoadMore={() => { if (nextBefore) fetchDocuments(search, nextBefore); }}
        isDisabled={isDisabled}
        emptyText="No uploaded documents in this workspace."
        noMatchText="No uploaded documents match this search."
      />

      {selectedDoc && (
        versionsError ? (
          <ContentStack>
            <Text color="secondary">{versionsError}</Text>
            <Actions>
              <Button
                label="Retry loading versions"
                variant="secondary"
                isDisabled={isDisabled}
                onClick={() => fetchVersions(selectedDoc.id, null)}
              />
            </Actions>
          </ContentStack>
        ) : (
          <DocumentVersionField
            versions={versions}
            value={selectedVersion}
            onChange={(nextVersion) => {
              setSelectedVersion(nextVersion);
              onChangeRef.current(`${selectedDoc.id}:v${nextVersion}`);
            }}
            hasDocument
            isLoading={loadingVersions}
            isDisabled={isDisabled}
            onLoadOlder={olderVersions ? () => fetchVersions(selectedDoc.id, olderVersions) : undefined}
          />
        )
      )}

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

function ConnectorReceiptTargetPicker({
  open,
  value,
  onChange,
  status,
  isDisabled,
  onAccessChange,
}: {
  open: boolean;
  value: string;
  onChange: (nextRecordId: string) => void;
  status?: { type: "error"; message: string };
  isDisabled: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [search, setSearch] = useState("");
  const [checks, setChecks] = useState<CheckSummary[]>();
  const [nextCursor, setNextCursor] = useState<CheckCursor | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [initialError, setInitialError] = useState(false);
  const [loadMoreError, setLoadMoreError] = useState("");
  const [reloadTick, setReloadTick] = useState(0);
  const [selectedCheck, setSelectedCheck] = useState<CheckSummary | null>(null);

  const listAbort = useRef<AbortController | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  function fetchChecks(term: string, cursor: CheckCursor | null) {
    listAbort.current?.abort();
    const controller = new AbortController();
    listAbort.current = controller;
    if (cursor === null) {
      setLoading(true);
      setInitialError(false);
      setLoadMoreError("");
    } else {
      setLoadingMore(true);
      setLoadMoreError("");
    }
    loadCheckPage({ search: term.trim() || undefined, cursor }, controller.signal).then(
      (page) => {
        if (controller.signal.aborted) return;
        setChecks((current) => (cursor && current
          ? [...current, ...page.checks.filter((check) => !current.some((existing) => existing.id === check.id))]
          : page.checks));
        setNextCursor(page.nextCursor);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isUnauthorized(failure)) {
          onAccessChangeRef.current(failure);
          return;
        }
        if (cursor === null && checks === undefined) {
          setInitialError(true);
        } else {
          setLoadMoreError("Could not load connector receipts.");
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
    if (!open) return;
    const controller = fetchChecks(search, null);
    return () => controller.abort();
  }, [open, search, reloadTick]);

  useEffect(() => () => listAbort.current?.abort(), []);

  const records = useMemo<PickerRecord[]>(
    () => (checks ?? []).map((check) => ({
      key: check.id,
      title: check.title,
      kind: "Connector receipt",
      reference: check.repository || undefined,
      result: <CheckResultBadge result={check.status} />,
      date: <DateText value={check.checkedAt} />,
    })),
    [checks],
  );

  const selectedKeys = useMemo(
    () => new Set(selectedCheck ? [selectedCheck.id] : []),
    [selectedCheck],
  );

  function handleToggle(record: PickerRecord, checked: boolean) {
    if (!checked) {
      setSelectedCheck(null);
      onChangeRef.current("");
      return;
    }
    const found = checks?.find((check) => check.id === record.key)
      ?? (selectedCheck?.id === record.key ? selectedCheck : null);
    if (!found) return;
    setSelectedCheck(found);
    onChangeRef.current(found.id);
  }

  if (initialError && checks === undefined) {
    return (
      <ManualRecordFallback
        noun="connector receipts"
        description="Check identifier, for example github-branch-protection."
        placeholder="check-id"
        value={value}
        onChange={onChange}
        onRetry={() => setReloadTick((tick) => tick + 1)}
        status={status}
        isDisabled={isDisabled}
      />
    );
  }

  const trayItems: TrayItem[] = selectedCheck
    ? [{
      key: selectedCheck.id,
      label: selectedCheck.title,
      onRemove: () => {
        setSelectedCheck(null);
        onChangeRef.current("");
      },
    }]
    : [];

  return (
    <>
      <RecordPicker
        label="Connector receipts"
        columns={{ record: "Check", result: "Result", date: "Checked" }}
        records={records}
        selectedKeys={selectedKeys}
        count={selectedKeys.size}
        limit={SINGLE_RECORD_LIMIT}
        onToggle={handleToggle}
        onToggleAll={(rows, checked) => {
          if (checked && rows[0]) handleToggle(rows[0], true);
          else {
            setSelectedCheck(null);
            onChangeRef.current("");
          }
        }}
        search={search}
        onSearch={setSearch}
        searchLabel="Search connector receipts"
        searchDescription="Search by check name or repository. Press Enter to search."
        loading={loading && checks === undefined}
        error={loadMoreError || undefined}
        onRetry={() => {
          if (nextCursor && checks !== undefined) fetchChecks(search, nextCursor);
          else setReloadTick((tick) => tick + 1);
        }}
        hasMore={nextCursor !== null}
        loadingMore={loadingMore}
        onLoadMore={() => { if (nextCursor) fetchChecks(search, nextCursor); }}
        isDisabled={isDisabled}
        emptyText="No connector receipts in this workspace."
        noMatchText="No connector receipts match this search."
      />
      <FormDrawerFooterContent>
        <SelectionTray
          items={trayItems}
          count={selectedKeys.size}
          limit={SINGLE_RECORD_LIMIT}
          isDisabled={isDisabled}
        />
      </FormDrawerFooterContent>
    </>
  );
}

function ActivityLogTargetPicker({
  access,
  open,
  value,
  onChange,
  status,
  isDisabled,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  open: boolean;
  value: string;
  onChange: (nextRecordId: string) => void;
  status?: { type: "error"; message: string };
  isDisabled: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [search, setSearch] = useState("");
  const [events, setEvents] = useState<ActivityEvent[]>();
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [initialError, setInitialError] = useState(false);
  const [loadMoreError, setLoadMoreError] = useState("");
  const [reloadTick, setReloadTick] = useState(0);
  const [selectedEvent, setSelectedEvent] = useState<ActivityEvent | null>(null);

  const listAbort = useRef<AbortController | null>(null);
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  function fetchEvents(term: string, before: string | null) {
    listAbort.current?.abort();
    const controller = new AbortController();
    listAbort.current = controller;
    if (before === null) {
      setLoading(true);
      setInitialError(false);
      setLoadMoreError("");
    } else {
      setLoadingMore(true);
      setLoadMoreError("");
    }
    listActivity(
      access,
      before,
      controller.signal,
      { ...DEFAULT_ACTIVITY_FILTERS, q: term, reads: "include" },
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        setEvents((current) => (before && current
          ? [...current, ...page.events.filter((event) => !current.some((existing) => existing.id === event.id))]
          : page.events));
        setNextBefore(page.nextBefore);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isUnauthorized(failure)) {
          onAccessChangeRef.current(failure);
          return;
        }
        if (before === null && events === undefined) {
          setInitialError(true);
        } else {
          setLoadMoreError("Could not load activity log entries.");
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
    if (!open) return;
    const controller = fetchEvents(search, null);
    return () => controller.abort();
  }, [open, search, reloadTick, access]);

  useEffect(() => () => listAbort.current?.abort(), []);

  const records = useMemo<PickerRecord[]>(
    () => (events ?? []).map((event) => ({
      key: event.id,
      title: actionLabel(event),
      kind: "Activity event",
      reference: activityReferenceText(event),
      result: <Text color="secondary">{activityActorText(event)}</Text>,
      date: <DateText value={event.recordedAt} withTime />,
    })),
    [events],
  );

  const selectedKeys = useMemo(
    () => new Set(selectedEvent ? [selectedEvent.id] : []),
    [selectedEvent],
  );

  function handleToggle(record: PickerRecord, checked: boolean) {
    if (!checked) {
      setSelectedEvent(null);
      onChangeRef.current("");
      return;
    }
    const found = events?.find((event) => event.id === record.key)
      ?? (selectedEvent?.id === record.key ? selectedEvent : null);
    if (!found) return;
    setSelectedEvent(found);
    onChangeRef.current(found.id);
  }

  if (initialError && events === undefined) {
    return (
      <ManualRecordFallback
        noun="activity log entries"
        description="Numeric activity event identifier."
        placeholder="event-id"
        value={value}
        onChange={onChange}
        onRetry={() => setReloadTick((tick) => tick + 1)}
        status={status}
        isDisabled={isDisabled}
      />
    );
  }

  const trayItems: TrayItem[] = selectedEvent
    ? [{
      key: selectedEvent.id,
      label: activityReferenceText(selectedEvent)
        ? `${actionLabel(selectedEvent)} · ${activityReferenceText(selectedEvent)}`
        : actionLabel(selectedEvent),
      onRemove: () => {
        setSelectedEvent(null);
        onChangeRef.current("");
      },
    }]
    : [];

  return (
    <>
      <RecordPicker
        label="Activity log entries"
        columns={{ record: "Activity event", result: "Actor", date: "Recorded" }}
        records={records}
        selectedKeys={selectedKeys}
        count={selectedKeys.size}
        limit={SINGLE_RECORD_LIMIT}
        onToggle={handleToggle}
        onToggleAll={(rows, checked) => {
          if (checked && rows[0]) handleToggle(rows[0], true);
          else {
            setSelectedEvent(null);
            onChangeRef.current("");
          }
        }}
        search={search}
        onSearch={setSearch}
        searchLabel="Search activity log"
        searchDescription="Search by action, person, or record name. Press Enter to search."
        loading={loading && events === undefined}
        error={loadMoreError || undefined}
        onRetry={() => {
          if (nextBefore && events !== undefined) fetchEvents(search, nextBefore);
          else setReloadTick((tick) => tick + 1);
        }}
        hasMore={nextBefore !== null}
        loadingMore={loadingMore}
        onLoadMore={() => { if (nextBefore) fetchEvents(search, nextBefore); }}
        isDisabled={isDisabled}
        emptyText="No activity log entries in this workspace."
        noMatchText="No activity log entries match this search."
      />
      <FormDrawerFooterContent>
        <SelectionTray
          items={trayItems}
          count={selectedKeys.size}
          limit={SINGLE_RECORD_LIMIT}
          isDisabled={isDisabled}
        />
      </FormDrawerFooterContent>
    </>
  );
}

/**
 * Searchable evidence-record selector for DSR erasure (`uploaded_documents`, `connector_receipts`,
 * `activity_log`, and `people_records`). Falls back cleanly to manual record ID entry only if the
 * browse endpoint cannot be reached.
 */
export function DsrErasureTargetField({
  access,
  open,
  evidenceClass,
  value,
  onChange,
  onWaitingChange,
  status,
  isDisabled = false,
  onAccessChange,
}: DsrErasureTargetFieldProps) {
  useEffect(() => {
    if (evidenceClass !== "uploaded_documents") {
      onWaitingChange?.(false);
    }
  }, [evidenceClass, onWaitingChange]);

  switch (evidenceClass) {
    case "people_records":
      return (
        <PeopleRecordField
          access={access}
          open={open}
          value={value}
          onChange={onChange}
          status={status}
          isDisabled={isDisabled}
          onAccessChange={onAccessChange}
        />
      );
    case "uploaded_documents":
      return (
        <UploadedDocumentTargetPicker
          key="uploaded_documents"
          open={open}
          value={value}
          onChange={onChange}
          onWaitingChange={onWaitingChange}
          status={status}
          isDisabled={isDisabled}
          onAccessChange={onAccessChange}
        />
      );
    case "connector_receipts":
      return (
        <ConnectorReceiptTargetPicker
          key="connector_receipts"
          open={open}
          value={value}
          onChange={onChange}
          status={status}
          isDisabled={isDisabled}
          onAccessChange={onAccessChange}
        />
      );
    case "activity_log":
      return (
        <ActivityLogTargetPicker
          key="activity_log"
          access={access}
          open={open}
          value={value}
          onChange={onChange}
          status={status}
          isDisabled={isDisabled}
          onAccessChange={onAccessChange}
        />
      );
  }
}
