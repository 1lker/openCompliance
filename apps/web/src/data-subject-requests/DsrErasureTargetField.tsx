import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import {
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
import { sameAccess } from "../shared/access";
import { isAuthError, type ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { ContentStack, PageFailure } from "../ui/layout";
import type { PickerRecord } from "../ui/pickers/RecordPicker";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { meets, reachesSection, viewRequirements } from "../workspace-session/capabilities";
import { DsrSinglePagedTargetPicker, type PagedBrowseResult } from "./DsrSinglePagedTargetPicker";
import type { DsrEvidenceClass } from "./types";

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

type VersionsLoadError = {
  message: string;
  documentId: string;
  before: string | null;
};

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

function isSingleVersionRemoved(doc: EvidenceDocument): boolean {
  return doc.versionCount <= 1 && Boolean(doc.currentVersion.tombstonedAt);
}

function canSelectDocument(doc: EvidenceDocument): boolean {
  return !isSingleVersionRemoved(doc);
}

function documentKey(doc: EvidenceDocument): string {
  return doc.id;
}

function toDocumentPickerRecord(doc: EvidenceDocument): PickerRecord {
  return {
    key: doc.id,
    title: doc.title,
    kind: "Uploaded document",
    reference: `Version ${doc.currentVersion.version} · ${doc.currentVersion.fileName}`,
    result: <Text color="secondary">{classificationLabels[doc.classification]}</Text>,
    date: <DateText value={doc.currentVersion.uploadedAt} />,
    disabledReason: isSingleVersionRemoved(doc) ? "Already removed" : undefined,
  };
}

async function fetchDocumentPage(
  _access: WorkspaceAccess,
  term: string,
  before: string | null,
  signal: AbortSignal,
): Promise<PagedBrowseResult<EvidenceDocument, string>> {
  const page = await listDocuments({ search: term, classification: null }, before, signal);
  return {
    access: page.access,
    items: page.documents,
    nextCursor: page.nextBefore,
  };
}

function checkKey(check: CheckSummary): string {
  return check.id;
}

function checkTrayLabel(check: CheckSummary): string {
  return check.title;
}

function toCheckPickerRecord(check: CheckSummary): PickerRecord {
  return {
    key: check.id,
    title: check.title,
    kind: "Connector receipt",
    reference: check.repository || undefined,
    result: <CheckResultBadge result={check.status} />,
    date: <DateText value={check.checkedAt} />,
  };
}

async function fetchCheckPage(
  _access: WorkspaceAccess,
  term: string,
  cursor: CheckCursor | null,
  signal: AbortSignal,
): Promise<PagedBrowseResult<CheckSummary, CheckCursor>> {
  const page = await loadCheckPage({ search: term.trim() || undefined, cursor }, signal);
  return {
    access: page.access ?? undefined,
    items: page.checks,
    nextCursor: page.nextCursor,
  };
}

function activityKey(event: ActivityEvent): string {
  return event.id;
}

function activityTrayLabel(event: ActivityEvent): string {
  const reference = activityReferenceText(event);
  return reference ? `${actionLabel(event)} · ${reference}` : actionLabel(event);
}

function toActivityPickerRecord(event: ActivityEvent): PickerRecord {
  return {
    key: event.id,
    title: actionLabel(event),
    kind: "Activity event",
    reference: activityReferenceText(event),
    result: <Text color="secondary">{activityActorText(event)}</Text>,
    date: <DateText value={event.recordedAt} withTime />,
  };
}

async function fetchActivityPage(
  access: WorkspaceAccess,
  term: string,
  before: string | null,
  signal: AbortSignal,
): Promise<PagedBrowseResult<ActivityEvent, string>> {
  const page = await listActivity(
    access,
    before,
    signal,
    { ...DEFAULT_ACTIVITY_FILTERS, q: term, reads: "include" },
  );
  return {
    // `listActivity` already verified `sameAccess(access, responseAccess)` or threw `ActivityScopeError`.
    access,
    items: page.events,
    nextCursor: page.nextBefore,
  };
}

function UploadedDocumentTargetPicker({
  access,
  open,
  value,
  onChange,
  onWaitingChange,
  status,
  isDisabled,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  open: boolean;
  value: string;
  onChange: (nextRecordId: string) => void;
  onWaitingChange?: (waiting: boolean) => void;
  status?: { type: "error"; message: string };
  isDisabled: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const canBrowse = reachesSection(access, "evidenceDocuments");
  const [selectedDoc, setSelectedDoc] = useState<EvidenceDocument | null>(null);
  const [versions, setVersions] = useState<DocumentVersion[]>();
  const [olderVersions, setOlderVersions] = useState<string | null>(null);
  const [selectedVersion, setSelectedVersion] = useState<number>();
  const [loadingVersions, setLoadingVersions] = useState(false);
  const [versionsError, setVersionsError] = useState<VersionsLoadError | null>(null);
  const [resetSignal, setResetSignal] = useState(0);

  const versionsAbort = useRef<AbortController | null>(null);
  const selectedVersionRef = useRef<number | undefined>(undefined);
  selectedVersionRef.current = selectedVersion;
  const accessRef = useRef(access);
  accessRef.current = access;
  const onChangeRef = useRef(onChange);
  onChangeRef.current = onChange;
  const onWaitingChangeRef = useRef(onWaitingChange);
  onWaitingChangeRef.current = onWaitingChange;
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  function resetVersions() {
    versionsAbort.current?.abort();
    setSelectedDoc(null);
    setVersions(undefined);
    setOlderVersions(null);
    selectedVersionRef.current = undefined;
    setSelectedVersion(undefined);
    setLoadingVersions(false);
    setVersionsError(null);
  }

  function fetchVersions(docId: string, before: string | null) {
    versionsAbort.current?.abort();
    const controller = new AbortController();
    versionsAbort.current = controller;
    const requestAccess = accessRef.current;
    setLoadingVersions(true);
    setVersionsError(null);
    loadDocument(docId, before, controller.signal).then(
      (detail) => {
        if (controller.signal.aborted) return;
        if (!sameAccess(requestAccess, detail.access) || !sameAccess(accessRef.current, detail.access)) {
          resetVersions();
          setResetSignal((tick) => tick + 1);
          onChangeRef.current("");
          onAccessChangeRef.current();
          return;
        }
        const active = detail.versions.filter((item) => !item.tombstonedAt);
        setVersions((current) => (before && current
          ? [...current, ...active.filter((item) => !current.some((existing) => existing.version === item.version))]
          : active));
        setOlderVersions(detail.nextBefore);
        if (before === null) {
          const preferred = active[0];
          if (preferred) {
            selectedVersionRef.current = preferred.version;
            setSelectedVersion(preferred.version);
            onChangeRef.current(`${docId}:v${preferred.version}`);
          } else {
            selectedVersionRef.current = undefined;
            setSelectedVersion(undefined);
            onChangeRef.current("");
          }
        } else if (selectedVersionRef.current === undefined) {
          const preferred = active[0];
          if (preferred) {
            selectedVersionRef.current = preferred.version;
            setSelectedVersion(preferred.version);
            onChangeRef.current(`${docId}:v${preferred.version}`);
          }
        }
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          resetVersions();
          setResetSignal((tick) => tick + 1);
          onChangeRef.current("");
          onAccessChangeRef.current(failure);
          return;
        }
        setVersionsError({
          message: before === null
            ? "Could not load versions for this document."
            : "Could not load older versions for this document.",
          documentId: docId,
          before,
        });
      },
    ).finally(() => {
      if (!controller.signal.aborted) {
        setLoadingVersions(false);
      }
    });
  }

  function handleSelectDoc(doc: EvidenceDocument | null) {
    versionsAbort.current?.abort();
    setSelectedDoc(doc);
    setVersions(undefined);
    setOlderVersions(null);
    selectedVersionRef.current = undefined;
    setSelectedVersion(undefined);
    setLoadingVersions(false);
    setVersionsError(null);
    onChangeRef.current("");
    if (doc) {
      fetchVersions(doc.id, null);
    }
  }

  useEffect(() => {
    onWaitingChangeRef.current?.(Boolean(selectedDoc) && loadingVersions && selectedVersion === undefined);
  }, [loadingVersions, selectedDoc, selectedVersion]);

  useEffect(() => () => {
    versionsAbort.current?.abort();
    onWaitingChangeRef.current?.(false);
  }, []);

  return (
    <DsrSinglePagedTargetPicker
      access={access}
      open={open}
      canBrowse={canBrowse}
      value={value}
      onChange={onChange}
      status={status}
      isDisabled={isDisabled}
      onAccessChange={onAccessChange}
      getKey={documentKey}
      toPickerRecord={toDocumentPickerRecord}
      canSelectItem={canSelectDocument}
      trayLabel={(doc) => (
        selectedVersion !== undefined ? `${doc.title} (Version ${selectedVersion})` : doc.title
      )}
      fetchPage={fetchDocumentPage}
      onSelectItem={handleSelectDoc}
      onReset={resetVersions}
      resetSignal={resetSignal}
      label="Documents"
      noun="uploaded documents"
      columns={{ record: "Document", result: "Classification", date: "Uploaded" }}
      searchLabel="Search uploaded documents"
      searchDescription="Search by document title. Press Enter to search."
      emptyText="No uploaded documents in this workspace."
      noMatchText="No uploaded documents match this search."
      loadErrorMessage="Could not load uploaded documents."
      deniedTitle="Uploaded documents cannot be browsed"
      deniedDescription="Ask an administrator of this workspace for document access, or enter the record ID manually."
      manualDescription="Format: <documentId>:v<version>, for example 12:v1."
      manualPlaceholder="12:v1"
    >
      {selectedDoc && (
        <ContentStack>
          {versionsError && (
            <PageFailure
              kind="load"
              announcement="status"
              title={versionsError.message}
              action={(
                <Button
                  label="Retry"
                  variant="secondary"
                  isLoading={loadingVersions}
                  isDisabled={isDisabled}
                  onClick={() => fetchVersions(versionsError.documentId, versionsError.before)}
                />
              )}
            />
          )}
          {versions !== undefined && versions.length === 0 && !versionsError && (
            <Text color="secondary">
              {olderVersions
                ? "All loaded versions of this document have already been removed. Load older versions to check earlier uploads."
                : "All versions of this document have already been removed."}
            </Text>
          )}
          {(versions !== undefined || !versionsError) && (
            <DocumentVersionField
              versions={versions}
              value={selectedVersion}
              onChange={(nextVersion) => {
                selectedVersionRef.current = nextVersion;
                setSelectedVersion(nextVersion);
                onChangeRef.current(`${selectedDoc.id}:v${nextVersion}`);
              }}
              hasDocument
              isLoading={loadingVersions}
              isDisabled={isDisabled}
              onLoadOlder={olderVersions ? () => fetchVersions(selectedDoc.id, olderVersions) : undefined}
            />
          )}
        </ContentStack>
      )}
    </DsrSinglePagedTargetPicker>
  );
}

/**
 * Searchable evidence-record selector for DSR erasure (`uploaded_documents`, `connector_receipts`,
 * `activity_log`, and `people_records`). Capability-gated per evidence class with workspace-scope
 * checks and manual record ID fallback when browsing is unavailable or denied.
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
          access={access}
          open={open}
          value={value}
          onChange={onChange}
          onWaitingChange={onWaitingChange}
          status={status}
          isDisabled={isDisabled}
          onAccessChange={onAccessChange}
        />
      );
    case "connector_receipts": {
      const evidenceRequires = viewRequirements.evidence?.requires;
      const canBrowse = evidenceRequires !== undefined && meets(access, evidenceRequires);
      return (
        <DsrSinglePagedTargetPicker
          key="connector_receipts"
          access={access}
          open={open}
          canBrowse={canBrowse}
          value={value}
          onChange={onChange}
          status={status}
          isDisabled={isDisabled}
          onAccessChange={onAccessChange}
          getKey={checkKey}
          toPickerRecord={toCheckPickerRecord}
          trayLabel={checkTrayLabel}
          fetchPage={fetchCheckPage}
          label="Connector receipts"
          noun="connector receipts"
          columns={{ record: "Check", result: "Result", date: "Checked" }}
          searchLabel="Search connector receipts"
          searchDescription="Search by check name or repository. Press Enter to search."
          emptyText="No connector receipts in this workspace."
          noMatchText="No connector receipts match this search."
          loadErrorMessage="Could not load connector receipts."
          deniedTitle="Connector receipts cannot be browsed"
          deniedDescription="Ask an administrator of this workspace for evidence access, or enter the record ID manually."
          manualDescription="Check identifier, for example github-branch-protection."
          manualPlaceholder="check-id"
        />
      );
    }
    case "activity_log": {
      const activityRequires = viewRequirements.activity?.requires;
      const canBrowse = activityRequires !== undefined && meets(access, activityRequires);
      return (
        <DsrSinglePagedTargetPicker
          key="activity_log"
          access={access}
          open={open}
          canBrowse={canBrowse}
          value={value}
          onChange={onChange}
          status={status}
          isDisabled={isDisabled}
          onAccessChange={onAccessChange}
          getKey={activityKey}
          toPickerRecord={toActivityPickerRecord}
          trayLabel={activityTrayLabel}
          fetchPage={fetchActivityPage}
          label="Activity log entries"
          noun="activity log entries"
          columns={{ record: "Activity event", result: "Actor", date: "Recorded" }}
          searchLabel="Search activity log"
          searchDescription="Search by action, person, or record name. Press Enter to search."
          emptyText="No activity log entries in this workspace."
          noMatchText="No activity log entries match this search."
          loadErrorMessage="Could not load activity log entries."
          deniedTitle="Activity log cannot be browsed"
          deniedDescription="Ask an administrator of this workspace for activity log access, or enter the record ID manually."
          manualDescription="Numeric activity event identifier."
          manualPlaceholder="event-id"
        />
      );
    }
  }
}
