import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import { Identifier } from "../ui/Identifier";
import { DocumentUploadDrawer, type UploadTarget } from "./DocumentUploadDrawer";
import { EvidenceSections } from "./EvidenceSections";
import { ThroughApiToken } from "./ThroughApiToken";
import {
  classificationLabels,
  downloadHref,
  formatBytes,
  type Classification,
  type DocumentDetail,
  type EvidenceDocument,
} from "./transport";
import { useDocumentUploadRequests, useReportDocumentStorage } from "./uploadRequests";
import { useEvidenceDocuments, type DetailState } from "./useEvidenceDocuments";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import "./evidence-documents.css";
import { useActionToast } from "../ui/feedback";
import { NotSetUp } from "../ui/NotSetUp";
import { workspaceHref } from "../routes/paths";
import { useRecordTitle } from "../ui/documentTitle";

function ClassificationText({ value }: { value: Classification }) {
  return (
    <HStack gap={1} vAlign="center" wrap="nowrap">
      <Icon icon="eyeSlash" size="sm" color="secondary" />
      <Text>{classificationLabels[value]}</Text>
    </HStack>
  );
}

function DocumentsSkeleton() {
  return (
    <VStack gap={3} role="status" aria-busy="true" aria-label="Loading documents">
      {[0, 1, 2].map((row) => <Skeleton key={row} height={44} />)}
    </VStack>
  );
}

/** Next to an open document the list keeps only the title and classification; the detail shows the rest. */
function DocumentList({ documents, selectedId, onSelect }: {
  documents: EvidenceDocument[];
  selectedId: string | null;
  onSelect: (id: string) => void;
}) {
  const columns: TableColumn<EvidenceDocument>[] = [
    {
      key: "title",
      header: "Document",
      width: proportional(1, { minWidth: 160 }),
      renderCell: (document) => (
        <VStack gap={0}>
          <Link
            href={workspaceHref("evidence", { section: "documents", document: document.id })}
            aria-current={document.id === selectedId ? "true" : undefined}
            onClick={(event) => {
              event.preventDefault();
              event.stopPropagation();
              onSelect(document.id);
            }}
          >
            {document.title}
          </Link>
          <Text type="supporting" color="secondary">
            Version {document.currentVersion.version} · {document.currentVersion.fileName}
          </Text>
        </VStack>
      ),
    },
    {
      key: "ownerMemberId",
      header: "Owner",
      width: pixel(128),
      renderCell: (document) => <MemberPerson person={document.owner} />,
    },
    {
      key: "classification",
      header: "Classification",
      width: pixel(140),
      renderCell: (document) => <ClassificationText value={document.classification} />,
    },
    {
      key: "uploadedAt",
      header: "Last uploaded",
      width: pixel(180),
      renderCell: (document) => <Text><CheckTimestamp value={document.currentVersion.uploadedAt} /></Text>,
    },
  ];
  return (
    <Table
      aria-label="Documents"
      data={documents}
      idKey="id"
      density="compact"
      emptyState={false}
      columns={selectedId === null ? columns : columns.filter((column) => column.key === "title" || column.key === "classification")}
    />
  );
}

function VersionTable({ detail, isStorageSetUp }: { detail: DocumentDetail; isStorageSetUp: boolean }) {
  return (
    <Table
      aria-label="Versions"
      data={detail.versions}
      idKey={(version) => version.version}
      density="compact"
      emptyState={false}
      columns={[
        {
          key: "version",
          header: "Version",
          width: proportional(1, { minWidth: 180 }),
          renderCell: (version) => (
            <VStack gap={1}>
              <Text weight="semibold">Version {version.version}</Text>
              <Text><bdi>{version.fileName}</bdi> · {formatBytes(version.sizeBytes)}</Text>
              <Text type="supporting" color="secondary">
                Uploaded by <bdi>{personInSentence(version.uploadedBy ?? version.uploadedByMemberId)}</bdi><ThroughApiToken name={version.uploadedThrough} />, <CheckTimestamp value={version.uploadedAt} />
              </Text>
              <Identifier value={version.digest} label="SHA-256 hash" />
            </VStack>
          ),
        },
        {
          key: "download",
          header: "File",
          width: pixel(104),
          renderCell: (version) => isStorageSetUp ? (
            <Link
              href={downloadHref(detail.document.id, version.version)}
              download
              aria-label={`Download version ${version.version}`}
              onClick={(event) => event.stopPropagation()}
            >
              Download
            </Link>
          ) : <Text color="secondary">Not available</Text>,
        },
      ]}
    />
  );
}

function DocumentDetailPanel({ detail, isStorageSetUp, isLoadingMoreVersions, onBack, onRetry, onLoadMoreVersions, onNewVersion }: {
  detail: DetailState;
  /** False while private storage is not set up: no version can be added or downloaded. */
  isStorageSetUp: boolean;
  isLoadingMoreVersions: boolean;
  onBack: () => void;
  onRetry: () => void;
  onLoadMoreVersions: () => void;
  onNewVersion: (documentId: string, title: string) => void;
}) {
  useRecordTitle(detail.kind === "ready" ? detail.value.document.title : undefined);
  if (detail.kind === "none") return null;
  if (detail.kind === "loading") return <DocumentsSkeleton />;
  if (detail.kind === "missing") {
    return (
      <EmptyState
        title="Document unavailable"
        description="This document could not be found in the current workspace."
        headingLevel={2}
        actions={<Button label="Back to documents" variant="secondary" onClick={onBack} />}
      />
    );
  }
  if (detail.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title="Could not load this document"
        description="Try again."
        endContent={<Button label="Retry" onClick={onRetry} />}
      />
    );
  }
  const { document } = detail.value;
  return (
    <VStack as="section" gap={4} aria-labelledby="document-detail-heading" className="documents-detail">
      <Button label="Back to documents" variant="ghost" size="sm" className="documents-back" onClick={onBack} />
      <HStack gap={3} justify="between" vAlign="start" wrap="wrap">
        <VStack gap={2}>
          <Heading level={2} id="document-detail-heading" tabIndex={-1}>{document.title}</Heading>
          <HStack gap={4} wrap="wrap" vAlign="center">
            <ClassificationText value={document.classification} />
            <Text color="secondary">Owner <bdi>{personInSentence(document.owner ?? document.ownerMemberId)}</bdi></Text>
            <Text color="secondary">
              {document.versionCount === 1 ? "1 version" : `${document.versionCount} versions`}
            </Text>
          </HStack>
        </VStack>
        {isStorageSetUp && (
          <Button label="Upload new version" variant="secondary" onClick={() => onNewVersion(document.id, document.title)} />
        )}
      </HStack>
      <VersionTable detail={detail.value} isStorageSetUp={isStorageSetUp} />
      {detail.value.nextBefore !== null && (
        <Button label="Show more" variant="secondary" isLoading={isLoadingMoreVersions} onClick={onLoadMoreVersions} />
      )}
    </VStack>
  );
}

export default function EvidenceDocuments({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useEvidenceDocuments({ access, search, onNavigateSearch, onAccessChange });
  const [target, setTarget] = useState<UploadTarget | null>(null);
  const toast = useActionToast();
  const list = vm.list;
  const storageSetUp = list.kind === "ready" ? list.value.limits !== null : null;
  useReportDocumentStorage(storageSetUp);
  // The form may open while the list is still loading. Once the list says storage is not set up, no form
  // is open and none opens: the page says so instead.
  const openNew = useCallback(() => {
    if (storageSetUp !== false) setTarget({ kind: "new" });
  }, [storageSetUp]);
  useDocumentUploadRequests(openNew);
  useEffect(() => {
    if (storageSetUp === false) setTarget(null);
  }, [storageSetUp]);

  const filtered = vm.filters.search.trim() !== "" || vm.filters.classification !== null;
  const stale = (list.kind === "ready" && list.stale) || (vm.detail.kind === "ready" && vm.detail.stale);

  const detailPanel = (
    <DocumentDetailPanel
      detail={vm.detail}
      isStorageSetUp={storageSetUp !== false}
      isLoadingMoreVersions={vm.loadingMoreVersions}
      onBack={() => vm.select(null)}
      onRetry={vm.reloadDetail}
      onLoadMoreVersions={() => void vm.loadMoreVersions()}
      onNewVersion={(documentId, title) => setTarget({ kind: "version", documentId, title })}
    />
  );
  let body;
  if (list.kind === "loading") {
    body = <DocumentsSkeleton />;
  } else if (list.kind === "error") {
    body = (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load documents</Heading>}
        description="The documents could not be retrieved. Try again."
        endContent={<Button label="Retry" onClick={vm.reload} />}
      />
    );
  } else if (list.value.total === 0 && !filtered) {
    // A document link says what became of the document it names, even when the workspace has none.
    body = vm.selectedId !== null ? detailPanel : storageSetUp === false ? null : (
      <EmptyState
        title="No documents yet"
        description="Upload a policy, report or other evidence file. It is stored privately with its SHA-256 hash and every later version."
        headingLevel={2}
      />
    );
  } else {
    const { value } = list;
    body = (
      <div className={`documents-layout${vm.selectedId !== null ? " has-selection" : ""}`}>
        <VStack gap={3} className="documents-list">
          <HStack gap={3} wrap="wrap" vAlign="end" className="documents-filters">
            <TextInput
              label="Search documents"
              type="search"
              value={vm.filters.search}
              onChange={(next) => vm.setFilters((current) => ({ ...current, search: next }))}
            />
            <Selector
              label="Classification"
              value={vm.filters.classification}
              hasClear
              placeholder="All classifications"
              onChange={(next) => vm.setFilters((current) => ({ ...current, classification: next as Classification | null }))}
              options={(Object.keys(classificationLabels) as Classification[]).map((key) => ({
                value: key,
                label: classificationLabels[key],
              }))}
            />
          </HStack>
          <Text type="supporting" color="secondary" role="status">
            {value.total === 1 ? "1 document" : `${value.total} documents`}
          </Text>
          {value.documents.length === 0 ? (
            <EmptyState
              title="No documents match"
              headingLevel={2}
              isCompact
              actions={<Button label="Clear filters" variant="secondary" onClick={() => vm.setFilters({ search: "", classification: null })} />}
            />
          ) : (
            <DocumentList documents={value.documents} selectedId={vm.selectedId} onSelect={vm.select} />
          )}
          {value.nextBefore !== null && (
            <Button label="Load more" variant="secondary" isLoading={vm.loadingMore} onClick={() => void vm.loadMore()} />
          )}
        </VStack>
        {detailPanel}
      </div>
    );
  }

  return (
    <VStack gap={5}>
      <EvidenceSections current="documents" />
      {stale && list.kind === "ready" && (
        <Banner
          status="warning"
          role="status"
          title="Documents could not be refreshed"
          description={<>Showing results loaded at <CheckTimestamp value={list.loadedAt} />.</>}
          endContent={<Button label="Retry" onClick={vm.reload} />}
        />
      )}
      {storageSetUp === false && (
        <NotSetUp
          capability="Document storage"
          consequence="Files cannot be uploaded or downloaded until private storage is set up."
          access={access}
          headingLevel={2}
        />
      )}
      {body}
      <DocumentUploadDrawer
        access={access}
        limits={list.kind === "ready" ? list.value.limits : null}
        target={target}
        onClose={() => setTarget(null)}
        onUploaded={(documentId, message) => {
          setTarget(null);
          toast.done(message);
          vm.reload();
          vm.select(documentId);
        }}
        onStorageUnavailable={() => {
          setTarget(null);
          vm.reload();
        }}
        onAccessChange={onAccessChange}
      />
    </VStack>
  );
}
