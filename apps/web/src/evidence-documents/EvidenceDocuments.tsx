import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, FilterBar, Page, RegisterTable, TightStack } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { NotSetUp } from "../ui/NotSetUp";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { DocumentPeek } from "./DocumentPeek";
import { DocumentUploadDrawer, type UploadTarget } from "./DocumentUploadDrawer";
import { EvidenceSections } from "./EvidenceSections";
import { documentsSearch } from "./route";
import { classificationLabels, type Classification, type DocumentVersion, type EvidenceDocument } from "./transport";
import { useDocumentUploadRequests, useReportDocumentStorage, useReportDocumentUnavailable } from "./uploadRequests";
import { useEvidenceDocuments } from "./useEvidenceDocuments";

function DocumentTitleLink({ document, selectedId }: { document: EvidenceDocument; selectedId: string | null }) {
  return (
    <Link
      href={workspaceHref("evidence", { section: "documents", document: document.id })}
      aria-current={document.id === selectedId ? "true" : undefined}
    >
      {document.title}
    </Link>
  );
}

function DocumentVersionSubtitle({ version }: { version: DocumentVersion }) {
  const isTombstoned = version.tombstonedAt != null || version.fileName === "[deleted]";
  return (
    <Text type="supporting" color="secondary">
      Version {version.version} · {isTombstoned ? "Tombstoned" : <bdi>{version.fileName}</bdi>}
    </Text>
  );
}

function DocumentList({ documents, selectedId, recentlySavedRowId, onRecentlySavedEnd }: {
  documents: EvidenceDocument[];
  selectedId: string | null;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
}) {
  const narrowColumns: TableColumn<EvidenceDocument>[] = [
    {
      key: "title",
      header: "Document",
      renderCell: (document) => (
        <TightStack>
          <DocumentTitleLink document={document} selectedId={selectedId} />
          <DocumentVersionSubtitle version={document.currentVersion} />
          <Text type="supporting" color="secondary">
            <bdi>{personInSentence(document.owner ?? document.ownerMemberId)}</bdi> · {classificationLabels[document.classification]} ·{" "}
            <DateText value={document.currentVersion.uploadedAt} withTime />
          </Text>
        </TightStack>
      ),
    },
  ];

  const columns: TableColumn<EvidenceDocument>[] = [
    {
      key: "title",
      header: "Document",
      width: proportional(3),
      renderCell: (document) => (
        <TightStack>
          <DocumentTitleLink document={document} selectedId={selectedId} />
          <DocumentVersionSubtitle version={document.currentVersion} />
        </TightStack>
      ),
    },
    {
      key: "ownerMemberId",
      header: "Owner",
      width: proportional(2),
      renderCell: (document) => <MemberPerson person={document.owner} />,
    },
    {
      key: "classification",
      header: "Classification",
      width: proportional(2),
      renderCell: (document) => <Text>{classificationLabels[document.classification]}</Text>,
    },
    {
      key: "uploadedAt",
      header: "Last uploaded",
      width: proportional(2),
      renderCell: (document) => (
        <Text><DateText value={document.currentVersion.uploadedAt} withTime /></Text>
      ),
    },
  ];

  return (
    <RegisterTable
      kind="records"
      aria-label="Documents"
      data={documents}
      idKey="id"
      emptyState={false}
      columns={columns}
      narrowColumns={narrowColumns}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
    />
  );
}

export default function EvidenceDocuments({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useEvidenceDocuments({ access, search, onNavigateSearch, onAccessChange });
  const [target, setTarget] = useState<UploadTarget | null>(null);
  const savedRowScopeKey = JSON.stringify([vm.filters.search, vm.filters.classification]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  const toast = useActionToast();
  const list = vm.list;
  const storageSetUp = list.kind === "ready" ? list.value.limits !== null : null;
  const documentUnavailable = vm.detail.kind === "missing";
  useReportDocumentStorage(storageSetUp);
  useReportDocumentUnavailable(documentUnavailable);
  // The form may open while the list is still loading. Once the list says storage is not set up, or a
  // direct link named no available document, no form is open and none opens: the page says so instead.
  const openNew = useCallback(() => {
    if (storageSetUp !== false && !documentUnavailable) setTarget({ kind: "new" });
  }, [storageSetUp, documentUnavailable]);
  useDocumentUploadRequests(openNew);
  useEffect(() => {
    if (storageSetUp === false || documentUnavailable) setTarget(null);
  }, [storageSetUp, documentUnavailable]);

  const filtered = vm.filters.search.trim() !== "" || vm.filters.classification !== null;
  const peekOpen = vm.selectedId !== null && !documentUnavailable && target === null;
  const documents = list.kind === "ready" ? list.value.documents : [];
  const peekIndex = vm.selectedId ? documents.findIndex((item) => item.id === vm.selectedId) : -1;
  const previousId = peekIndex > 0 ? documents[peekIndex - 1]?.id : undefined;
  const nextId = peekIndex >= 0 && peekIndex < documents.length - 1 ? documents[peekIndex + 1]?.id : undefined;

  let body;
  if (documentUnavailable) {
    body = (
      <EmptyState
        title="Document unavailable"
        description="This document could not be found in the current workspace."
        headingLevel={2}
        actions={<Link href={hrefForViewSearch(documentsSearch)} hasUnderline>Back to documents</Link>}
      />
    );
  } else if (list.kind === "loading") {
    body = <PageSkeleton kind="register" label="Loading documents" rows={3} />;
  } else if (list.kind === "error") {
    body = (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load documents</Heading>}
        description="The documents could not be retrieved. Try again."
        endContent={<Button label="Retry" variant="secondary" onClick={vm.reload} />}
      />
    );
  } else if (list.value.total === 0 && !filtered) {
    body = storageSetUp === false ? null : (
      <EmptyState
        title="No documents yet"
        description="Upload a policy, report or other evidence file. It is stored privately with its SHA-256 hash and every later version."
        headingLevel={2}
      />
    );
  } else {
    const { value } = list;
    body = (
      <ContentStack>
        <FilterBar count={value.total === 1 ? "1 document" : `${value.total} documents`}>
          <TextInput
            label="Search documents"
            isLabelHidden
            placeholder="Search documents"
            startIcon="search"
            hasClear
            type="search"
            value={vm.filters.search}
            onChange={(next) => vm.setFilters((current) => ({ ...current, search: next }))}
          />
          <Selector
            label="Classification"
            isLabelHidden
            value={vm.filters.classification}
            hasClear
            placeholder="All classifications"
            onChange={(next) => vm.setFilters((current) => ({ ...current, classification: next as Classification | null }))}
            options={(Object.keys(classificationLabels) as Classification[]).map((key) => ({
              value: key,
              label: classificationLabels[key],
            }))}
          />
        </FilterBar>
        {value.documents.length === 0 ? (
          <EmptyState
            title="No documents match"
            description="Change or clear the search and filters to see more documents."
            headingLevel={2}
            isCompact
            actions={<Button label="Clear filters" variant="secondary" onClick={() => vm.setFilters({ search: "", classification: null })} />}
          />
        ) : (
          <DocumentList
            documents={value.documents}
            selectedId={vm.selectedId}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
          />
        )}
        {value.nextBefore !== null && (
          <Actions stretchBelow="narrow">
            <Button label="Load more" variant="secondary" isLoading={vm.loadingMore} onClick={() => void vm.loadMore()} />
          </Actions>
        )}
      </ContentStack>
    );
  }

  const notice = !documentUnavailable && list.kind === "ready" && list.stale ? (
    <Banner
      status="warning"
      role="status"
      title={<Heading level={2}>Documents could not be refreshed</Heading>}
      description={<>Showing results loaded at <DateText value={list.loadedAt} withTime />.</>}
      endContent={<Button label="Retry" variant="secondary" onClick={vm.reload} />}
    />
  ) : undefined;

  const overlays = (
    <>
      <DocumentPeek
        access={access}
        limits={list.kind === "ready" ? list.value.limits : null}
        detail={vm.detail}
        isOpen={peekOpen}
        focusKey={vm.selectedId}
        isStorageSetUp={storageSetUp !== false}
        isRetrying={vm.retryingDetail}
        isLoadingMoreVersions={vm.loadingMoreVersions}
        onClose={() => vm.select(null)}
        onPrevious={previousId ? () => vm.select(previousId, { replace: true }) : undefined}
        onNext={nextId ? () => vm.select(nextId, { replace: true }) : undefined}
        hasNavigation={peekIndex >= 0 && documents.length > 1}
        onRetry={vm.retryDetail}
        onLoadMoreVersions={() => void vm.loadMoreVersions()}
        onNewVersion={(documentId, title) => setTarget({ kind: "version", documentId, title })}
        onAccessChange={onAccessChange}
      />
      <DocumentUploadDrawer
        access={access}
        limits={list.kind === "ready" ? list.value.limits : null}
        target={target}
        onClose={() => setTarget(null)}
        onUploaded={(documentId, message) => {
          setTarget(null);
          markSaved(documentId);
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
    </>
  );

  return (
    <Page
      type="register"
      tabs={<EvidenceSections current="documents" hasDivider={false} />}
      notice={notice}
      overlays={overlays}
    >
      {!documentUnavailable && storageSetUp === false && (
        <NotSetUp
          capability="Document storage"
          consequence="Files cannot be uploaded or downloaded until private storage is set up."
          access={access}
          headingLevel={2}
        />
      )}
      {body}
    </Page>
  );
}
