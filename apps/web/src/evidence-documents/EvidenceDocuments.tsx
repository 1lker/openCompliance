import { BackLink } from "../ui/layout/BackLink";
import { evidenceText, evidenceCount } from "../evidence/messages";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { personInSentence } from "../program-scope/ScopeRecords";
import { hrefForViewSearch } from "../routes/paths";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { usePeekColumnReserved } from "../ui/overlay/peekReserve";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack,
  EmptyState,
  FilterBar,
  InlineFacts,
  InlineRow,
  TightStack,
  Page,
  PageFailure,
  RecordPages,
  Region,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { PersonCell } from "../ui/layout/RowFacts";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { ServerCapabilityNotSetUp } from "../server-setup/ServerCapabilityNotSetUp";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { formatCount } from "../ui/format";
import { RequiredDocuments, useRequiredDocuments } from "./RequiredDocuments";
import { DocumentPeek } from "./DocumentPeek";
import { DocumentUploadDrawer, type UploadTarget } from "./DocumentUploadDrawer";
import { EvidenceSections } from "./EvidenceSections";
import { classificationLabels, type Classification, type DocumentVersion, type EvidenceDocument } from "./transport";
import { useDocumentUploadRequests, useReportDocumentStorage, useReportDocumentUnavailable } from "./uploadRequests";
import { documentsListSearch, useEvidenceDocuments } from "./useEvidenceDocuments";
import { PageUnavailable } from "../routes/ViewUnavailable";

function DocumentTitleLink({
  document,
  selectedId,
  searchQuery,
  classification,
  page,
}: {
  document: EvidenceDocument;
  selectedId: string | null;
  searchQuery: string;
  classification: Classification | null;
  page: number;
}) {
  return (
    <Link
      href={hrefForViewSearch(documentsListSearch(searchQuery, document.id, page, classification))}
      color="inherit"
      aria-current={document.id === selectedId ? "true" : undefined}
    >
      {document.title}
    </Link>
  );
}

/** The current version's file, or "Tombstoned" once retention deleted its bytes; the peek lists every version. */
function currentFile(version: DocumentVersion) {
  const isTombstoned = version.tombstonedAt != null || version.fileName === "[deleted]";
  return isTombstoned ? evidenceText("evidence.tombstoned") : <bdi key="file">{version.fileName}</bdi>;
}

function DocumentList({ documents, selectedId, searchQuery, classification, page, pagination, recentlySavedRowId, onRecentlySavedEnd }: {
  documents: EvidenceDocument[];
  selectedId: string | null;
  searchQuery: string;
  classification: Classification | null;
  page: number;
  pagination: ReactNode;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  // One column of two-line rows at every width (list-row spec): the title over owner, classification and the current
  // file, with the last upload's date at the end of that line. The peek keeps the version number and the upload time.
  const columns: TableColumn<EvidenceDocument>[] = [
    {
      key: "title",
      header: t("evidence.document"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (document) => (
        <RowSummary wrapFacts
          statusSize="none"
          title={(
            <DocumentTitleLink document={document} selectedId={selectedId} searchQuery={searchQuery} classification={classification}
              page={page} />
          )}
          meta={(
            <InlineFacts
              items={[
                <bdi key="owner">{personInSentence(document.owner ?? document.ownerMemberId)}</bdi>,
                classificationLabels[document.classification],
                currentFile(document.currentVersion),
              ]}
            />
          )}
          date={<DateText value={document.currentVersion.uploadedAt} />}
          columns={[
            { key: "owner", size: "person", content: <PersonCell person={document.owner ?? document.ownerMemberId} label={personInSentence(document.owner ?? document.ownerMemberId)} /> },
            { key: "classification", size: "short", content: classificationLabels[document.classification] },
            { key: "file", size: "detail", content: currentFile(document.currentVersion) },
            { key: "uploaded", size: "person", content: <DateText value={document.currentVersion.uploadedAt} /> },
          ]}
        />
      ),
    },
  ];

  const factHeaders = [
    { key: "owner", label: t("evidence.owner") },
    { key: "classification", label: t("evidence.classification") },
    { key: "file", label: t("evidence.file") },
    { key: "uploaded", label: t("evidence.uploadedColumn") },
  ];

  return (
    <RegisterTable
      kind="records"
      factHeaders={factHeaders}
      aria-label={t("evidence.documents")}
      data={documents}
      idKey="id"
      emptyState={false}
      columns={columns}
      isOneColumnList
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
      pagination={pagination}
    />
  );
}

export default function EvidenceDocuments({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const vm = useEvidenceDocuments({ access, search, onNavigateSearch, onAccessChange });
  const [target, setTarget] = useState<UploadTarget | null>(null);
  const savedRowScopeKey = JSON.stringify([vm.filters.search, vm.filters.classification]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  const toast = useActionToast();
  const list = vm.list;
  const required = useRequiredDocuments(access, vm.filters.search, onAccessChange);
  const [view, setView] = useState<"files" | "required" | null>(null);
  const outstanding = required.counts && required.counts.missing + required.counts.dueOrStale;
  const storageSetUp = list.kind === "ready" ? list.value.limits !== null : null;
  const documentUnavailable = vm.detail.kind === "missing";
  const listDenied = list.kind === "denied";
  const uploadUnavailable = documentUnavailable || listDenied;
  useReportDocumentStorage(storageSetUp, list.kind === "ready" && !!list.value.limits?.contentTypes.includes("text/plain"));
  useReportDocumentUnavailable(uploadUnavailable);
  // The form may open while the list is still loading. Once the list says storage is not set up,
  // access to Documents is denied, or a direct link named no available document, no form is open
  // and none opens: the page says so instead.
  const openNew = useCallback(() => {
    if (storageSetUp !== false && !uploadUnavailable) setTarget({ kind: "new" });
  }, [storageSetUp, uploadUnavailable]);
  useDocumentUploadRequests(openNew);
  useEffect(() => {
    if (storageSetUp === false || uploadUnavailable) setTarget(null);
  }, [storageSetUp, uploadUnavailable]);

  const filtered = vm.filters.search.trim() !== "" || vm.filters.classification !== null;
  const noFiles = list.kind === "ready" && list.value.total === 0 && !filtered;
  const showRequired = view === "required" || (view === null && noFiles && !vm.selectedId
    && Boolean(required.records.page?.items.length));
  const peekOpen = vm.selectedId !== null && !uploadUnavailable && target === null;
  const documents = list.kind === "ready" ? list.value.documents : [];
  const peekIndex = vm.selectedId ? documents.findIndex((item) => item.id === vm.selectedId) : -1;
  const previousId = peekIndex > 0 ? documents[peekIndex - 1]?.id : undefined;
  const nextId = peekIndex >= 0 && peekIndex < documents.length - 1 ? documents[peekIndex + 1]?.id : undefined;

  const firstUse = noFiles && storageSetUp ? (
    <EmptyState headingLevel={showRequired ? 3 : 2} variant="first-use" hint={t("evidence.uploadAPolicyReportOrOtherEvidence")}>
      {t("evidence.noDocumentsYet")}
    </EmptyState>
  ) : null;
  let body;
  if (documentUnavailable) {
    body = (
      <AstryxEmptyState
        title={t("evidence.documentUnavailable")}
        description={t("evidence.thisDocumentCouldNotBeFoundIn")}
        headingLevel={2}
        actions={(
          <BackLink
            href={hrefForViewSearch(documentsListSearch(vm.filters.search, null, 1, vm.filters.classification))}
            label={t("evidence.backToDocuments")}
          />
        )}
      />
    );
  } else if (list.kind === "loading") {
    body = <PageSkeleton kind="register" label={t("evidence.loadingDocuments")} rows={3} />;
  } else if (list.kind === "denied") {
    body = (
      <PageUnavailable reason="role" />
    );
  } else if (list.kind === "error") {
    body = (
      <PageFailure
        kind="load"
        headingLevel={2}
        title={t("evidence.couldNotLoadDocuments")}
        description={t("evidence.theDocumentsCouldNotBeRetrievedTry")}
        onRetry={vm.reload}
      />
    );
  } else if (showRequired) {
    body = (
      <ContentStack>
        <RequiredDocuments access={access} data={required}
          onUpload={storageSetUp ? (item) => setTarget({ kind: "new", item }) : undefined}
          empty={(
            <EmptyState headingLevel={2} variant="no-results" placement="region"
              action={vm.filters.search ? <Button label={t("evidence.clearFilters")} variant="secondary" onClick={vm.clearFilters} /> : undefined}>
              {t("evidence.noDocumentsMatch")}
            </EmptyState>
          )} />
        {firstUse && <Region title={t("evidence.uploadedDocuments")}>{firstUse}</Region>}
      </ContentStack>
    );
  } else if (noFiles) {
    body = firstUse;
  } else {
    const { value } = list;
    body = (
      <ContentStack>
        {value.documents.length === 0 ? (
          <EmptyState
            headingLevel={2}
            variant="no-results"
            placement="region"
            action={<Button label={t("evidence.clearFilters")} variant="secondary" onClick={vm.clearFilters} />}
          >
            {t("evidence.noDocumentsMatch")}
          </EmptyState>
        ) : (
          <DocumentList
            documents={value.documents}
            selectedId={vm.selectedId}
            searchQuery={vm.filters.search}
            classification={vm.filters.classification}
            page={vm.pageNumber}
            pagination={(
              <RecordPages label={t("evidence.documentPages")} page={vm.pageNumber} hasMore={vm.hasNextPage}
                pageSize={REGISTER_PAGE_SIZE} itemCount={value.documents.length}
                isDisabled={vm.pagingBusy} onChange={vm.goToPage}
                failure={vm.pageFailed
                  ? { title: t("evidence.couldNotLoadThisPageOfDocuments"), onRetry: vm.retryPage, isRetrying: vm.pagingBusy }
                  : undefined} />
            )}
            recentlySavedRowId={recentlySavedRowId}
            onRecentlySavedEnd={clearSaved}
          />
        )}
      </ContentStack>
    );
  }

  const narrow = useIsNarrow();
  const viewSwitch = !documentUnavailable && list.kind === "ready" ? (
    <SegmentedControl layout={narrow ? "fill" : "hug"} label={t("evidence.documents")} value={showRequired ? "required" : "files"}
      onChange={(next) => setView(next === "required" ? "required" : "files")}>
      <SegmentedControlItem value="files" label={t("evidence.filesCount", { countText: formatCount(list.value.total) })} />
      <SegmentedControlItem value="required" label={outstanding === undefined ? t("evidence.required")
        : t("evidence.requiredCount", { countText: formatCount(outstanding) })} />
    </SegmentedControl>
  ) : null;

  const reserved = usePeekColumnReserved();
  const separateSwitch = narrow || peekOpen || reserved;
  const filterBar = !documentUnavailable && list.kind === "ready" ? (
    <FilterBar foldOnNarrow label={t("evidence.filterDocuments")}
      count={!showRequired && (list.value.total > 0 || filtered) ? evidenceCount("documents", list.value.total) : undefined}
    >
      {!separateSwitch && viewSwitch}
      <TextInput
        label={t("evidence.searchDocuments")}
        isLabelHidden
        placeholder={t("evidence.searchDocuments")}
        startIcon="search"
        hasClear
        type="search"
        value={vm.searchDraft}
        onChange={(value) => {
          setView(showRequired ? "required" : "files");
          vm.setSearchInput(value);
        }}
        onKeyDown={vm.onSearchKeyDown}
      />
      {!showRequired && <Selector
        label={t("evidence.classification")}
        isLabelHidden
        value={vm.filters.classification}
        hasClear
        placeholder={t("evidence.allClassifications")}
        onChange={(next) => vm.setClassification(next as Classification | null)}
        options={(Object.keys(classificationLabels) as Classification[]).map((key) => ({
          value: key,
          label: classificationLabels[key],
        }))}
      />}
    </FilterBar>
  ) : null;

  // Give search and classification their usual space on phones and beside the open peek.
  const sections = <EvidenceSections current="documents" end={filterBar} />;
  const tabs = separateSwitch && viewSwitch ? (
    <TightStack>
      {sections}
      {narrow ? viewSwitch : <InlineRow>{viewSwitch}</InlineRow>}
    </TightStack>
  ) : sections;

  const notice = !documentUnavailable && list.kind === "ready" && list.stale ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      title={t("evidence.documentsCouldNotBeRefreshed")}
      loadedAt={list.loadedAt || undefined}
      onRetry={vm.reload}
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
        onClose={(storedDocumentId) => {
          const created = target?.kind === "new";
          setTarget(null);
          if (storedDocumentId) {
            markSaved(storedDocumentId);
            vm.reload();
            vm.select(storedDocumentId, created ? { page: 1 } : undefined);
          }
        }}
        onUploaded={(documentId, message) => {
          // A new document is the newest, so it lives on the first page; a new version leaves its document in place.
          const created = target?.kind === "new";
          setTarget(null);
          markSaved(documentId);
          if (message) toast.done(message);
          vm.reload();
          vm.select(documentId, created ? { page: 1 } : undefined);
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
      tabs={tabs}
      notice={notice}
      overlays={overlays}
    >
      {!documentUnavailable && storageSetUp === false && (
        <ServerCapabilityNotSetUp
          capability="document-storage"
          consequence={t("evidence.filesCannotBeUploadedOrDownloadedUntil")}
          access={access}
          headingLevel={2}
          showSteps
        />
      )}
      {body}
    </Page>
  );
}
