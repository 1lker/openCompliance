import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { useCallback, useEffect, useMemo, useState, type HTMLAttributes } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { personInSentence } from "../program-scope/ScopeRecords";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderDescription } from "../ui/PageHeader";
import { DocumentPeek } from "./DocumentPeek";
import { DocumentUploadDrawer, type UploadTarget } from "./DocumentUploadDrawer";
import { EvidenceSections } from "./EvidenceSections";
import { documentsSearch } from "./route";
import { classificationLabels, type Classification, type EvidenceDocument } from "./transport";
import { useDocumentUploadRequests, useReportDocumentStorage, useReportDocumentUnavailable } from "./uploadRequests";
import { useEvidenceDocuments } from "./useEvidenceDocuments";

/** Below 640 px a register row stacks its columns into one cell (DESIGN.md 4.3 & 4.8). */
const NARROW_QUERY = "(width < 40rem)";

const DOCUMENTS_DESCRIPTION = "Documents your team stored or referenced as evidence.";

type SelectedRowHtmlProps = HTMLAttributes<HTMLTableRowElement> & { "data-selected"?: "selected" };

function DocumentsSkeleton() {
  return (
    <VStack gap={3} role="status" aria-busy="true" aria-label="Loading documents">
      {[0, 1, 2].map((row) => <Skeleton key={row} width="100%" height="var(--spacing-11)" />)}
    </VStack>
  );
}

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

function DocumentList({ documents, selectedId, narrow }: {
  documents: EvidenceDocument[];
  selectedId: string | null;
  narrow: boolean;
}) {
  const plugins = useMemo<Record<string, TablePlugin<EvidenceDocument>>>(() => ({
    current: {
      rowModel: "flat",
      transformBodyRow: (props, document) => {
        if (document.id !== selectedId) return props;
        const htmlProps: SelectedRowHtmlProps = { ...props.htmlProps, "data-selected": "selected" };
        return { ...props, htmlProps };
      },
    },
  }), [selectedId]);

  const columns: TableColumn<EvidenceDocument>[] = narrow
    ? [
      {
        key: "title",
        header: "Document",
        renderCell: (document) => (
          <VStack gap={0.5}>
            <DocumentTitleLink document={document} selectedId={selectedId} />
            <Text type="supporting" color="secondary">
              Version {document.currentVersion.version} · <bdi>{document.currentVersion.fileName}</bdi>
            </Text>
            <Text type="supporting" color="secondary">
              <bdi>{personInSentence(document.owner ?? document.ownerMemberId)}</bdi> · {classificationLabels[document.classification]} ·{" "}
              <DateText value={document.currentVersion.uploadedAt} withTime />
            </Text>
          </VStack>
        ),
      },
    ]
    : [
      {
        key: "title",
        header: "Document",
        width: proportional(3),
        renderCell: (document) => (
          <VStack gap={0.5}>
            <DocumentTitleLink document={document} selectedId={selectedId} />
            <Text type="supporting" color="secondary">
              Version {document.currentVersion.version} · <bdi>{document.currentVersion.fileName}</bdi>
            </Text>
          </VStack>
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
          <Text className="oc-whole-times"><DateText value={document.currentVersion.uploadedAt} withTime /></Text>
        ),
      },
    ];

  return (
    <Table
      aria-label="Documents"
      data={documents}
      idKey="id"
      density="compact"
      dividers="rows"
      hasHover
      verticalAlign="middle"
      emptyState={false}
      columns={columns}
      plugins={plugins}
    />
  );
}

export default function EvidenceDocuments({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const vm = useEvidenceDocuments({ access, search, onNavigateSearch, onAccessChange });
  const narrow = useMediaQuery(NARROW_QUERY);
  const [target, setTarget] = useState<UploadTarget | null>(null);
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
  const stale = !documentUnavailable
    && ((list.kind === "ready" && list.stale) || (vm.detail.kind === "ready" && vm.detail.stale));
  const peekOpen = vm.selectedId !== null && !documentUnavailable && target === null;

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
    body = <DocumentsSkeleton />;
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
      <VStack gap={3}>
        <HStack gap={3} wrap="wrap" vAlign="center" justify="between">
          <HStack gap={2} wrap="wrap" vAlign="center" width={narrow ? "100%" : undefined}>
            <TextInput
              label="Search documents"
              isLabelHidden
              placeholder="Search documents"
              startIcon="search"
              hasClear
              type="search"
              width={narrow ? "100%" : undefined}
              value={vm.filters.search}
              onChange={(next) => vm.setFilters((current) => ({ ...current, search: next }))}
            />
            <Selector
              label="Classification"
              isLabelHidden
              value={vm.filters.classification}
              hasClear
              placeholder="All classifications"
              width={narrow ? "100%" : undefined}
              onChange={(next) => vm.setFilters((current) => ({ ...current, classification: next as Classification | null }))}
              options={(Object.keys(classificationLabels) as Classification[]).map((key) => ({
                value: key,
                label: classificationLabels[key],
              }))}
            />
          </HStack>
          <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
            {value.total === 1 ? "1 document" : `${value.total} documents`}
          </Text>
        </HStack>
        {value.documents.length === 0 ? (
          <EmptyState
            title="No documents match"
            headingLevel={2}
            isCompact
            actions={<Button label="Clear filters" variant="secondary" onClick={() => vm.setFilters({ search: "", classification: null })} />}
          />
        ) : (
          <DocumentList documents={value.documents} selectedId={vm.selectedId} narrow={narrow} />
        )}
        {value.nextBefore !== null && (
          narrow ? (
            <Button label="Load more" variant="secondary" width="100%" isLoading={vm.loadingMore} onClick={() => void vm.loadMore()} />
          ) : (
            <HStack>
              <Button label="Load more" variant="secondary" isLoading={vm.loadingMore} onClick={() => void vm.loadMore()} />
            </HStack>
          )
        )}
      </VStack>
    );
  }

  return (
    <VStack gap={5}>
      <PageHeaderDescription>{DOCUMENTS_DESCRIPTION}</PageHeaderDescription>
      <EvidenceSections current="documents" />
      {stale && list.kind === "ready" && (
        <Banner
          status="warning"
          role="status"
          title={<Heading level={2}>Documents could not be refreshed</Heading>}
          description={<>Showing results loaded at <DateText value={list.loadedAt} withTime />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={vm.reload} />}
        />
      )}
      {!documentUnavailable && storageSetUp === false && (
        <NotSetUp
          capability="Document storage"
          consequence="Files cannot be uploaded or downloaded until private storage is set up."
          access={access}
          headingLevel={2}
        />
      )}
      {body}
      <DocumentPeek
        detail={vm.detail}
        isOpen={peekOpen}
        isStorageSetUp={storageSetUp !== false}
        isLoadingMoreVersions={vm.loadingMoreVersions}
        onClose={() => vm.select(null)}
        onRetry={vm.reloadDetail}
        onLoadMoreVersions={() => void vm.loadMoreVersions()}
        onNewVersion={(documentId, title) => setTarget({ kind: "version", documentId, title })}
      />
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
