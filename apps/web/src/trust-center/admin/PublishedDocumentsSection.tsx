import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../../api";
import { formatBytes } from "../../evidence-documents/transport";
import { useIsCompact } from "../../ui/breakpoints";
import { DateText } from "../../ui/DateText";
import { ContentStack, FilterBar, InlineFact, InlineFacts, ItemLines, RegisterTable } from "../../ui/layout";
import { NotSetUp } from "../../ui/NotSetUp";
import { Person } from "../../ui/Person";
import { Region } from "../../ui/Region";
import { LifecycleText } from "../../ui/status/LifecycleText";
import type { TrustCenterDocument, TrustCenterDocumentFilter } from "../types";
import { trustCenterHref } from "./route";

function isFilter(value: string): value is TrustCenterDocumentFilter {
  return value === "all" || value === "published" || value === "withdrawn";
}

function DocumentIdentity({
  document,
  stacked,
  filter,
  isCurrent,
  onOpen,
}: {
  document: TrustCenterDocument;
  stacked: boolean;
  filter: TrustCenterDocumentFilter;
  isCurrent: boolean;
  onOpen: (id: string) => void;
}) {
  const href = trustCenterHref({ documentId: document.id, status: filter });
  return (
    <ItemLines
      lead={(
        <Link
          href={href}
          hasUnderline
          aria-current={isCurrent ? "true" : undefined}
          onClick={(event) => {
            if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
            event.preventDefault();
            onOpen(document.id);
          }}
        >
          <bdi>{document.publicTitle}</bdi>
        </Link>
      )}
      supporting={(
        <InlineFacts>
          <InlineFact><bdi>{document.fileName}</bdi></InlineFact>
          {!stacked && <InlineFact>Version {document.documentVersion}</InlineFact>}
          <InlineFact>{formatBytes(document.sizeBytes)}</InlineFact>
          {stacked && <InlineFact><DateText value={document.publishedAt} /></InlineFact>}
        </InlineFacts>
      )}
      body={stacked ? (
        <LifecycleText kind="trust_center_document" state={document.status} />
      ) : undefined}
    />
  );
}

/**
 * DESIGN.md pattern 1: unframed register table of Trust Center publications with 3-layer stacked
 * rows below 640 px, status filter synced to the URL, and destructive Withdraw in the row MoreMenu.
 */
export default function PublishedDocumentsSection({
  access,
  documentStorageAvailable,
  documents,
  publishedCount,
  withdrawnCount,
  filter,
  openedId,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onFilterChange,
  onOpenPeek,
  onRequestWithdraw,
}: {
  access: WorkspaceAccess;
  documentStorageAvailable: boolean;
  documents: readonly TrustCenterDocument[];
  publishedCount: number;
  withdrawnCount: number;
  filter: TrustCenterDocumentFilter;
  openedId: string | null;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onFilterChange: (next: TrustCenterDocumentFilter) => void;
  onOpenPeek: (id: string) => void;
  onRequestWithdraw: (document: TrustCenterDocument) => void;
}) {
  const isCompact = useIsCompact();

  const filtered = filter === "all"
    ? [...documents]
    : documents.filter((item) => item.status === filter);

  const metaParts = [
    publishedCount === 1 ? "1 published" : `${publishedCount} published`,
    ...(withdrawnCount > 0 ? [withdrawnCount === 1 ? "1 withdrawn" : `${withdrawnCount} withdrawn`] : []),
    ...(documents.length > 0 ? ["newest first"] : []),
  ];

  const desktopIdentityColumn: TableColumn<TrustCenterDocument> = {
    key: "document",
    header: "Document",
    width: proportional(2),
    renderCell: (item) => (
      <DocumentIdentity
        document={item}
        stacked={false}
        filter={filter}
        isCurrent={openedId === item.id}
        onOpen={onOpenPeek}
      />
    ),
  };

  const narrowIdentityColumn: TableColumn<TrustCenterDocument> = {
    key: "document",
    header: "Document",
    width: proportional(2),
    renderCell: (item) => (
      <DocumentIdentity
        document={item}
        stacked
        filter={filter}
        isCurrent={openedId === item.id}
        onOpen={onOpenPeek}
      />
    ),
  };

  const publishedByColumn: TableColumn<TrustCenterDocument> = {
    key: "publishedBy",
    header: "Published by",
    width: proportional(1),
    renderCell: (item) => <Person person={item.publishedBy} inline />,
  };

  const publishedAtColumn: TableColumn<TrustCenterDocument> = {
    key: "publishedAt",
    header: "Published",
    width: pixel(160),
    renderCell: (item) => <Text><DateText value={item.publishedAt} withTime /></Text>,
  };

  const statusColumn: TableColumn<TrustCenterDocument> = {
    key: "status",
    header: "Status",
    width: pixel(130),
    renderCell: (item) => (
      <LifecycleText kind="trust_center_document" state={item.status} />
    ),
  };

  const actionsColumn: TableColumn<TrustCenterDocument> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    renderCell: (item) => (
      <MoreMenu
        data-trust-center-doc-actions={item.id}
        alignment="end"
        label={`Actions for ${item.publicTitle}`}
        items={[
          { label: "View details", onClick: () => onOpenPeek(item.id) },
          ...(item.status === "published"
            ? [{ label: "Withdraw document", variant: "destructive" as const, onClick: () => onRequestWithdraw(item) }]
            : []),
        ]}
      />
    ),
  };

  const columns: TableColumn<TrustCenterDocument>[] = isCompact
    ? [desktopIdentityColumn, statusColumn, publishedAtColumn, actionsColumn]
    : [desktopIdentityColumn, publishedByColumn, publishedAtColumn, statusColumn, actionsColumn];

  const narrowColumns: TableColumn<TrustCenterDocument>[] = [narrowIdentityColumn, actionsColumn];

  const countText = filtered.length === 1 ? "1 document" : `${filtered.length} documents`;

  return (
    <Region
      title="Published documents"
      meta={metaParts.join(" · ")}
      description="Selected evidence documents served on the public Trust Center. Withdrawing stops public access immediately."
    >
      <ContentStack>
        {!documentStorageAvailable && (
          <NotSetUp
            capability="Document storage"
            consequence="Evidence documents cannot be published to the Trust Center until private document storage is configured."
            access={access}
            headingLevel={3}
          />
        )}
        {documents.length === 0 ? (
          documentStorageAvailable ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No documents published yet"
              description="Use Publish document to choose an evidence document to share on the public Trust Center."
            />
          ) : null
        ) : (
          <>
            <FilterBar count={countText}>
              <SegmentedControl
                label="Document status"
                value={filter}
                onChange={(value) => { if (isFilter(value)) onFilterChange(value); }}
              >
                <SegmentedControlItem value="all" label="All" />
                <SegmentedControlItem value="published" label="Published" />
                <SegmentedControlItem value="withdrawn" label="Withdrawn" />
              </SegmentedControl>
            </FilterBar>
            {filtered.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No documents match"
                description="No Trust Center publications match this status filter."
                actions={<Button label="Show all" variant="secondary" onClick={() => onFilterChange("all")} />}
              />
            ) : (
              <RegisterTable
                kind="records"
                aria-label="Trust Center documents"
                data={filtered}
                idKey="id"
                columns={columns}
                narrowColumns={narrowColumns}
                verticalAlign="middle"
                recentlySavedRowId={recentlySavedRowId}
                onRecentlySavedEnd={onRecentlySavedEnd}
              />
            )}
          </>
        )}
      </ContentStack>
    </Region>
  );
}
