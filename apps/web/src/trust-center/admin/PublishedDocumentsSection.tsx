import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import type { WorkspaceAccess } from "../../api";
import { formatBytes } from "../../evidence-documents/transport";
import { DateText } from "../../ui/DateText";
import { ContentStack, FilterBar, InlineFact, InlineFacts, ItemLines, RegisterTable, RowHoverActions } from "../../ui/layout";
import { NotSetUp } from "../../ui/NotSetUp";
import { personName } from "../../ui/personName";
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
          <InlineFact>Version {document.documentVersion}</InlineFact>
          <InlineFact>{formatBytes(document.sizeBytes)}</InlineFact>
          <InlineFact>
            Published <DateText value={document.publishedAt} withTime /> by {personName(document.publishedBy)}
          </InlineFact>
          {document.updatedAt && (
            <InlineFact>
              Updated <DateText value={document.updatedAt} />
              {document.updatedBy ? ` by ${personName(document.updatedBy)}` : ""}
            </InlineFact>
          )}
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
  withdrawnCount,
  filter,
  openedId,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onFilterChange,
  onOpenPeek,
  onRequestEdit,
  onRequestNewerVersion,
  onRequestWithdraw,
}: {
  access: WorkspaceAccess;
  documentStorageAvailable: boolean;
  documents: readonly TrustCenterDocument[];
  withdrawnCount: number;
  filter: TrustCenterDocumentFilter;
  openedId: string | null;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onFilterChange: (next: TrustCenterDocumentFilter) => void;
  onOpenPeek: (id: string) => void;
  onRequestEdit: (document: TrustCenterDocument) => void;
  onRequestNewerVersion: (document: TrustCenterDocument) => void;
  onRequestWithdraw: (document: TrustCenterDocument) => void;
}) {
  const filtered = filter === "all"
    ? [...documents]
    : documents.filter((item) => item.status === filter);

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

  const statusColumn: TableColumn<TrustCenterDocument> = {
    key: "status",
    header: "Status",
    width: pixel(140),
    renderCell: (item) => (
      <LifecycleText kind="trust_center_document" state={item.status} />
    ),
  };

  const actionsColumn: TableColumn<TrustCenterDocument> = {
    key: "actions",
    header: <VisuallyHidden>Actions</VisuallyHidden>,
    width: pixel(56),
    align: "end",
    renderCell: (item) => (
      <RowHoverActions>
        <MoreMenu
          data-trust-center-doc-actions={item.id}
          alignment="end"
          label={`Actions for ${item.publicTitle}`}
          items={[
            { label: "View details", onClick: () => onOpenPeek(item.id) },
            ...(item.status === "published"
              ? [
                { label: "Edit details", onClick: () => onRequestEdit(item) },
                { label: "Publish newer version", onClick: () => onRequestNewerVersion(item) },
                { label: "Withdraw document", variant: "destructive" as const, onClick: () => onRequestWithdraw(item) },
              ]
              : []),
          ]}
        />
      </RowHoverActions>
    ),
  };

  const columns: TableColumn<TrustCenterDocument>[] = [desktopIdentityColumn, statusColumn, actionsColumn];

  const narrowColumns: TableColumn<TrustCenterDocument>[] = [narrowIdentityColumn, actionsColumn];

  const countText = filter === "withdrawn"
    ? (filtered.length === 1 ? "1 withdrawn" : `${filtered.length} withdrawn`)
    : (filter === "all" && withdrawnCount > 0 ? `${documents.length} total` : undefined);

  return (
    <Region title="Published documents">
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
              description="Choose an evidence document with Publish document."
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
