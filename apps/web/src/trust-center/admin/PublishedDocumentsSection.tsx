import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../../api";
import { formatBytes } from "../../evidence-documents/transport";
import { DateText } from "../../ui/DateText";
import { Fact } from "../../ui/Fact";
import { NotSetUp } from "../../ui/NotSetUp";
import { Person } from "../../ui/Person";
import { Region } from "../../ui/Region";
import { LifecycleText } from "../../ui/status/LifecycleText";
import type { TrustCenterDocument, TrustCenterDocumentFilter } from "../types";
import { trustCenterHref } from "./route";

const STACKED_QUERY = "(width < 40rem)";
const WIDE_QUERY = "(width >= 64rem)";

type Layout = "stacked" | "medium" | "wide";

function isFilter(value: string): value is TrustCenterDocumentFilter {
  return value === "all" || value === "published" || value === "withdrawn";
}

function DocumentIdentity({
  document,
  layout,
  filter,
  isCurrent,
  onOpen,
}: {
  document: TrustCenterDocument;
  layout: Layout;
  filter: TrustCenterDocumentFilter;
  isCurrent: boolean;
  onOpen: (id: string) => void;
}) {
  const href = trustCenterHref({ documentId: document.id, status: filter });
  const published = document.status === "published";
  return (
    <VStack gap={0.5}>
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
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact><bdi>{document.fileName}</bdi></Fact>
        {layout !== "stacked" && <Fact>Version {document.documentVersion}</Fact>}
        <Fact>{formatBytes(document.sizeBytes)}</Fact>
        {layout === "stacked" && <Fact><DateText value={document.publishedAt} /></Fact>}
      </Text>
      {layout === "stacked" && (
        <LifecycleText kind="record" state={published ? "active" : "withdrawn"} />
      )}
    </VStack>
  );
}

/**
 * DESIGN.md pattern 1: unframed compact table of Trust Center publications with 3-layer stacked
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
  onFilterChange: (next: TrustCenterDocumentFilter) => void;
  onOpenPeek: (id: string) => void;
  onRequestWithdraw: (document: TrustCenterDocument) => void;
}) {
  const isStacked = useMediaQuery(STACKED_QUERY);
  const isWide = useMediaQuery(WIDE_QUERY);
  const layout: Layout = isStacked ? "stacked" : isWide ? "wide" : "medium";

  const filtered = filter === "all"
    ? [...documents]
    : documents.filter((item) => item.status === filter);

  const metaParts = [
    publishedCount === 1 ? "1 published" : `${publishedCount} published`,
    ...(withdrawnCount > 0 ? [withdrawnCount === 1 ? "1 withdrawn" : `${withdrawnCount} withdrawn`] : []),
    ...(documents.length > 0 ? ["newest first"] : []),
  ];

  const identityColumn: TableColumn<TrustCenterDocument> = {
    key: "document",
    header: "Document",
    width: proportional(2),
    renderCell: (item) => (
      <DocumentIdentity
        document={item}
        layout={layout}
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
      <LifecycleText kind="record" state={item.status === "published" ? "active" : "withdrawn"} />
    ),
  };

  const actionsColumn: TableColumn<TrustCenterDocument> = {
    key: "actions",
    header: "Actions",
    width: pixel(72),
    renderCell: (item) => (
      <MoreMenu
        data-trust-center-doc-actions={item.id}
        size="lg"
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

  const columns: TableColumn<TrustCenterDocument>[] = layout === "stacked"
    ? [identityColumn, actionsColumn]
    : layout === "medium"
      ? [identityColumn, statusColumn, publishedAtColumn, actionsColumn]
      : [identityColumn, publishedByColumn, publishedAtColumn, statusColumn, actionsColumn];

  const countText = filtered.length === 1 ? "1 document" : `${filtered.length} documents`;

  return (
    <Region
      title="Published documents"
      meta={metaParts.join(" · ")}
      description="Selected evidence documents served on the public Trust Center. Withdrawing stops public access immediately."
    >
      <VStack gap={3}>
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
              headingLevel={3}
              title="No documents published yet"
              description="Use Publish document to choose an evidence document to share on the public Trust Center."
            />
          ) : null
        ) : (
          <>
            <HStack gap={3} vAlign="center" justify="between" wrap="wrap">
              <SegmentedControl
                label="Document status"
                value={filter}
                onChange={(value) => { if (isFilter(value)) onFilterChange(value); }}
              >
                <SegmentedControlItem value="all" label="All" />
                <SegmentedControlItem value="published" label="Published" />
                <SegmentedControlItem value="withdrawn" label="Withdrawn" />
              </SegmentedControl>
              <Text type="supporting" color="secondary" hasTabularNumbers>{countText}</Text>
            </HStack>
            {filtered.length === 0 ? (
              <EmptyState
                isCompact
                headingLevel={3}
                title="No documents match"
                description="No Trust Center publications match this status filter."
                actions={<Button label="Show all" variant="secondary" onClick={() => onFilterChange("all")} />}
              />
            ) : (
              <VStack className="oc-whole-times">
                <Table
                  aria-label="Trust Center documents"
                  data={filtered}
                  idKey="id"
                  density="compact"
                  dividers="rows"
                  hasHover
                  verticalAlign="middle"
                  columns={columns}
                />
              </VStack>
            )}
          </>
        )}
      </VStack>
    </Region>
  );
}
