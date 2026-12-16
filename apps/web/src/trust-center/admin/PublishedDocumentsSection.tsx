import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../../api";
import { useIsCompact } from "../../ui/breakpoints";
import { DateText } from "../../ui/DateText";
import { ContentStack, InlineFacts, RegisterTable, RowSummary, ViewTabs } from "../../ui/layout";
import { ServerCapabilityNotSetUp } from "../../server-setup/ServerCapabilityNotSetUp";
import { Region } from "../../ui/Region";
import { LifecycleText } from "../../ui/status/LifecycleText";
import type { TrustCenterDocument, TrustCenterDocumentFilter } from "../types";
import { trustCenterHref } from "./route";

const STATUS_TABS: readonly { id: TrustCenterDocumentFilter; label: string }[] = [
  { id: "all", label: "All" },
  { id: "published", label: "Published" },
  { id: "withdrawn", label: "Withdrawn" },
];

function isFilter(value: string): value is TrustCenterDocumentFilter {
  return value === "all" || value === "published" || value === "withdrawn";
}

function countText(filter: TrustCenterDocumentFilter, shown: number): string {
  if (filter === "published") return `${shown} published`;
  if (filter === "withdrawn") return `${shown} withdrawn`;
  return shown === 1 ? "1 document" : `${shown} documents`;
}

/**
 * DESIGN.md pattern 1: Trust Center publications as one-column list rows (title, file · version ·
 * published date, status at the end, the row's "…" on hover), status tabs synced to the URL, and
 * destructive Withdraw last in the row MoreMenu.
 */
export default function PublishedDocumentsSection({
  access,
  documentStorageAvailable,
  documents,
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
  const compact = useIsCompact();
  const filtered = filter === "all"
    ? [...documents]
    : documents.filter((item) => item.status === filter);

  const documentColumn: TableColumn<TrustCenterDocument> = {
    key: "document",
    header: "Document",
    width: proportional(1),
    renderCell: (item) => (
      <RowSummary
        title={(
          <Link
            href={trustCenterHref({ documentId: item.id, status: filter })}
            aria-current={openedId === item.id ? "true" : undefined}
            onClick={(event) => {
              if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
              event.preventDefault();
              onOpenPeek(item.id);
            }}
          >
            <bdi>{item.publicTitle}</bdi>
          </Link>
        )}
        status={<LifecycleText kind="trust_center_document" state={item.status} />}
        meta={(
          <InlineFacts
            items={compact ? [
              item.access === "on_request" ? "On request" : "Anyone",
              `Version ${item.documentVersion}`,
              <DateText value={item.publishedAt} />,
            ] : [
              ...(item.access === "on_request" ? ["On request"] : []),
              <bdi>{item.fileName}</bdi>,
              `Version ${item.documentVersion}`,
              <>Published <DateText value={item.publishedAt} /></>,
              ...(item.downloadCount > 0 ? [`${item.downloadCount} ${item.downloadCount === 1 ? "download" : "downloads"}`] : []),
            ]}
          />
        )}
        menu={(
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
        )}
      />
    ),
  };

  return (
    <Region title="Published documents">
      <ContentStack>
        {!documentStorageAvailable && (
          <ServerCapabilityNotSetUp
            capability="document-storage"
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
            <ViewTabs
              level="secondary"
              label="Document status"
              tabs={STATUS_TABS.map((tab) => ({ ...tab, href: trustCenterHref({ status: tab.id }) }))}
              currentId={filter}
              onSelect={(id) => { if (isFilter(id)) onFilterChange(id); }}
              end={(
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  {countText(filter, filtered.length)}
                </Text>
              )}
            />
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
                columns={[documentColumn]}
                isOneColumnList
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
