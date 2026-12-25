import type { useListSearch } from "../../routes/useListSearch";
import { formatCount } from "../../ui/format";
import { i18n } from "../../i18n";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../../ui/states/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import type { WorkspaceAccess } from "../../api";
import { useIsCompact } from "../../ui/breakpoints";
import { DateText } from "../../ui/DateText";
import { ContentStack, FilterBar, InlineFacts, RegisterTable, RowSummary, ViewTabs } from "../../ui/layout";
import { ServerCapabilityNotSetUp } from "../../server-setup/ServerCapabilityNotSetUp";
import { Region } from "../../ui/Region";
import { TrustStatus } from "../TrustStatus";
import type { TrustCenterDocument, TrustCenterDocumentFilter } from "../types";
import { trustCenterHref } from "./route";

const translate = i18n.getFixedT(null, "trust-center");

const STATUS_TABS: readonly { id: TrustCenterDocumentFilter; label: string }[] = [
  { id: "all", label: "filter.all" },
  { id: "published", label: "filter.published" },
  { id: "withdrawn", label: "filter.withdrawn" },
];

function isFilter(value: string): value is TrustCenterDocumentFilter {
  return value === "all" || value === "published" || value === "withdrawn";
}

function countText(filter: TrustCenterDocumentFilter, shown: number): string {
  if (filter === "published") return translate("totals.published", { count: shown, number: formatCount(shown) });
  if (filter === "withdrawn") return translate("totals.withdrawn", { count: shown, number: formatCount(shown) });
  return translate("totals.documents", { count: shown, number: formatCount(shown) });
}

/**
 * DESIGN.md pattern 1: Trust Center publications as one-column list rows (title, file · version ·
 * published date, status at the end, the row's "…" on hover), status tabs synced to the URL, and
 * destructive Withdraw last in the row MoreMenu.
 */
export default function PublishedDocumentsSection({
  access,
  documentStorageAvailable,
  hasDocuments,
  filtered,
  search,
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
  hasDocuments: boolean;
  filtered: TrustCenterDocument[];
  search: ReturnType<typeof useListSearch>;
  filter: TrustCenterDocumentFilter;
  openedId: string | null;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onFilterChange: (next: TrustCenterDocumentFilter, q?: string) => void;
  onOpenPeek: (id: string) => void;
  onRequestEdit: (document: TrustCenterDocument) => void;
  onRequestNewerVersion: (document: TrustCenterDocument) => void;
  onRequestWithdraw: (document: TrustCenterDocument) => void;
}) {
  const { t } = useTranslation("trust-center");
  const compact = useIsCompact();

  const showAccess = filtered.some((item) => item.access === "on_request");
  const showDownloads = filtered.some((item) => item.downloadCount > 0);
  // The columns' names, in the order the rows give them; the phone's stacked rows say them in words.
  const factHeaders = [
    ...(showAccess ? [{ key: "access", label: t("document.column.access") }] : []),
    { key: "file", label: t("document.file") },
    { key: "version", label: t("document.version") },
    { key: "published", label: t("document.column.published") },
    ...(showDownloads ? [{ key: "downloads", label: t("document.column.downloads") }] : []),
    { key: "status", label: t("vendors.status") },
  ];
  const documentColumn: TableColumn<TrustCenterDocument> = {
    key: "document",
    header: t("document.name"),
    width: proportional(1),
    renderCell: (item) => (
      <RowSummary
        title={(
          <Link
            href={trustCenterHref({ q: search.q, documentId: item.id, status: filter })}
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
        status={<TrustStatus kind="trust_center_document" state={item.status} />}
        columns={[
          ...(showAccess ? [{
            key: "access",
            size: "short" as const,
            content: item.access === "on_request" ? t("document.request") : t("document.anyone"),
          }] : []),
          { key: "file", size: "text", content: <bdi>{item.fileName}</bdi> },
          { key: "version", size: "short", content: formatCount(item.documentVersion) },
          { key: "published", size: "date", content: <DateText value={item.publishedAt} /> },
          ...(showDownloads ? [{
            key: "downloads",
            size: "short" as const,
            content: formatCount(item.downloadCount),
          }] : []),
        ]}
        meta={(
          <InlineFacts
            items={compact ? [
              item.access === "on_request" ? t("document.request") : t("document.anyone"),
              t("document.number", { version: formatCount(item.documentVersion) }),
              <DateText value={item.publishedAt} />,
            ] : [
              ...(showAccess ? [item.access === "on_request" ? t("document.request") : t("document.anyone")] : []),
              <bdi>{item.fileName}</bdi>,
              t("document.number", { version: formatCount(item.documentVersion) }),
              <>{t("document.column.published")} <DateText value={item.publishedAt} /></>,
              ...(item.downloadCount > 0 ? [t("totals.downloads", { count: item.downloadCount, number: formatCount(item.downloadCount) })] : []),
            ]}
          />
        )}
        menu={(
          <MoreMenu
            data-trust-center-doc-actions={item.id}
            alignment="end"
            label={t("document.actions", { title: item.publicTitle })}
            items={[
              { label: t("document.view"), onClick: () => onOpenPeek(item.id) },
              ...(item.status === "published"
                ? [
                  { label: t("document.editDetails"), onClick: () => onRequestEdit(item) },
                  { label: t("publish.newer"), onClick: () => onRequestNewerVersion(item) },
                  { label: t("document.withdraw"), variant: "destructive" as const, onClick: () => onRequestWithdraw(item) },
                ]
                : []),
            ]}
          />
        )}
      />
    ),
  };

  return (
    <Region title={t("documents.title")} isTitleHidden>
      <ContentStack>
        {!documentStorageAvailable && (
          <ServerCapabilityNotSetUp
            capability="document-storage"
            consequence={t("documents.storage")}
            access={access}
            headingLevel={3}
          />
        )}
        {!hasDocuments ? (
          documentStorageAvailable ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title={t("documents.none")}
              description={t("documents.choose")}
            />
          ) : null
        ) : (
          <>
            <ViewTabs
              level="secondary"
              label={t("documents.status")}
              tabs={STATUS_TABS.map((tab) => ({ ...tab, label: t(tab.label), href: trustCenterHref({ q: search.q, status: tab.id }) }))}
              currentId={filter}
              onSelect={(id) => { if (isFilter(id)) onFilterChange(id); }}
              end={<FilterBar committedSearch={search.q} count={countText(filter, filtered.length)}>{search.input}</FilterBar>}
            />
            {filtered.length === 0 ? (
              <OcEmptyState variant="no-results"
                hint={search.q ? undefined : t("documents.filtered")}
                action={<Button label={t("documents.show")} variant="secondary" onClick={() => onFilterChange("all", "")} />}>
                {t("documents.noMatch")}
              </OcEmptyState>
            ) : (
              <RegisterTable
                kind="records"
                aria-label={t("documents.list")}
                data={filtered}
                idKey="id"
                columns={[documentColumn]}
                factHeaders={factHeaders}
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
