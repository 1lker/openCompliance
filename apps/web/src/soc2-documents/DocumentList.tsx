import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { ContentStack, EmptyState, InlineFacts, Page, PageFailure, RecordPages, RegisterTable, RowSummary } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import CreateDocumentDrawer from "./CreateDocumentDrawer";
import { reportTypeLabels } from "./labels";
import { rememberSoc2Document, soc2DocumentKeys } from "./queries";
import { reportPeriod } from "./ReportPeriod";
import { soc2DocumentsHref, soc2DocumentsSearch } from "./route";
import { listSoc2Documents, type Soc2Summary } from "./transport";

/**
 * DESIGN.md pattern 1 (register list): the SOC 2 documents as rows (title, report type, period, what is left to
 * fill, last change, state), with New document as the page's one primary action.
 */
export default function DocumentList({ access, page, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  page: number;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [creating, setCreating] = useState(false);
  const canManage = reachesSection(access, "manageSoc2Documents");
  const toPage = useCallback((next: number) => {
    onNavigateSearch(soc2DocumentsSearch({ page: next }), { replace: true, settled: true });
  }, [onNavigateSearch]);
  const records = usePagedRecordsQuery(
    soc2DocumentKeys.list(access),
    (before, signal) => listSoc2Documents(access, before, signal),
    (failure) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    { numbered: true, page, onPageChange: toPage },
  );
  const items = records.page?.items ?? [];
  const open = (id: string) => onNavigateSearch(soc2DocumentsSearch({ documentId: id }), { settled: true });

  const columns: TableColumn<Soc2Summary>[] = [{
    key: "document",
    header: t("list.document"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (document) => {
      const type = reportTypeLabels[document.reportType];
      const left = document.gapCount > 0 && t("list.toFill", { count: document.gapCount, value: formatCount(document.gapCount) });
      const changed = <Trans ns="soc2-documents" i18nKey="list.changed" components={{ date: <DateText value={document.revisedAt} /> }} />;
      return (
        <RowSummary
          title={(
            <Link href={soc2DocumentsHref({ documentId: document.id })}
              onClick={(event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                open(document.id);
              }}>
              <bdi>{document.title}</bdi>
            </Link>
          )}
          status={<LifecycleText kind="soc2_document" state={document.state} />}
          columns={[
            { key: "type", size: "text", content: type },
            { key: "period", size: "date", content: reportPeriod(document) },
            { key: "left", size: "short", content: document.gapCount > 0 && formatCount(document.gapCount) },
            { key: "changed", size: "short", content: <DateText value={document.revisedAt} /> },
          ]}
          meta={<InlineFacts items={[type, reportPeriod(document), left]} />}
          metaTitle={type}
          date={changed}
        />
      );
    },
  }];

  const create = canManage && (
    <Button data-create-action="true" label={t("create.title")} variant="primary" onClick={() => setCreating(true)} />
  );

  return (
    <Page
      type="register"
      title={t("title")}
      primaryAction={create || undefined}
      overlays={(
        <OverlayPresence value={creating}>
          <CreateDocumentDrawer
            access={access}
            onClose={() => setCreating(false)}
            onAccessChange={onAccessChange}
            onCreated={(document) => {
              rememberSoc2Document(queryClient, access, document);
              setCreating(false);
              toast.done(t("create.done"));
              open(document.id);
            }}
          />
        </OverlayPresence>
      )}
    >
      <ContentStack>
        {records.page && items.length === 0 ? (
          <EmptyState variant="first-use" headingLevel={2} hint={canManage ? t("list.emptyHint") : t("list.emptyReader")}
            action={canManage && <Button data-create-action="true" label={t("create.title")} variant="secondary" onClick={() => setCreating(true)} />}>
            {t("list.empty")}
          </EmptyState>
        ) : items.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label={t("title")}
            data={items}
            idKey="id"
            columns={columns}
            factHeaders={[
              { key: "type", label: t("reportType.label") },
              { key: "period", label: t("details.period") },
              { key: "left", label: t("record.gaps") },
              { key: "changed", label: t("record.changedBy") },
              { key: "status", label: t("list.status") },
            ]}
            isOneColumnList
            pagination={(
              <RecordPages label={t("list.pages")} page={records.pageNumber} hasMore={records.hasNext}
                isDisabled={records.busy} onChange={records.goTo}
                failure={records.pageFailed
                  ? { title: t("list.pageFailed"), onRetry: records.retryPage, isRetrying: records.busy }
                  : undefined} />
            )}
          />
        ) : null}
        {records.status === "loading" && <RegionSkeleton label={t("list.loading")} rows={2} />}
        {records.status === "error" && (
          <PageFailure kind="load" title={t("list.failed")} isRetrying={records.busy} onRetry={() => records.load()} />
        )}
      </ContentStack>
    </Page>
  );
}
