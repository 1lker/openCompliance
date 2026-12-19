import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQueryClient, type InfiniteData } from "@tanstack/react-query";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { ITEM_NEED_LABELS, listRequiredDocuments, type RequiredDocument, type RequiredDocumentPage } from "../evidence-items/transport";
import { workspaceHref } from "../routes/paths";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { InlineFacts, PageFailure, RecordPages, Region, RegisterTable, RowSection, RowSections, RowSummary, TightStack } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { canPinDocumentToControl } from "./controlPinning";
import { evidenceDocumentKeys } from "./queries";

export function RequiredDocuments({ access, onAccessChange, onUpload, empty }: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onUpload?: (item: RequiredDocument) => void;
  empty?: ReactNode;
}) {
  const { t } = useTranslation("evidence-connectors");
  const queryClient = useQueryClient();
  const key = [...evidenceDocumentKeys.lists(access), "required"];
  const records = usePagedRecordsQuery<RequiredDocument>(
    key,
    (after, signal) => listRequiredDocuments(access, after, signal),
    (error) => { if (error instanceof ApiError) onAccessChange(error); },
    { numbered: true, serverOrder: true },
  );
  const items = records.page?.items ?? [];
  if (records.status === "ready" && items.length === 0) return empty;
  const counts = queryClient.getQueryData<InfiniteData<RequiredDocumentPage>>(key)?.pages[records.pageNumber - 1]?.counts;
  const groups = [
    { label: t("evidence.missingDocument"), count: counts?.missing, rows: items.filter(({ state }) => state === "missing") },
    { label: t("evidence.dueOrStale"), count: counts?.dueOrStale, rows: items.filter(({ state }) => state === "due_soon" || state === "stale") },
    { label: t("evidence.collected"), count: counts?.collected, rows: items.filter(({ state }) => state === "current") },
  ];
  const control = (item: RequiredDocument) => (
    <Link href={workspaceHref("controls", { control: item.controlId })} color="inherit">{item.controlTitle}</Link>
  );
  const due = (item: RequiredDocument) => item.dueOn ? (
    <DueText date={item.dueOn} state={item.state === "stale" || item.state === "due_soon" ? item.state : "none"} />
  ) : null;
  const upload = (item: RequiredDocument) => onUpload && item.canPin && canPinDocumentToControl(access) ? (
    <Button variant="ghost" label={t("evidence.uploadForItem")} onClick={() => onUpload(item)} />
  ) : null;
  const suggested = (item: RequiredDocument) => item.need === "suggested" ? ITEM_NEED_LABELS.suggested : null;
  const columns: TableColumn<RequiredDocument>[] = [
    {
      key: "document", header: t("evidence.document"), width: proportional(2, { minWidth: 0 }),
      renderCell: (item) => <RowSummary title={<bdi>{item.name}</bdi>} meta={suggested(item)} />,
    },
    { key: "control", header: t("evidence.control"), width: proportional(2, { minWidth: 0 }), renderCell: control },
    { key: "role", header: t("evidence.role"), renderCell: (item) => <bdi>{item.providingRole}</bdi> },
    { key: "due", header: t("evidence.due"), renderCell: due },
    { key: "action", header: <VisuallyHidden>{t("evidence.uploadForItem")}</VisuallyHidden>, align: "end", renderCell: upload },
  ];
  const narrowColumns: TableColumn<RequiredDocument>[] = [{
    key: "document", header: t("evidence.document"), width: proportional(1, { minWidth: 0 }),
    renderCell: (item) => (
      <TightStack>
        <RowSummary title={<bdi>{item.name}</bdi>} action={upload(item)} />
        {control(item)}
        <InlineFacts items={[<bdi key="role">{item.providingRole}</bdi>, suggested(item), due(item)]} />
      </TightStack>
    ),
  }];
  const title = t("evidence.requiredDocuments");
  return (
    <Region title={title}>
      {records.status === "loading" && <RegionSkeleton label={t("evidence.loadingDocuments")} />}
      {(records.status === "error" || records.status === "unavailable") && (
        <PageFailure kind="load" title={t("evidence.couldNotLoadDocuments")}
          onRetry={records.status === "unavailable" ? records.reinstate : () => records.load()} />
      )}
      <RowSections aria-label={title}>
        {groups.map(({ label, rows, count }) => rows.length > 0 && (
          <RowSection key={label} label={label} count={count}>
            <RegisterTable kind="records" aria-label={label} data={rows} idKey="id"
              columns={columns} narrowColumns={narrowColumns} emptyState={false} />
          </RowSection>
        ))}
      </RowSections>
      <RecordPages label={title} page={records.pageNumber} hasMore={records.hasNext}
        pageSize={REGISTER_PAGE_SIZE} itemCount={items.length} isDisabled={records.busy} onChange={records.goTo}
        failure={records.pageFailed
          ? { title: t("evidence.couldNotLoadThisPageOfDocuments"), onRetry: records.retryPage, isRetrying: records.busy }
          : undefined} />
    </Region>
  );
}
