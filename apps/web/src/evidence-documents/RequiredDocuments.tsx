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
import { PageFailure, RecordPages, Region, RegisterTable, RowSection, RowSections } from "../ui/layout";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { RegisterReference, RegisterTitle, RegisterUpload } from "../ui/layout/RegisterCells";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { canPinDocumentToControl } from "./pinAccess";
import { evidenceDocumentKeys } from "./queries";

export function useRequiredDocuments(access: WorkspaceAccess, search: string, onAccessChange: (error?: ApiError) => void) {
  const queryClient = useQueryClient();
  const key = [...evidenceDocumentKeys.required(access), { search }];
  const records = usePagedRecordsQuery<RequiredDocument>(
    key,
    (after, signal) => listRequiredDocuments(access, search, after, signal),
    (error) => { if (error instanceof ApiError) onAccessChange(error); },
    { numbered: true, serverOrder: true },
  );
  const counts = queryClient.getQueryData<InfiniteData<RequiredDocumentPage>>(key)?.pages[records.pageNumber - 1]?.counts;
  return { records, counts };
}

function groupOf(item: RequiredDocument) {
  if (item.state === "missing") return "missing";
  return item.state === "current" ? "collected" : "dueOrStale";
}

export function RequiredDocuments({ access, onUpload, empty, data }: {
  access: WorkspaceAccess;
  onUpload?: (item: RequiredDocument) => void;
  empty: ReactNode;
  data: ReturnType<typeof useRequiredDocuments>;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { records, counts } = data;
  const items = records.page?.items ?? [];
  const groups = usePageGroups(access, "required-documents", { rows: items, keyOf: groupOf, peekId: null });
  if (records.status === "ready" && items.length === 0) return empty;
  const labels = {
    missing: t("evidence.missingDocument"),
    dueOrStale: t("evidence.dueOrStale"),
    collected: t("evidence.collected"),
  };
  const due = (item: RequiredDocument, compact = false) => item.dueOn ? (
    <DueText size={compact ? "supporting" : "body"} date={item.dueOn} state={item.state === "stale" || item.state === "due_soon" ? item.state : "none"} />
  ) : "—";
  // The section's title already says that these documents are required.
  const need = (item: RequiredDocument) => item.need === "required" ? null : ITEM_NEED_LABELS[item.need];
  const upload = (item: RequiredDocument) => onUpload && item.canPin && canPinDocumentToControl(access) ? (
    <RegisterUpload label={t("evidence.uploadForItem")} accessibleLabel={t("evidence.uploadNamedItem", { name: item.name })}
      onClick={() => onUpload(item)} />
  ) : null;
  const control = (item: RequiredDocument) => (
    <RegisterReference href={workspaceHref("controls", { control: item.controlId })}>{item.controlTitle}</RegisterReference>
  );
  const columns: TableColumn<RequiredDocument>[] = [
    {
      key: "document", header: t("evidence.document"), width: proportional(3, { minWidth: 0 }),
      renderCell: (item) => <RegisterTitle name={item.name} note={need(item)} />,
    },
    {
      key: "control", header: t("evidence.control"), width: proportional(2, { minWidth: 0 }),
      renderCell: control,
    },
    { key: "role", header: t("evidence.role"), renderCell: (item) => <bdi>{item.providingRole}</bdi> },
  ];
  // The groups are separate tables, so one date on the page gives all of them the column.
  if (items.some((item) => item.dueOn)) {
    columns.push({ key: "due", header: t("evidence.due"), renderCell: (item) => due(item) });
  }
  if (onUpload && canPinDocumentToControl(access)) {
    columns.push({ key: "action", header: <VisuallyHidden>{t("evidence.uploadForItem")}</VisuallyHidden>,
      align: "end", renderCell: upload });
  }
  const narrowColumns: TableColumn<RequiredDocument>[] = [{
    key: "document", header: t("evidence.document"), width: proportional(1, { minWidth: 0 }),
    renderCell: (item) => (
      <RegisterTitle name={item.name} action={upload(item)}
        facts={[control(item), item.providingRole, ...(item.dueOn ? [due(item, true)] : []), need(item)]} />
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
        {groups.sections.map((section) => {
          const key = groupOf(section.rows[0]!);
          return (
            <RowSection key={key} label={labels[key]} count={counts?.[key]} isOpen={section.open}
              onOpenChange={(open) => groups.toggle(key, open)}>
              <RegisterTable kind="records" aria-label={labels[key]} data={section.rows} idKey="id"
                columns={columns} narrowColumns={narrowColumns} emptyState={false} />
            </RowSection>
          );
        })}
      </RowSections>
      <RecordPages label={title} page={records.pageNumber} hasMore={records.hasNext}
        pageSize={REGISTER_PAGE_SIZE} itemCount={items.length} isDisabled={records.busy} onChange={records.goTo}
        failure={records.pageFailed
          ? { title: t("evidence.couldNotLoadThisPageOfDocuments"), onRetry: records.retryPage, isRetrying: records.busy }
          : undefined} />
    </Region>
  );
}
