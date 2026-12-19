import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, type WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { ITEM_NEED_LABELS, listRequiredDocuments, type RequiredDocument } from "../evidence-items/transport";
import { workspaceHref } from "../routes/paths";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { InlineFacts, ListRow, PageFailure, RecordPages, Region, RowSection, RowSections, Rows } from "../ui/layout";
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
  const records = usePagedRecordsQuery<RequiredDocument>(
    [...evidenceDocumentKeys.lists(access), "required"],
    (after, signal) => listRequiredDocuments(access, after, signal),
    (error) => { if (error instanceof ApiError) onAccessChange(error); },
    { numbered: true, serverOrder: true },
  );
  const items = records.page?.items ?? [];
  if (records.status === "ready" && items.length === 0) return empty;
  const groups = [
    { label: t("evidence.missingDocument"), rows: items.filter(({ state }) => state === "missing") },
    { label: t("evidence.dueOrStale"), rows: items.filter(({ state }) => state === "due_soon" || state === "stale") },
    { label: t("evidence.collected"), rows: items.filter(({ state }) => state === "current") },
  ];
  const title = t("evidence.requiredDocuments");
  return (
    <Region title={title}>
      {records.status === "loading" && <RegionSkeleton label={t("evidence.loadingDocuments")} />}
      {(records.status === "error" || records.status === "unavailable") && (
        <PageFailure kind="load" title={t("evidence.couldNotLoadDocuments")}
          onRetry={records.status === "unavailable" ? records.reinstate : () => records.load()} />
      )}
      <RowSections>
        {groups.map(({ label, rows }) => rows.length > 0 && (
          <RowSection key={label} label={label}>
            <Rows aria-label={label}>
              {rows.map((item) => (
                <ListRow key={item.id}
                  title={<bdi>{item.name}</bdi>}
                  body={<InlineFacts items={[
                    <Link key="control" href={workspaceHref("controls", { control: item.controlId })}>{item.controlTitle}</Link>,
                    <bdi key="role">{item.providingRole}</bdi>,
                    ITEM_NEED_LABELS[item.need],
                    <DueText key="date" date={item.dueOn}
                      state={item.state === "stale" || item.state === "due_soon" ? item.state : "none"} />,
                  ]} />}
                  action={onUpload && item.canPin && canPinDocumentToControl(access) ? (
                    <Button variant="ghost" label={t("evidence.uploadForItem")} onClick={() => onUpload(item)} />
                  ) : undefined}
                />
              ))}
            </Rows>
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
