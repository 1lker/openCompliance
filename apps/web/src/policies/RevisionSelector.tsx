import { useTranslation } from "react-i18next";
import { formatInlineCount, formatInlineDate } from "../i18n/policiesRisksChecks";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedScopeRecords } from "../program-scope/useScopeRecords";
import { listPolicyRevisions, type PolicyRevision } from "./transport";

export function RevisionSelector({ access, latest, onSelect, onAccessError }: {
  access: WorkspaceAccess;
  latest: PolicyRevision;
  onSelect: (revision?: PolicyRevision) => void;
  onAccessError: (error: unknown) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listPolicyRevisions(access, latest.policyId, before, signal), [access, latest.policyId]);
  const records = usePagedScopeRecords(read, onAccessError);
  const revisions = records.isPageCurrent ? records.page?.items : undefined;
  return (
    <DropdownMenu alignment="end" button={{ label: t("policies.versions"), size: "sm", variant: "secondary" }}>
      <DropdownMenuItem label={t("policies.latestRevisionLabel", { value: formatInlineCount(latest.revision) })} onClick={() => onSelect()} />
      {revisions?.filter((row) => row.revision < latest.revision).map((row) => (
        <DropdownMenuItem key={row.id} label={t("policies.revisionDate", { value: formatInlineCount(row.revision), date: formatInlineDate(row.createdAt) })}
          onClick={() => onSelect(row)} />
      ))}
      {records.status === "loading" && <DropdownMenuItem label={t("policies.loadingVersions")} isDisabled />}
      {records.status === "error" && <DropdownMenuItem label={t("policies.retryLoadingVersions")} onClick={records.retry} />}
      {records.pageNumber > 1 && <DropdownMenuItem label={t("policies.newerVersions")} onClick={() => records.goTo(records.pageNumber - 1)} />}
      {records.hasMore && <DropdownMenuItem label={t("policies.olderVersions")} onClick={() => records.goTo(records.pageNumber + 1)} />}
    </DropdownMenu>
  );
}
