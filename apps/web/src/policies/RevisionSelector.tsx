import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedScopeRecords } from "../program-scope/useScopeRecords";
import { formatDate } from "../ui/format";
import { listPolicyRevisions, type PolicyRevision } from "./transport";

export function RevisionSelector({ access, latest, onSelect, onAccessError }: {
  access: WorkspaceAccess;
  latest: PolicyRevision;
  onSelect: (revision?: PolicyRevision) => void;
  onAccessError: (error: unknown) => void;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listPolicyRevisions(access, latest.policyId, before, signal), [access, latest.policyId]);
  const records = usePagedScopeRecords(read, onAccessError);
  const revisions = records.isPageCurrent ? records.page?.items : undefined;
  return (
    <DropdownMenu alignment="end" button={{ label: "Versions", size: "sm", variant: "secondary" }}>
      <DropdownMenuItem label={`Revision ${latest.revision} · Latest`} onClick={() => onSelect()} />
      {revisions?.filter((row) => row.revision < latest.revision).map((row) => (
        <DropdownMenuItem key={row.id} label={`Revision ${row.revision} · ${formatDate(row.createdAt)}`}
          onClick={() => onSelect(row)} />
      ))}
      {records.status === "loading" && <DropdownMenuItem label="Loading versions…" isDisabled />}
      {records.status === "error" && <DropdownMenuItem label="Retry loading versions" onClick={records.retry} />}
      {records.pageNumber > 1 && <DropdownMenuItem label="Newer versions" onClick={() => records.goTo(records.pageNumber - 1)} />}
      {records.hasMore && <DropdownMenuItem label="Older versions" onClick={() => records.goTo(records.pageNumber + 1)} />}
    </DropdownMenu>
  );
}
