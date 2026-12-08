import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { workGroupKeys, workTotal, type MyWork, type WorkItem, type WorkKind } from "../my-work/transport";
import { useMyWork } from "../my-work/useMyWork";
import { askedDescription, queueRows, WorkTable } from "../my-work/MyWork";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";
import { LoadedAt, metaLine, useHomeRead } from "./homeReads";

const HEADING_ID = "home-queue-heading";

/** Setup kinds covered by the Home setup checklist for members who hold program management. */
function isSetupWorkKind(kind: WorkKind): boolean {
  return kind === "setup_step" || kind === "setup_policy" || kind === "setup_evidence";
}

/** The first page of every group of My work, in the order My work lists them: the most urgent first. */
function firstPage(work: MyWork, omitSetup: boolean) {
  return workGroupKeys.flatMap((key) => {
    const items = omitSetup
      ? work.groups[key].items.filter((item) => !isSetupWorkKind(item.kind))
      : work.groups[key].items;
    return queueRows(items, key);
  });
}

/**
 * Total items shown in Home's queue. When program management sees the setup checklist directly
 * beneath Needs attention, setup kinds (all in `noDate`, sorting after non-setup kinds by
 * `kind COLLATE "C"`) are omitted from HomeQueue so Home does not duplicate the checklist.
 */
function homeQueueTotal(work: MyWork, omitSetup: boolean): number {
  if (!omitSetup) return workTotal(work.groups);
  const { overdue, waiting, dueSoon, upcoming, noDate } = work.groups;
  const visibleNoDate = noDate.items.filter((item) => !isSetupWorkKind(item.kind)).length;
  const omittedNoDate = noDate.items.length - visibleNoDate;
  const visibleNoDateTotal = omittedNoDate > 0 ? visibleNoDate : noDate.total;
  return overdue.total + waiting.total + dueSoon.total + upcoming.total + visibleNoDateTotal;
}

/** How many rows are open and in which order, with the total when the first page holds fewer. */
function queueMeta(shown: number, total: number) {
  return `${shown < total ? `Showing ${shown} of ${total}` : total} open · most urgent first`;
}

/**
 * What needs the operator: the first page of the same query My work reads, so Home and My work
 * list the same work. Each row carries its own action.
 */
export default function HomeQueue({
  access,
  onAccessChange,
  onSubmitted,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  /** Evidence was submitted from the queue, so other sections listing the request read it again. */
  onSubmitted?: () => void;
}) {
  const { data, loadedAt, status, retry } = useMyWork({ access, onAccessChange });
  const [opened, setOpened] = useState<WorkItem>();
  const toast = useActionToast();
  const onAccessError = useCallback((failure: unknown) => {
    setOpened(undefined);
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const open = useCallback((item: WorkItem) => { toast.clearFailures(); setOpened(item); }, [toast]);

  // A failed read is the page's one banner; this section keeps its earlier rows with the time they were loaded, or says it has none.
  const failed = status === "error";
  useHomeRead("queue", { failed, hasResult: Boolean(data), retry });
  if (status === "unavailable") return null;
  const omitSetup = reachesSection(access, "setupChecklist");
  const rows = data ? firstPage(data, omitSetup) : [];
  const shown = rows.length;
  const total = data ? homeQueueTotal(data, omitSetup) : 0;
  const asked = data ? (omitSetup ? data.asked.filter((kind) => !isSetupWorkKind(kind)) : data.asked) : [];
  return (
    <Region
      title="Needs attention"
      headingId={HEADING_ID}
      meta={data && metaLine([
        shown > 0 && queueMeta(shown, total),
        failed && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={<Link href={views["my-work"].href} hasUnderline>View all</Link>}
    >
      {!data ? (
        failed ? (
          <Text color="secondary">Not available</Text>
        ) : (
          <RegionSkeleton label="Loading your work" rows={3} />
        )
      ) : (
        shown === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="Nothing is waiting for you"
            description={askedDescription(asked, access.role)}
          />
        ) : (
          <WorkTable rows={rows} headingId={HEADING_ID} asOf={data.asOf} access={access} onOpen={open} />
        )
      )}
      {opened?.kind === "remediation_task" && (
        <RemediationTaskDrawer access={access} taskId={opened.id}
          onClose={() => setOpened(undefined)} onAccessError={onAccessError}
          onFixed={(message) => { setOpened(undefined); toast.done(message); retry(); }} />
      )}
      {opened?.kind === "evidence_request" && opened.parentId && (
        <RequestSubmissionDrawer access={access} controlId={opened.parentId} requestId={opened.id}
          onClose={() => setOpened(undefined)} onAccessError={onAccessError}
          onSubmitted={(message) => { setOpened(undefined); toast.done(message); retry(); onSubmitted?.(); }} />
      )}
    </Region>
  );
}
