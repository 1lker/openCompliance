import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { workGroupKeys, workTotal, type MyWork, type WorkItem } from "../my-work/transport";
import { useMyWork } from "../my-work/useMyWork";
import { askedDescription, queueRows, WorkTable } from "../my-work/MyWork";
import RemediationTaskDrawer from "../remediation/RemediationTaskDrawer";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import { views } from "../workspace-nav";
import { LoadedAt, metaLine, useHomeRead } from "./homeReads";

const HEADING_ID = "home-queue-heading";
const PENDING_ROWS = [0, 1, 2];

/** The first page of every group of My work, in the order My work lists them: the most urgent first. */
function firstPage(work: MyWork) {
  return workGroupKeys.flatMap((key) => queueRows(work.groups[key].items, key));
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
  const rows = data ? firstPage(data) : [];
  const shown = rows.length;
  return (
    <Region
      title="Needs attention"
      headingId={HEADING_ID}
      meta={data && metaLine([
        shown > 0 && queueMeta(shown, workTotal(data.groups)),
        failed && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={<Link href={views["my-work"].href} hasUnderline>View all</Link>}
    >
      {!data ? (
        failed ? (
          <Text type="body" color="secondary">Not available</Text>
        ) : (
          <VStack gap={2} aria-busy="true" aria-label="Loading your work">
            {PENDING_ROWS.map((row) => <Skeleton key={row} height="var(--spacing-10)" />)}
          </VStack>
        )
      ) : (
        shown === 0 ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="Nothing is waiting for you"
            description={askedDescription(data.asked, access.role)}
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
