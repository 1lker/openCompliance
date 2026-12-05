import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import RequestSubmissionDrawer from "../controls/RequestSubmissionDrawer";
import { workGroupKeys, workTotal, type MyWork, type WorkItem } from "../my-work/transport";
import { useMyWork } from "../my-work/useMyWork";
import { queueRows, WorkTable } from "../my-work/MyWork";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import { views } from "../workspace-nav";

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

  if (status === "unavailable") return null;
  const rows = data ? firstPage(data) : [];
  const shown = rows.length;
  return (
    <Region
      title="Needs attention"
      headingId={HEADING_ID}
      meta={data && shown > 0 ? queueMeta(shown, workTotal(data.groups)) : undefined}
      actions={<Link href={views["my-work"].href} hasUnderline>View all</Link>}
    >
      {!data ? (
        status === "error" ? (
          <Banner status="error" role="alert" title="Could not load your work" endContent={<Button label="Retry" onClick={retry} />} />
        ) : (
          <VStack gap={2} aria-busy="true" aria-label="Loading your work">
            {PENDING_ROWS.map((row) => <Skeleton key={row} height="var(--spacing-10)" />)}
          </VStack>
        )
      ) : (
        <>
          {status === "error" && loadedAt && (
            <Banner
              status="warning"
              role="status"
              title="Your work could not be refreshed"
              description={<>Showing results loaded at <DateText value={loadedAt} withTime />.</>}
              endContent={<Button label="Retry" onClick={retry} />}
            />
          )}
          {shown === 0 ? (
            <EmptyState
              isCompact
              headingLevel={3}
              title="Nothing is waiting for you"
              description="Failed checks, overdue reviews and requests, policy approvals, records without an owner and connections that need attention appear here."
            />
          ) : (
            <WorkTable rows={rows} headingId={HEADING_ID} asOf={data.asOf} access={access} onOpen={open} />
          )}
        </>
      )}
      {opened?.parentId && (
        <RequestSubmissionDrawer access={access} controlId={opened.parentId} requestId={opened.id}
          onClose={() => setOpened(undefined)} onAccessError={onAccessError}
          onSubmitted={(message) => { setOpened(undefined); toast.done(message); retry(); onSubmitted?.(); }} />
      )}
    </Region>
  );
}
