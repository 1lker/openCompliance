import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { workGroupKeys, workTotal, type MyWork, type WorkItem, type WorkKind } from "../my-work/transport";
import { useMyWork } from "../my-work/useMyWork";
import { askedDescription } from "../my-work/askedDescription";
import { queueRows, WorkTable } from "../my-work/MyWork";
import WorkItemPeek, { opensTaskInPlace, workItemPeekKey, workPeekSearch, type OpenMode } from "../my-work/WorkItemPeek";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { sessionScopeKey } from "../shared/access";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/layout";
import { DividerRowsSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { views } from "../workspace-nav";
import { reachesSection } from "../workspace-session/capabilities";
import { HOME_PREVIEW_LIMIT, LoadedAt, metaLine, useHomeRead } from "./homeReads";

const HEADING_ID = "home-queue-heading";
/** Rows reserved while loading until this device has seen the member's queue once. */
const DEFAULT_QUEUE_ROWS = 3;
const MAX_SKELETON_ROWS_NARROW = 16;

function queueRowsKey(access: WorkspaceAccess) {
  return `open-compliance.home-queue-rows:${sessionScopeKey(access).join("|")}`;
}

/** Last row count rendered for this member on this device, so returning to Home avoids a layout jump. Counts stored before the preview was capped are clamped. */
function rememberedQueueRows(access: WorkspaceAccess): number | undefined {
  try {
    const raw = window.localStorage.getItem(queueRowsKey(access));
    if (raw === null || !/^\d+$/.test(raw)) return undefined;
    const parsed = Number(raw);
    return Number.isSafeInteger(parsed) ? Math.min(HOME_PREVIEW_LIMIT, parsed) : undefined;
  } catch {
    return undefined;
  }
}

function rememberQueueRows(access: WorkspaceAccess, count: number) {
  try {
    window.localStorage.setItem(queueRowsKey(access), String(count));
  } catch {
    // Without storage, Home falls back to the preview skeleton height.
  }
}

/** Maps a narrow queue row count to `RegionSkeleton` bars (48 px stride) matching the stacked `WorkTable` height. */
function narrowQueueSkeletonRows(count: number): number {
  const bars = Math.round((36 + 136 * count + 8) / 48);
  return Math.min(MAX_SKELETON_ROWS_NARROW, Math.max(2, bars));
}

/**
 * The queue's placeholder: the `WorkTable` it stands for, as many rows as this device last listed. On a wide screen it
 * is the table's heading row and two-line rows; stacked below 640 px, the estimate of the stacked rows; three bars where
 * this device last saw the empty state.
 */
function QueueSkeleton({ rowCount, narrow }: { rowCount: number | undefined; narrow: boolean }) {
  const label = "Loading your work";
  const count = rowCount ?? DEFAULT_QUEUE_ROWS;
  if (count === 0) return <RegionSkeleton label={label} rows={3} />;
  if (narrow) return <RegionSkeleton label={label} rows={narrowQueueSkeletonRows(count)} />;
  return <DividerRowsSkeleton kind="log" label={label} rows={count} header />;
}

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
 * Total items shown in Home's queue, and whether that total is exact. When program management sees
 * the setup checklist directly beneath Needs attention, setup kinds (all in `noDate`, sorting after
 * non-setup kinds by `kind COLLATE "C"`) are omitted from HomeQueue so Home does not duplicate the
 * checklist. If page 1 of `noDate` holds no setup items yet `nextCursor` is non-null, page 2+ may
 * mix non-setup and setup items, so the exact non-setup total is unknown and `exact` is `false`.
 */
function homeQueueSummary(work: MyWork, omitSetup: boolean): { total: number; exact: boolean } {
  if (!omitSetup) return { total: workTotal(work.groups), exact: true };
  const { overdue, waiting, dueSoon, upcoming, noDate } = work.groups;
  const visibleNoDate = noDate.items.filter((item) => !isSetupWorkKind(item.kind)).length;
  const omittedNoDate = noDate.items.length - visibleNoDate;
  const datedAndWaiting = overdue.total + waiting.total + dueSoon.total + upcoming.total;
  if (omittedNoDate === 0 && noDate.nextCursor !== null) {
    return { total: datedAndWaiting + visibleNoDate, exact: false };
  }
  const visibleNoDateTotal = omittedNoDate > 0 ? visibleNoDate : noDate.total;
  return { total: datedAndWaiting + visibleNoDateTotal, exact: true };
}

/** How many rows are open and in which order, with the total when known and the first page holds fewer. */
function queueMeta(shown: number, total: number, exact: boolean) {
  if (!exact) return `Showing ${shown} open · most urgent first`;
  return `${shown < total ? `Showing ${shown} of ${total}` : total} open · most urgent first`;
}

/**
 * What needs the operator: the most urgent rows of the same query My work reads, so Home and My work
 * list the same work in the same order. Home previews the first `HOME_PREVIEW_LIMIT` rows with the open
 * total and `View all`; each row carries its own action. A `?peek=` link to an open item further down the same
 * first page still opens its peek, without stepping to rows the preview does not list.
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
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const { data, loadedAt, status, retry } = useMyWork({ access, onAccessChange });
  const narrow = useIsNarrow();
  const [actionItem, setActionItem] = useState<WorkItem>();
  const toast = useActionToast();
  const peekKey = new URLSearchParams(search).get("peek") || null;
  const onAccessError = useCallback((failure: unknown) => {
    setActionItem(undefined);
    onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);
  const open = useCallback((item: WorkItem, mode: OpenMode = "peek") => {
    toast.clearFailures();
    if (mode === "action" || opensTaskInPlace(item, access)) {
      if (peekKey !== null) {
        onNavigateSearch(workPeekSearch(search, null), { unwindPeek: true, settled: true });
      }
      setActionItem(item);
      return;
    }
    setActionItem(undefined);
    onNavigateSearch(workPeekSearch(search, workItemPeekKey(item)), {
      replace: peekKey !== null,
      settled: true,
    });
  }, [access, onNavigateSearch, peekKey, search, toast]);

  // A failed read is the page's one banner; this section keeps its earlier rows with the time they were loaded, or says it has none.
  const failed = status === "error";
  useHomeRead("queue", { failed, hasResult: Boolean(data), retry });
  const omitSetup = reachesSection(access, "setupChecklist");
  const firstRows = data ? firstPage(data, omitSetup) : [];
  const rows = firstRows.slice(0, HOME_PREVIEW_LIMIT);
  const shown = rows.length;
  useEffect(() => {
    if (data) rememberQueueRows(access, shown);
  }, [access, data, shown]);
  if (status === "unavailable") return null;
  const summary = data ? homeQueueSummary(data, omitSetup) : { total: 0, exact: true };
  const asked = data ? (omitSetup ? data.asked.filter((kind) => !isSetupWorkKind(kind)) : data.asked) : [];
  return (
    <Region
      title="Needs attention"
      headingId={HEADING_ID}
      meta={data && metaLine([
        shown > 0 && queueMeta(shown, summary.total, summary.exact),
        failed && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={<Link href={views["my-work"].href} color="secondary">View all</Link>}
    >
      {!data ? (
        failed ? (
          <Text color="secondary">Not available</Text>
        ) : (
          <QueueSkeleton rowCount={rememberedQueueRows(access)} narrow={narrow} />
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
          <WorkTable
            rows={rows}
            headingId={HEADING_ID}
            asOf={data.asOf}
            access={access}
            onOpen={open}
            activePeekKey={actionItem ? null : peekKey}
          />
        )
      )}
      <WorkItemPeek
        access={access}
        rows={rows}
        unlistedRows={firstRows.slice(HOME_PREVIEW_LIMIT)}
        ready={Boolean(data)}
        peekKey={peekKey}
        actionItem={actionItem}
        originLabel="Home · Needs attention"
        onStepPeek={(nextKey) => onNavigateSearch(workPeekSearch(search, nextKey), { replace: true, settled: true })}
        onClosePeek={() => onNavigateSearch(workPeekSearch(search, null), { unwindPeek: true, settled: true })}
        onStartAction={(item) => open(item, "action")}
        onCloseAction={() => setActionItem(undefined)}
        onAccessError={onAccessError}
        onMutated={(message, submitted) => {
          toast.done(message);
          retry();
          if (submitted) onSubmitted?.();
        }}
      />
    </Region>
  );
}
