import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isAuthError } from "../shared/apiError";
import { groupRecords, workGroupKeys, workRecordTotal, type MyWork, type WorkItem, type WorkKind } from "../my-work/transport";
import { useMyWork } from "../my-work/useMyWork";
import { myWorkQuery } from "../my-work/queries";
import { queueRows, WorkRows, type QueueRow } from "../my-work/WorkTable";
import WorkItemPeek, { opensTaskInPlace, workItemPeekKey, workPeekSearch, type OpenMode } from "../my-work/WorkItemPeek";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { withRequestTimeout } from "../shared/timeouts";
import { waitingAudit } from "./waitingAudit";
import { sessionScopeKey } from "../shared/access";
import { useActionToast } from "../ui/feedback";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { EmptyState, InlineFacts, ListRow, Region, Rows } from "../ui/layout";
import { DividerRowsSkeleton, InlineTextSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { workspaceHref } from "../routes/paths";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { HOME_PREVIEW_LIMIT, LoadedAt, metaLine, useHomeRead } from "./homeReads";
import { ActionLink } from "../ui/layout/ActionLink";

const HEADING_ID = "home-queue-heading";
/** Rows reserved while loading until this device has seen the member's queue once. */
const DEFAULT_QUEUE_ROWS = 3;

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

/** The queue's placeholder: as many list rows as this device last listed, or three bars where it last saw the empty line. */
function QueueSkeleton({ rowCount }: { rowCount: number | undefined }) {
  const label = "Loading your work";
  const count = rowCount ?? DEFAULT_QUEUE_ROWS;
  if (count === 0) return <RegionSkeleton label={label} rows={1} />;
  return <DividerRowsSkeleton label={label} rows={count} />;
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
 * Open work in Home's queue, counted in records as My work counts it (a row of many reviews counts every review), and
 * whether that total is exact. When program management sees the setup checklist directly beneath Needs attention,
 * setup kinds (all in `noDate`, sorting after non-setup kinds by `kind COLLATE "C"`) are omitted from HomeQueue so
 * Home does not duplicate the checklist. If page 1 of `noDate` holds no setup items yet `nextCursor` is non-null,
 * page 2+ may mix non-setup and setup items, so the exact non-setup total is unknown and `exact` is `false`.
 */
function homeQueueSummary(work: MyWork, omitSetup: boolean): { total: number; exact: boolean } {
  if (!omitSetup) return { total: workRecordTotal(work.groups), exact: true };
  const { overdue, waiting, dueToday, dueSoon, upcoming, noDate } = work.groups;
  const visibleNoDateItems = noDate.items.filter((item) => !isSetupWorkKind(item.kind));
  const visibleNoDate = visibleNoDateItems.reduce((sum, item) => sum + item.count, 0);
  const omittedNoDate = noDate.items.length - visibleNoDateItems.length;
  const datedAndWaiting = groupRecords(overdue) + groupRecords(waiting) + groupRecords(dueToday) + groupRecords(dueSoon)
    + groupRecords(upcoming);
  if (omittedNoDate === 0 && noDate.nextCursor !== null) {
    return { total: datedAndWaiting + visibleNoDate, exact: false };
  }
  const visibleNoDateTotal = omittedNoDate > 0 ? visibleNoDate : groupRecords(noDate);
  return { total: datedAndWaiting + visibleNoDateTotal, exact: true };
}

/** How many rows are open and in which order, with the total when known and the first page holds fewer. */
function queueMeta(shown: number, shownRecords: number, total: number, exact: boolean) {
  if (!exact) return `${shown} open · most urgent first`;
  return `${shownRecords < total ? `${shown} of ${total}` : total} open · most urgent first`;
}

/** Reserve a place for each program concern before filling the preview in server urgency order.
 * Keep the same order within the preview and retain the other rows for direct peek links. */
function programPreview(rows: QueueRow[], limit: number) {
  const due = rows.filter((row) => row.group === "dueToday" || row.group === "dueSoon");
  const selected = new Set([
    rows.find((row) => row.group === "overdue"),
    rows.find((row) => row.kind === "connector_attention"),
    rows.find((row) => row.group === "waiting" && row.kind === "review_follow_up"),
    due.find((row) => row.kind === "vendor_certificate") ?? due.find((row) => row.kind === "evidence_request"),
  ].filter((row) => row !== undefined));
  for (const row of rows) {
    if (selected.size >= limit) break;
    selected.add(row);
  }
  return rows.filter((row) => selected.has(row));
}

function YourWork({ work }: { work: MyWork }) {
  const { overdue, dueToday, dueSoon, waiting } = work.groups;
  const todayOnly = work.dueSoonDays === null && dueSoon.total === 0;
  return (
    <InlineFacts>
      <>
        <Text as="span" type="supporting" weight="medium">Your work</Text>{" "}
        <Link href={workspaceHref("my-work", { urgency: "overdue" })} hasUnderline>Overdue {groupRecords(overdue)}</Link>
      </>
      <Link href={workspaceHref("my-work", { urgency: todayOnly ? "due_today" : "due_soon,due_today" })} hasUnderline>
        {todayOnly ? "Due today" : "Due soon"} {groupRecords(dueToday) + groupRecords(dueSoon)}
      </Link>
      <Link href={workspaceHref("my-work", { urgency: "waiting" })} hasUnderline>Waiting {groupRecords(waiting)}</Link>
    </InlineFacts>
  );
}

export default function HomeQueue({
  access,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const program = meets(access, "program_management:workspace");
  const scope = program ? "everyone" : "mine";
  const { data, loadedAt, status, retry } = useMyWork({ access, onAccessChange, scope });
  const mine = useQuery({
    ...myWorkQuery(access),
    enabled: program && status !== "unavailable",
  });
  const audit = useQuery({
    queryKey: ["home-waiting-audit", ...sessionScopeKey(access)],
    enabled: program && status !== "unavailable",
    queryFn: ({ signal }) => waitingAudit(access, withRequestTimeout(signal)),
  });
  const waiting = program && !audit.isError ? audit.data : null;
  const [actionItem, setActionItem] = useState<WorkItem>();
  const toast = useActionToast();
  const peekKey = new URLSearchParams(search).get("peek") || null;
  const onAccessError = useCallback((failure: unknown) => {
    // A refused save stays in its drawer with what was entered while the drawer holds the refusal.
    if (isAuthError(failure)) refuseUnlessDeferred(onAccessChange, failure, () => setActionItem(undefined));
    else {
      setActionItem(undefined);
      onAccessChange(failure instanceof ApiError ? failure : undefined);
    }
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
  const summaryFailed = program && mine.isError;
  // The audit preview is optional. Its failure only hides that row.
  useHomeRead("queue", {
    failed: failed || summaryFailed,
    hasResult: Boolean(data),
    retry: () => {
      if (failed) void retry();
      if (summaryFailed) void mine.refetch();
    },
  });
  const omitSetup = reachesSection(access, "setupChecklist");
  const firstRows = data ? firstPage(data, omitSetup) : [];
  const rows = program ? programPreview(firstRows, HOME_PREVIEW_LIMIT - (waiting ? 1 : 0)) : firstRows.slice(0, HOME_PREVIEW_LIMIT);
  const shown = rows.length;
  const previewSize = shown + (waiting ? 1 : 0);
  // Reveal the queue and its supporting rows together. Cached rows stay visible during refresh.
  const loading = (!data && !failed) || (program && (mine.isLoading || audit.isLoading));
  useEffect(() => {
    if (data && !loading) rememberQueueRows(access, previewSize);
  }, [access, data, loading, previewSize]);
  const peek = (
    <WorkItemPeek
      access={access}
      rows={rows}
      unlistedRows={firstRows.filter((row) => !rows.includes(row))}
      ready={Boolean(data)}
      peekKey={peekKey}
      actionItem={actionItem}
      originLabel="Home · Needs attention"
      onStepPeek={(nextKey) => onNavigateSearch(workPeekSearch(search, nextKey), { replace: true, settled: true })}
      onClosePeek={() => onNavigateSearch(workPeekSearch(search, null), { unwindPeek: true, settled: true })}
      onStartAction={(item) => open(item, "action")}
      onCloseAction={() => setActionItem(undefined)}
      onAccessError={onAccessError}
      onMutated={(message) => {
        toast.done(message);
        void retry();
        if (program) void mine.refetch();
      }}
    />
  );
  // An action drawer that holds a refused save stays with what was entered when the queue withdraws.
  if (status === "unavailable") return actionItem ? peek : null;
  const empty = shown === 0 && !waiting;
  const summary = data ? homeQueueSummary(data, omitSetup) : { total: 0, exact: true };
  return (
    <Region
      title="Needs attention"
      headingId={HEADING_ID}
      meta={!loading && data && metaLine([
        program && "Everyone",
        shown > 0 && <Text as="span" type="supporting" color="secondary">
          {queueMeta(shown, rows.reduce((sum, row) => sum + row.count, 0), summary.total, summary.exact)}
        </Text>,
        failed && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={<ActionLink href={workspaceHref("my-work", program ? { scope } : {})} label="View all" />}
    >
      {loading ? (
        <QueueSkeleton rowCount={rememberedQueueRows(access)} />
      ) : !data ? (
        <Text color="secondary">Not available</Text>
      ) : (
        empty ? (
          <EmptyState variant="first-use" placement="region">Nothing is waiting for you.</EmptyState>
        ) : (
          shown > 0 && <WorkRows
            rows={rows}
            headingId={HEADING_ID}
            asOf={data.asOf}
            access={access}
            showOwner={program}
            onOpen={open}
            activePeekKey={actionItem ? null : peekKey}
          />
        )
      )}
      {!loading && waiting && (
        <Rows aria-label="Audit requests">
          <ListRow
            title={`${waiting.waiting} audit ${waiting.waiting === 1 ? "request" : "requests"} waiting`}
            href={workspaceHref("engagements", { engagement: waiting.id, section: "requests" })}
            meta={<InlineFacts items={[waiting.overdue > 0 && `${waiting.overdue} overdue`, waiting.title]} />}
            metaTitle={waiting.title}
          />
        </Rows>
      )}
      {program && loading && <InlineTextSkeleton label="Loading personal counts" />}
      {!loading && program && (summaryFailed
        ? <Link href={workspaceHref("my-work")} hasUnderline>Your work</Link>
        : mine.data && <YourWork work={mine.data} />)}
      {peek}
    </Region>
  );
}
