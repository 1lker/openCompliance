import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isAuthError } from "../shared/apiError";
import { groupRecords, workGroupKeys, workRecordTotal, type MyWork, type WorkGroupKey, type WorkItem, type WorkKind } from "../my-work/transport";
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
import { ContentStack, CountLinks, EmptyState, InlineRow, ListRow, Region, RowSection, Rows } from "../ui/layout";
import { StatusMark } from "../ui/status/StatusMark";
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
    return Number.isSafeInteger(parsed) ? Math.min(MOST_QUEUE_ROWS, parsed) : undefined;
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
 * Records in the `noDate` group that Home lists, or `null` when that number is not known. When program management sees
 * the setup checklist directly beneath Needs attention, setup kinds (all in `noDate`, sorting after non-setup kinds by
 * `kind COLLATE "C"`) are omitted from HomeQueue so Home does not duplicate the checklist. If page 1 of `noDate` holds
 * no setup items yet `nextCursor` is non-null, page 2+ may mix non-setup and setup items, so the number is unknown.
 */
function listedNoDateRecords(work: MyWork, omitSetup: boolean): number | null {
  const { noDate } = work.groups;
  if (!omitSetup) return groupRecords(noDate);
  const visible = noDate.items.filter((item) => !isSetupWorkKind(item.kind));
  const omitted = noDate.items.length - visible.length;
  if (omitted === 0) return noDate.nextCursor === null ? groupRecords(noDate) : null;
  return visible.reduce((sum, item) => sum + item.count, 0);
}

/**
 * Open work in Home's queue, counted in records as My work counts it (a row of many reviews counts every review), and
 * whether that total is exact: without the omitted setup work, the total counts only the first page of `noDate`.
 */
function homeQueueSummary(work: MyWork, omitSetup: boolean): { total: number; exact: boolean } {
  if (!omitSetup) return { total: workRecordTotal(work.groups), exact: true };
  const { overdue, waiting, dueToday, dueSoon, upcoming, noDate } = work.groups;
  const datedAndWaiting = groupRecords(overdue) + groupRecords(waiting) + groupRecords(dueToday) + groupRecords(dueSoon)
    + groupRecords(upcoming);
  const noDateRecords = listedNoDateRecords(work, omitSetup);
  if (noDateRecords === null) {
    const firstPage = noDate.items.reduce((sum, item) => sum + item.count, 0);
    return { total: datedAndWaiting + firstPage, exact: false };
  }
  return { total: datedAndWaiting + noDateRecords, exact: true };
}

/** One section of the queue: a group of My work, or one kind of the program's issues, whichever group holds them. */
type QueueSection = {
  key: "overdue" | "due" | IssueSection["key"] | "waiting" | "later";
  label: string;
  /** Every record the section stands for, or `null` when that number is not known. */
  count: number | null;
  /** The section's rows on the server's first page, most urgent first. */
  rows: QueueRow[];
  /** The row the section lists first when the budget leaves it one: its first, unless the section names another. */
  keep?: QueueRow;
  open: boolean;
  /** My work (or Connectors) listing the whole section. */
  href: string;
};

function records(rows: readonly QueueRow[]) {
  return rows.reduce((sum, row) => sum + row.count, 0);
}

/**
 * The program's issues: each kind has an open section of its own, so the folded Waiting group, which holds them, never
 * hides one. An issue with a due date stays in the group its date puts it in. The section's link opens the waiting group
 * of My work for its kind.
 */
const ISSUE_SECTIONS = [
  { key: "connections", label: "Connections", kind: "connector_attention" },
  { key: "failedChecks", label: "Failed checks", kind: "failed_check" },
  { key: "insufficientEvidence", label: "Insufficient evidence", kind: "insufficient_evidence" },
  { key: "followUps", label: "Auditor follow-ups", kind: "review_follow_up" },
] as const;
type IssueSection = (typeof ISSUE_SECTIONS)[number];
const ISSUE_KINDS: readonly WorkKind[] = ISSUE_SECTIONS.map((section) => section.kind);

/**
 * The most rows Needs attention can list: Overdue lists the preview limit, each later open section (due work and the
 * issue sections) at least one, and the audit requests row is its own.
 */
const MOST_QUEUE_ROWS = HOME_PREVIEW_LIMIT + 1 + ISSUE_SECTIONS.length + 1;

/**
 * The queue as My work groups it (DESIGN.md pattern 4). Overdue and due work are open; a connection that needs a look,
 * a failed check, a check with insufficient evidence and an auditor follow-up each have their own open section, so a folded group never hides one; the
 * rest of the waiting work and later work are folded. Each count is the group's whole total less the issues listed
 * apart; Later has no count when the total of work with no date is not known, and an issue section has none when the
 * waiting group holds more than its first page, because the rows read cannot be told to be all of that kind.
 * Sections with no rows are left out.
 */
function queueSections(work: MyWork, firstRows: QueueRow[], omitSetup: boolean, program: boolean): QueueSection[] {
  const scope: Record<string, string> = program ? { scope: "everyone" } : {};
  const isIssue = (row: QueueRow) => row.group === "waiting" && ISSUE_KINDS.includes(row.kind);
  const issues = firstRows.filter(isIssue);
  const of = (groups: readonly WorkGroupKey[]) => firstRows.filter((row) => groups.includes(row.group) && !isIssue(row));
  const count = (groups: readonly WorkGroupKey[]) => {
    let total = 0;
    for (const group of groups) {
      const groupTotal = group === "noDate" ? listedNoDateRecords(work, omitSetup) : groupRecords(work.groups[group]);
      if (groupTotal === null) return null;
      total += groupTotal;
    }
    return total - records(issues.filter((row) => groups.includes(row.group)));
  };
  const todayOnly = work.dueSoonDays === null && work.groups.dueSoon.total === 0;
  const due: readonly WorkGroupKey[] = ["dueToday", "dueSoon"];
  const later: readonly WorkGroupKey[] = ["upcoming", "noDate"];
  const dueRows = of(due);
  const sections: QueueSection[] = [
    {
      key: "overdue",
      label: "Overdue",
      count: count(["overdue"]),
      rows: of(["overdue"]),
      open: true,
      href: workspaceHref("my-work", { ...scope, urgency: "overdue" }),
    },
    {
      key: "due",
      label: todayOnly ? "Due today" : "Due soon",
      count: count(due),
      rows: dueRows,
      // A due vendor certificate keeps its place, else a due evidence request: the work a person is waiting on.
      keep: dueRows.find((row) => row.kind === "vendor_certificate") ?? dueRows.find((row) => row.kind === "evidence_request"),
      open: true,
      href: workspaceHref("my-work", { ...scope, urgency: todayOnly ? "due_today" : "due_soon,due_today" }),
    },
    ...ISSUE_SECTIONS.map((issue): QueueSection => {
      const rows = issues.filter((row) => row.kind === issue.kind);
      return {
        key: issue.key,
        label: issue.label,
        count: work.groups.waiting.nextCursor === null ? records(rows) : null,
        rows,
        open: true,
        href: issue.kind === "connector_attention"
          ? workspaceHref("connectors")
          : workspaceHref("my-work", { ...scope, urgency: "waiting", kind: issue.kind }),
      };
    }),
    {
      key: "waiting",
      label: "Waiting",
      count: count(["waiting"]),
      rows: of(["waiting"]),
      open: false,
      href: workspaceHref("my-work", { ...scope, urgency: "waiting" }),
    },
    {
      key: "later",
      label: "Later",
      count: count(later),
      rows: of(later),
      open: false,
      href: workspaceHref("my-work", { ...scope, urgency: "no_date,upcoming" }),
    },
  ];
  return sections.filter((section) => section.rows.length > 0);
}

/**
 * Which rows each section lists, filled in priority order. The open sections come first: Overdue lists up to Home's
 * preview limit, and each later open section lists what is left of it, at least one row, so a section is never left
 * without a row of its own. The row a section keeps is always listed, then the others in the server's order; the rows
 * are listed in that order. A folded section lists up to the limit itself when opened.
 */
function sectionRows(sections: readonly QueueSection[], limit: number): QueueRow[][] {
  let left = limit;
  return sections.map((section) => {
    if (!section.open) return section.rows.slice(0, limit);
    const size = Math.max(1, Math.min(section.rows.length, left));
    left = Math.max(0, left - size);
    const chosen = new Set<QueueRow>();
    const first = section.keep ?? section.rows[0];
    if (first) chosen.add(first);
    for (const row of section.rows) {
      if (chosen.size >= size) break;
      chosen.add(row);
    }
    return section.rows.filter((row) => chosen.has(row));
  });
}

/** A section that lists fewer records than it counts ends with a link to the rest, by their number when known. */
function MoreLink({ section, listed }: { section: QueueSection; listed: readonly QueueRow[] }) {
  if (section.count === null) return <ActionLink href={section.href} label="More in My work" />;
  const more = section.count - records(listed);
  return more > 0 ? <ActionLink href={section.href} label={`${more} more`} /> : null;
}

/** The member's own counts beside the team's queue, each above zero a link to its group in My work (Mine). */
function YourWork({ work }: { work: MyWork }) {
  const { overdue, dueToday, dueSoon, waiting } = work.groups;
  const todayOnly = work.dueSoonDays === null && dueSoon.total === 0;
  const label = (text: string) => <Text color="secondary">{text}</Text>;
  return (
    <InlineRow>
      <Text type="supporting" weight="medium" color="secondary">Assigned to you</Text>
      <CountLinks
        aria-label="Assigned to you"
        items={[
          { id: "overdue", label: label("Overdue"), count: groupRecords(overdue), href: workspaceHref("my-work", { urgency: "overdue" }) },
          {
            id: "due",
            label: label(todayOnly ? "Due today" : "Due soon"),
            count: groupRecords(dueToday) + groupRecords(dueSoon),
            href: workspaceHref("my-work", { urgency: todayOnly ? "due_today" : "due_soon,due_today" }),
          },
          { id: "waiting", label: label("Waiting"), count: groupRecords(waiting), href: workspaceHref("my-work", { urgency: "waiting" }) },
        ]}
      />
    </InlineRow>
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
  const sections = data ? queueSections(data, firstRows, omitSetup, program) : [];
  const listed = sectionRows(sections, HOME_PREVIEW_LIMIT);
  const rows = listed.flat();
  const openRows = sections.reduce((sum, section, index) => sum + (section.open ? listed[index]!.length : 0), 0);
  const previewSize = openRows + (waiting ? 1 : 0);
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
  const empty = sections.length === 0 && !waiting;
  const summary = data ? homeQueueSummary(data, omitSetup) : { total: 0, exact: true };
  const section = (index: number) => {
    const { key, label, count, open: isOpen } = sections[index]!;
    const sectionListed = listed[index]!;
    // A folded section opens on arrival when the peek in the address is one of its rows.
    const holdsPeek = peekKey !== null && sectionListed.some((row) => workItemPeekKey(row) === peekKey);
    return (
      <RowSection key={key} label={label} count={count ?? undefined} defaultIsOpen={isOpen || holdsPeek}>
        <WorkRows
          rows={sectionListed}
          headingId={HEADING_ID}
          asOf={data!.asOf}
          access={access}
          showOwner={program}
          onOpen={open}
          activePeekKey={actionItem ? null : peekKey}
        />
        <MoreLink section={sections[index]!} listed={sectionListed} />
      </RowSection>
    );
  };
  const indexes = sections.map((_, index) => index);
  return (
    <Region
      title="Needs attention"
      headingId={HEADING_ID}
      meta={!loading && data && metaLine([
        program && "Everyone",
        summary.exact && summary.total > 0 && `${summary.total} open`,
        failed && loadedAt && <LoadedAt value={loadedAt} />,
      ])}
      actions={<ActionLink href={workspaceHref("my-work", program ? { scope } : {})} label="View all" />}
    >
      {loading ? (
        <QueueSkeleton rowCount={rememberedQueueRows(access)} />
      ) : !data ? (
        <Text color="secondary">Not available</Text>
      ) : empty ? (
        <EmptyState variant="first-use" placement="region">Nothing is waiting for you.</EmptyState>
      ) : (
        <ContentStack>
          {indexes.filter((index) => sections[index]!.open).map(section)}
          {waiting && (
            <RowSection label="Audit requests" count={waiting.waiting}>
              <Rows aria-label="Audit requests">
                <ListRow
                  title={waiting.title}
                  href={workspaceHref("engagements", { engagement: waiting.id, section: "requests" })}
                  meta={`${waiting.waiting} ${waiting.waiting === 1 ? "request" : "requests"} waiting`}
                  status={waiting.overdue > 0 ? <StatusMark form="attention" label={`${waiting.overdue} overdue`} /> : undefined}
                />
              </Rows>
            </RowSection>
          )}
          {indexes.filter((index) => !sections[index]!.open).map(section)}
        </ContentStack>
      )}
      {program && loading && <InlineTextSkeleton label="Loading personal counts" />}
      {!loading && program && (summaryFailed
        ? <Link href={workspaceHref("my-work")} hasUnderline>Assigned to you</Link>
        : mine.data && <YourWork work={mine.data} />)}
      {peek}
    </Region>
  );
}
