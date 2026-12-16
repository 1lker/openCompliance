import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { isAuthError } from "../shared/apiError";
import { groupRecords, workGroupKeys, workRecordTotal, type MyWork, type WorkGroupKey, type WorkItem, type WorkKind } from "../my-work/transport";
import { useMyWork } from "../my-work/useMyWork";
import { queueRows, WorkRows, type QueueRow } from "../my-work/WorkTable";
import WorkItemPeek, { opensTaskInPlace, workItemPeekKey, workPeekSearch, type OpenMode } from "../my-work/WorkItemPeek";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { withRequestTimeout } from "../shared/timeouts";
import { waitingAudit } from "./waitingAudit";
import { sessionScopeKey } from "../shared/access";
import { useActionToast } from "../ui/feedback";
import { refuseUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { EmptyState, HomeGroup, HomePanel, HomeStack, ListRow, Rows, UrgencyText } from "../ui/layout";
import { DividerRowsSkeleton, RegionSkeleton } from "../ui/states/PageSkeleton";
import { workspaceHref } from "../routes/paths";
import { meets, reachesSection } from "../workspace-session/capabilities";
import { HOME_PREVIEW_LIMIT, LoadedAt, useHomeRead } from "./homeReads";
import { ActionLink } from "../ui/layout/ActionLink";

const t = i18n.getFixedT(null, "shell-home");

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
  const label = t("home.loadingYourWork");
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
  { key: "connections", get label() { return t("home.connections"); }, kind: "connector_attention" },
  { key: "failedChecks", get label() { return t("home.failedChecks"); }, kind: "failed_check" },
  { key: "insufficientEvidence", get label() { return t("shell.insufficientEvidence"); }, kind: "insufficient_evidence" },
  { key: "followUps", get label() { return t("home.auditorFollowUps"); }, kind: "review_follow_up" },
] as const;
type IssueSection = (typeof ISSUE_SECTIONS)[number];
const ISSUE_KINDS: readonly WorkKind[] = ISSUE_SECTIONS.map((section) => section.kind);

/** How many rows each open group of Needs attention lists before its link to the rest. */
const GROUP_LIMIT = 3;

/**
 * The most rows Needs attention can list: each open section (overdue, due work and the issue sections) its group
 * limit, and the audit requests row is its own.
 */
const MOST_QUEUE_ROWS = GROUP_LIMIT * (2 + ISSUE_SECTIONS.length) + 1;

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
      label: t("home.overdue"),
      count: count(["overdue"]),
      rows: of(["overdue"]),
      open: true,
      href: workspaceHref("my-work", { ...scope, urgency: "overdue" }),
    },
    {
      key: "due",
      label: todayOnly ? t("home.dueToday") : t("home.dueSoon"),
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
      label: t("home.waiting"),
      count: count(["waiting"]),
      rows: of(["waiting"]),
      open: false,
      href: workspaceHref("my-work", { ...scope, urgency: "waiting" }),
    },
    {
      key: "later",
      label: t("home.later"),
      count: count(later),
      rows: of(later),
      open: false,
      href: workspaceHref("my-work", { ...scope, urgency: "no_date,upcoming" }),
    },
  ];
  return sections.filter((section) => section.rows.length > 0);
}

/**
 * Which rows each section lists: an open section its first rows up to the group limit, always with the row it keeps;
 * a folded section up to Home's preview limit when opened. Rows keep the server's order.
 */
function sectionRows(sections: readonly QueueSection[]): QueueRow[][] {
  return sections.map((section) => {
    if (!section.open) return section.rows.slice(0, HOME_PREVIEW_LIMIT);
    const chosen = new Set<QueueRow>();
    const first = section.keep ?? section.rows[0];
    if (first) chosen.add(first);
    for (const row of section.rows) {
      if (chosen.size >= GROUP_LIMIT) break;
      chosen.add(row);
    }
    return section.rows.filter((row) => chosen.has(row));
  });
}

/** A section that lists fewer records than it counts ends with a link to the rest, by their number when known. */
function MoreLink({ section, listed }: { section: QueueSection; listed: readonly QueueRow[] }) {
  if (section.count === null) return <ActionLink href={section.href} label={t("home.moreInMyWork")} />;
  const more = section.count - records(listed);
  return more > 0 ? <ActionLink href={section.href} label={t("home.more", { more: formatCount(more) })} /> : null;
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
  // The audit preview is optional. Its failure only hides that row.
  useHomeRead("queue", {
    failed,
    hasResult: Boolean(data),
    retry: () => void retry(),
  });
  const omitSetup = reachesSection(access, "setupChecklist");
  const firstRows = data ? firstPage(data, omitSetup) : [];
  const sections = data ? queueSections(data, firstRows, omitSetup, program) : [];
  const listed = sectionRows(sections);
  const rows = listed.flat();
  const openRows = sections.reduce((sum, section, index) => sum + (section.open ? listed[index]!.length : 0), 0);
  const previewSize = openRows + (waiting ? 1 : 0);
  // Reveal the queue and its supporting rows together. Cached rows stay visible during refresh.
  const loading = (!data && !failed) || (program && audit.isLoading);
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
      originLabel={t("home.homeNeedsAttention")}
      onStepPeek={(nextKey) => onNavigateSearch(workPeekSearch(search, nextKey), { replace: true, settled: true })}
      onClosePeek={() => onNavigateSearch(workPeekSearch(search, null), { unwindPeek: true, settled: true })}
      onStartAction={(item) => open(item, "action")}
      onCloseAction={() => setActionItem(undefined)}
      onAccessError={onAccessError}
      onMutated={(message) => {
        toast.done(message);
        void retry();
      }}
    />
  );
  // An action drawer that holds a refused save stays with what was entered when the queue withdraws.
  if (status === "unavailable") return actionItem ? peek : null;
  const empty = sections.length === 0 && !waiting;
  const section = (index: number) => {
    const { key, label, count, open: isOpen } = sections[index]!;
    const sectionListed = listed[index]!;
    // A folded section opens on arrival when the peek in the address is one of its rows.
    const holdsPeek = peekKey !== null && sectionListed.some((row) => workItemPeekKey(row) === peekKey);
    return (
      <HomeGroup
        key={key}
        label={label}
        count={count ?? undefined}
        tone={key === "overdue" ? "danger" : key === "due" ? "attention" : "neutral"}
        defaultIsOpen={isOpen || holdsPeek}
        framed={isOpen}
        footer={<MoreLink section={sections[index]!} listed={sectionListed} />}
      >
        <WorkRows
          rows={sectionListed}
          headingId={HEADING_ID}
          asOf={data!.asOf}
          access={access}
          showOwner={program}
          onOpen={open}
          activePeekKey={actionItem ? null : peekKey}
          isHome
        />
      </HomeGroup>
    );
  };
  const indexes = sections.map((_, index) => index);
  const opened = indexes.filter((index) => sections[index]!.open);
  // The dated groups (late, due) come before the audit's requests; the checks and connections to fix after them.
  const dated = opened.filter((index) => sections[index]!.key === "overdue" || sections[index]!.key === "due");
  const undated = opened.filter((index) => !dated.includes(index));
  const folded = indexes.filter((index) => !sections[index]!.open);
  const summary = data ? homeQueueSummary(data, omitSetup) : { total: 0, exact: false };
  return (
    <HomeStack
      title={t("home.needsAttention")}
      headingId={HEADING_ID}
      meta={failed && loadedAt ? <LoadedAt value={loadedAt} /> : undefined}
      actions={(
        <ActionLink
          href={workspaceHref("my-work", program ? { scope } : {})}
          label={!loading && summary.exact && summary.total > 0 ? t("home.all", { total: formatCount(summary.total) }) : t("home.viewAll")}
        />
      )}
    >
      {loading ? (
        <HomePanel><QueueSkeleton rowCount={rememberedQueueRows(access)} /></HomePanel>
      ) : !data ? (
        <HomePanel><Text color="secondary">{t("setup.notAvailable")}</Text></HomePanel>
      ) : empty ? (
        <HomePanel><EmptyState variant="first-use" placement="region">{t("home.nothingIsWaitingForYou")}</EmptyState></HomePanel>
      ) : (
        <>
          {dated.map(section)}
          {waiting && (
            <HomeGroup label={t("home.auditRequests")} count={waiting.waiting} framed>
              <Rows aria-label={t("home.auditRequests")}>
                <ListRow
                  title={waiting.title}
                  href={workspaceHref("engagements", { engagement: waiting.id, section: "requests" })}
                  meta={<Text type="supporting" color="secondary">{t("home.waitingRequests", { count: waiting.waiting, value: formatCount(waiting.waiting) })}</Text>}
                  status={waiting.overdue > 0 ? <UrgencyText tone="danger">{t("home.late", { total: formatCount(waiting.overdue) })}</UrgencyText> : undefined}
                />
              </Rows>
            </HomeGroup>
          )}
          {undated.map(section)}
          {folded.length > 0 && <HomePanel isFlush>{folded.map(section)}</HomePanel>}
        </>
      )}
      {peek}
    </HomeStack>
  );
}
