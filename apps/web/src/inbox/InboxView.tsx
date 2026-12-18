import { i18n } from "../i18n";
import { useTranslation, Trans } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { inboxTitle } from "./inboxTitle";
import { categoryText } from "../notifications/NotificationChoices";
import { notificationCategories, type NotificationCategory } from "../notifications/choicesTransport";
import type { WorkspaceRouteSession } from "../routes/workspaceRouteContext";
import { hrefForViewSearch, viewPaths } from "../routes/paths";
import { isAuthError } from "../shared/apiError";
import { useIsCompact } from "../ui/breakpoints";
import { DateText, RelativeTime } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatCount, parseInstant } from "../ui/format";
import {
  ActionLink, Actions, ContentStack, DetailPane, EmptyState, InlineFacts, ListRow, Page, PageFailure,
  PaneHeader, RowSection, Rows, SplitView,
} from "../ui/layout";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { InboxScopeError, inboxKeys, markRead, readInbox, type InboxItem, type InboxPage } from "./transport";

const t = i18n.getFixedT(null, "shell-home");

function categoryLabel(category: string): string {
  return (notificationCategories as readonly string[]).includes(category)
    ? categoryText[category as NotificationCategory].label
    : t("notifications.notification");
}

type InboxSection = "new" | "today" | "yesterday" | "older";

const SECTION_ORDER: readonly InboxSection[] = ["new", "today", "yesterday", "older"];

const SECTION_LABELS: Record<InboxSection, string> = {
  get new() { return t("inbox.new"); },
  get today() { return t("inbox.earlierToday"); },
  get yesterday() { return t("home.yesterday"); },
  get older() { return t("inbox.older"); },
};

/** The event one collection run records once per check it found failed. */
const RUN_EVENT = "check_failed";

/** One row of the list: a single event, or the failed checks of one collection run. */
type InboxEntry = { key: string; newest: InboxItem; items: InboxItem[] };

/**
 * Folds the failed checks of one collection run into one entry, at the place of the newest of them. The inbox item
 * names no run, and sources collected together each write their own items, so a run is the checks recorded in the
 * same minute. Everything else stays an entry of its own.
 */
function groupRuns(items: InboxItem[]): InboxEntry[] {
  const entries: InboxEntry[] = [];
  const runs = new Map<string, InboxEntry>();
  for (const item of items) {
    const run = item.event === RUN_EVENT ? `run:${item.createdAt.slice(0, 16)}` : undefined;
    const known = run === undefined ? undefined : runs.get(run);
    if (known) {
      known.items.push(item);
      continue;
    }
    const entry = { key: run ?? `item:${item.id}`, newest: item, items: [item] };
    if (run !== undefined) runs.set(run, entry);
    entries.push(entry);
  }
  return entries;
}

/** How many failed checks an item stands for: the server already writes one item for the checks one source failed together. */
function failedChecks(item: InboxItem): number {
  const counted = /^(\d+) checks failed/.exec(item.title);
  return counted ? Number(counted[1]) : 1;
}

/** Where a run of failed checks opens: the failed results, as the count on Home and the email for the run do. */
const FAILED_CHECKS_PATH = "/evidence?result=failed";

/** The midnight that starts the viewer's own day, `daysBack` days before `now`. */
function startOfLocalDay(now: number, daysBack: number): number {
  const day = new Date(now);
  day.setHours(0, 0, 0, 0);
  day.setDate(day.getDate() - daysBack);
  return day.getTime();
}

/** An entry with an unread event is New, a failed run included; the rest go by the day of their newest event in the viewer's time zone. */
function inboxSection(entry: InboxEntry, now: number): InboxSection {
  if (entry.items.some((item) => item.readAt === null)) return "new";
  const at = parseInstant(entry.newest.createdAt)?.getTime();
  if (at === undefined) return "older";
  if (at >= startOfLocalDay(now, 0)) return "today";
  return at >= startOfLocalDay(now, 1) ? "yesterday" : "older";
}

function runTitle(entry: InboxEntry) {
  const count = entry.items.reduce((sum, item) => sum + failedChecks(item), 0);
  return t("inbox.failed", { count, value: formatCount(count) });
}

type InboxProps = Pick<WorkspaceRouteSession, "search" | "onNavigateSearch"> & { access: WorkspaceAccess };

export default function InboxView({ access, search, onNavigateSearch }: InboxProps) {
  const compact = useIsCompact();
  const params = new URLSearchParams(search);
  const selection = compact ? null : params.get("item");
  const selectedId = Number(selection?.match(/^(?:run:)?([1-9]\d*)$/)?.[1]);
  const isRun = selection?.startsWith("run:");
  const { t } = useTranslation("shell-home");
  const queryClient = useQueryClient();
  const router = useRouter();
  const toast = useActionToast();
  const [shownRuns, setShownRuns] = useState<ReadonlySet<string>>(new Set());
  const inbox = useInfiniteQuery({
    queryKey: inboxKeys.page(access, null),
    queryFn: ({ pageParam, signal }) => readInbox(access, pageParam, signal),
    initialPageParam: null as number | null,
    getNextPageParam: (last: InboxPage) => last.nextBefore ?? undefined,
    refetchOnWindowFocus: true,
  });

  const read = useMutation({
    mutationFn: (input: { ids: number[] } | { all: true }) => markRead(access, input, new AbortController().signal),
    onSuccess: (unread) => {
      queryClient.setQueryData(inboxKeys.unread(access), unread);
      void queryClient.invalidateQueries({ queryKey: inboxKeys.page(access, null) });
    },
  });

  const retry = () => { void inbox.refetch(); };
  const refreshFailed = inbox.isRefetchError;
  const items = inbox.data?.pages.flatMap((page) => page.items) ?? [];
  const unread = inbox.data?.pages[0]?.unread ?? 0;
  const now = Date.now();
  const entries = groupRuns(items);
  const selectedEntry = entries.find((entry) => entry.items.some((item) => item.id === selectedId));
  const selected = selectedEntry?.items.find((item) => item.id === selectedId);
  // A link to a row reached through Show older must also work on a fresh load. IDs descend across pages.
  const before = inbox.data?.pages.at(-1)?.nextBefore;
  const needsOlder = Number.isSafeInteger(selectedId) && before != null && selectedId < before && !selected;
  const { fetchNextPage, isFetching, isError } = inbox;
  useEffect(() => {
    if (needsOlder && !isFetching && !isError) void fetchNextPage();
  }, [needsOlder, before, isFetching, isError, fetchNextPage]);

  const sections = SECTION_ORDER.map((section) => ({
    section,
    rows: entries.filter((entry) => inboxSection(entry, now) === section),
  })).filter(({ rows }) => rows.length > 0);
  // How many times `Show older` brought rows into each section; a section it brought rows into opens again.
  const [reopened, setReopened] = useState<Partial<Record<InboxSection, number>>>({});

  function itemSearch(id: string) {
    const next = new URLSearchParams(params);
    next.set("item", id);
    return `?${next}`;
  }

  function open(opened: InboxItem[], linkPath: string, nextSearch: string) {
    const ids = opened.filter((item) => item.readAt === null).map((item) => item.id);
    if (ids.length > 0) read.mutate({ ids }, {
      onError: () => toast.failed(t("inbox.couldNotMarkTheNotificationAs")),
    });
    if (compact) void router.navigate({ href: linkPath });
    else onNavigateSearch(nextSearch, { settled: true });
  }

  function toggleRun(key: string) {
    setShownRuns((shown) => {
      const next = new Set(shown);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }

  function itemRow(item: InboxItem) {
    const title = inboxTitle(item);
    const nextSearch = itemSearch(String(item.id));
    return (
      <ListRow
        key={item.id}
        href={compact ? item.linkPath : hrefForViewSearch(nextSearch)}
        isCurrent={!isRun && selected === item}
        onActivate={() => open([item], item.linkPath, nextSearch)}
        title={item.readAt === null ? <strong>{title}</strong> : title}
        status={item.readAt === null ? <StatusMark form="badge" tone="info" label={t("inbox.new")} /> : undefined}
        meta={categoryLabel(item.category)}
        date={<RelativeTime value={item.createdAt} now={now} isCompact />}
      />
    );
  }

  function runRows(entry: InboxEntry) {
    const { newest } = entry;
    const title = runTitle(entry);
    // The oldest loaded member anchors the run even when it spans two pages.
    const nextSearch = itemSearch(`run:${entry.items.at(-1)?.id}`);
    const isUnread = entry.items.some((item) => item.readAt === null);
    const isShown = shownRuns.has(entry.key);
    return [
      <ListRow
        key={entry.key}
        href={compact ? FAILED_CHECKS_PATH : hrefForViewSearch(nextSearch)}
        isCurrent={selectedEntry === entry && (isRun || !isShown)}
        onActivate={() => open(entry.items, FAILED_CHECKS_PATH, nextSearch)}
        title={isUnread ? <strong>{title}</strong> : title}
        status={isUnread ? <StatusMark form="badge" tone="info" label={t("inbox.new")} /> : undefined}
        meta={categoryLabel(newest.category)}
        date={<RelativeTime value={newest.createdAt} now={now} isCompact />}
        body={(
          <Actions>
            <Button
              label={isShown ? t("inbox.hideChecks") : t("inbox.showChecks")}
              aria-expanded={isShown}
              variant="ghost"
              onClick={() => toggleRun(entry.key)}
            />
          </Actions>
        )}
      />,
      ...(isShown ? entry.items.map(itemRow) : []),
    ];
  }

  function showOlder() {
    const loaded = inbox.data?.pages.length ?? 0;
    void inbox.fetchNextPage().then(({ data }) => {
      if (!data || data.pages.length <= loaded) return;
      const arrived = new Set(data.pages.slice(loaded).flatMap((page) => page.items).map((item) => item.id));
      const landed = new Set(
        groupRuns(data.pages.flatMap((page) => page.items))
          .filter((entry) => entry.items.some((item) => arrived.has(item.id)))
          .map((entry) => inboxSection(entry, Date.now())),
      );
      setReopened((current) => {
        const next = { ...current };
        for (const section of landed) next[section] = (next[section] ?? 0) + 1;
        return next;
      });
    });
  }

  const markAll = unread > 0 ? (
    <Button
      label={t("inbox.markAllAsRead")}
      variant="secondary"
      isLoading={read.isPending}
      onClick={() => read.mutate({ all: true }, {
        onSuccess: () => toast.done(t("inbox.inboxMarkedAsRead")),
        onError: () => toast.failed(t("inbox.couldNotMarkTheInboxAs")),
      })}
    />
  ) : undefined;

  if (inbox.status === "pending") {
    return <Page type="register"><DividerRowsSkeleton rows={6} label={t("loading.loadingYourInbox")} /></Page>;
  }
  if (inbox.status === "error" && (!inbox.data || inbox.error instanceof InboxScopeError || isAuthError(inbox.error))) {
    return (
      <Page type="register">
        <PageFailure kind="load" title={t("inbox.couldNotLoadYourInbox")} onRetry={retry} />
      </Page>
    );
  }

  const notice = refreshFailed ? (
    <PageFailure kind="refresh" title={t("inbox.yourInboxCouldNotBeRefreshed")} onRetry={retry} />
  ) : undefined;
  const list = (
    <>
      {items.length === 0 ? (
        <EmptyState
          variant="first-use"
          hint={<Trans ns="shell-home" t={t} i18nKey="inbox.choose" components={{ settings: <Link href={viewPaths.notifications}>{null}</Link> }} />}
        >
          {t("states.nothingHereYetEventsYouChose")}
        </EmptyState>
      ) : (
        <ContentStack>
          {sections.map(({ section, rows }, index) => {
            // New opens, or the newest day when nothing is unread; the key folds or opens a section again when that changes.
            const isOpen = index === 0 || reopened[section] !== undefined
              || (selectedEntry !== undefined && rows.includes(selectedEntry));
            return (
              <RowSection
                key={`${section}:${isOpen}:${reopened[section] ?? 0}`}
                label={SECTION_LABELS[section]}
                count={section === "new" ? Math.max(unread, rows.length) : rows.length}
                defaultIsOpen={isOpen}
              >
                <Rows aria-label={SECTION_LABELS[section]}>
                  {rows.flatMap((entry) => (entry.items.length > 1 ? runRows(entry) : [itemRow(entry.newest)]))}
                </Rows>
              </RowSection>
            );
          })}
        </ContentStack>
      )}
      {inbox.hasNextPage && (
        <Actions>
          <Button
            label={t("inbox.showOlder")}
            variant="secondary"
            isLoading={inbox.isFetchingNextPage}
            onClick={showOlder}
          />
        </Actions>
      )}
    </>
  );

  if (compact || !items.length) {
    return <Page type="register" secondaryActions={markAll} notice={notice}>{list}</Page>;
  }

  const detail = selected && selectedEntry && (!isRun || selectedEntry.items.length > 1) ? (
    <DetailPane id="inbox-detail" aria-labelledby="inbox-title">
      <PaneHeader title={<Heading level={2} id="inbox-title">{isRun ? runTitle(selectedEntry) : inboxTitle(selected)}</Heading>}>
        <InlineFacts>
          {categoryLabel(selected.category)}
          <DateText value={isRun ? selectedEntry.newest.createdAt : selected.createdAt} withTime />
        </InlineFacts>
      </PaneHeader>
      <Actions isFlush>
        <ActionLink
          label={isRun ? t("inbox.viewFailedChecks") : t("inbox.openRecord")}
          href={isRun ? FAILED_CHECKS_PATH : selected.linkPath}
        />
      </Actions>
      {isRun && (
        <Rows aria-label={categoryLabel(selected.category)}>
          {selectedEntry.items.map((item) => (
            <ListRow key={item.id} title={inboxTitle(item)} href={item.linkPath} />
          ))}
        </Rows>
      )}
    </DetailPane>
  ) : needsOlder && !isError ? (
    <DividerRowsSkeleton rows={2} label={t("loading.loadingYourInbox")} />
  ) : (
    <EmptyState placement="region" variant="first-use">
      {selection ? t("inbox.unavailable") : t("inbox.selectNotification")}
    </EmptyState>
  );

  return (
    <Page type="split" secondaryActions={markAll}>
      <SplitView
        list={list}
        notice={notice}
        detail={detail}
        detailKey={selection ?? undefined}
        detailLabel={t("notifications.notification")}
        resizeLabel={t("inbox.resizePane")}
      />
    </Page>
  );
}
