import { useListSearch } from "../routes/useListSearch";
import { i18n } from "../i18n";
import { useTranslation, Trans } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { inboxTitle } from "./inboxTitle";
import { categoryText } from "../notifications/NotificationChoices";
import { notificationCategories, type NotificationCategory } from "../notifications/choicesTransport";
import { viewPaths } from "../routes/paths";
import { isAuthError } from "../shared/apiError";
import { RelativeTime } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatCount, parseInstant } from "../ui/format";
import { Actions, ContentStack, EmptyState, FilterBar, ListRow, Page, PageFailure, RowSection, Rows } from "../ui/layout";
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

export default function InboxView({ access }: { access: WorkspaceAccess }) {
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
  const search = useListSearch(t("inbox.searchLoaded"));
  function runTitle(entry: InboxEntry) {
    const count = entry.items.reduce((sum, item) => sum + failedChecks(item), 0);
    return t("inbox.failed", { count, value: formatCount(count) });
  }
  const entries = groupRuns(items).filter((entry) => !search.q
    || (entry.items.length > 1 && search.matches(runTitle(entry)))
    || entry.items.some((item) => search.matches(inboxTitle(item), categoryLabel(item.category))));
  const sections = SECTION_ORDER.map((section) => ({
    section,
    rows: entries.filter((entry) => inboxSection(entry, now) === section),
  })).filter(({ rows }) => rows.length > 0);
  // How many times `Show older` brought rows into each section; a section it brought rows into opens again.
  const [reopened, setReopened] = useState<Partial<Record<InboxSection, number>>>({});

  function open(opened: InboxItem[], linkPath: string) {
    const ids = opened.filter((item) => item.readAt === null).map((item) => item.id);
    if (ids.length > 0) read.mutate({ ids }, {
      onError: () => toast.failed(t("inbox.couldNotMarkTheNotificationAs")),
    });
    void router.navigate({ href: linkPath });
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
    return (
      <ListRow
        key={item.id}
        href={item.linkPath}
        onActivate={() => open([item], item.linkPath)}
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
    const isUnread = entry.items.some((item) => item.readAt === null);
    const isShown = shownRuns.has(entry.key);
    return [
      <ListRow
        key={entry.key}
        href={FAILED_CHECKS_PATH}
        onActivate={() => open(entry.items, FAILED_CHECKS_PATH)}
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

  return (
    <Page
      type="register"
      secondaryActions={markAll}
      toolbar={<FilterBar committedSearch={search.q}>{search.input}</FilterBar>}
      notice={refreshFailed ? (
        <PageFailure kind="refresh" title={t("inbox.yourInboxCouldNotBeRefreshed")} onRetry={retry} />
      ) : undefined}
    >
      {items.length === 0 ? (
        <EmptyState
          variant="first-use"
          hint={<Trans ns="shell-home" t={t} i18nKey="inbox.choose" components={{ settings: <Link href={viewPaths.notifications}>{null}</Link> }} />}
        >
          {t("states.nothingHereYetEventsYouChose")}
        </EmptyState>
      ) : !entries.length ? (
        <EmptyState variant="no-results" headingLevel={2} />
      ) : (
        <ContentStack>
          {sections.map(({ section, rows }, index) => {
            // New opens, or the newest day when nothing is unread; the key folds or opens a section again when that changes.
            const isOpen = index === 0 || reopened[section] !== undefined;
            return (
              <RowSection
                key={`${section}:${isOpen}:${reopened[section] ?? 0}`}
                label={SECTION_LABELS[section]}
                count={section === "new" && !search.q ? Math.max(unread, rows.length) : rows.length}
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
    </Page>
  );
}
