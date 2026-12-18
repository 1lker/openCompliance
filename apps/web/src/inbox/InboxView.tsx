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
import { formatCount } from "../ui/format";
import { Actions, EmptyState, FilterBar, ListRow, Page, PageFailure, Rows } from "../ui/layout";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { UnreadTitle } from "../ui/status/UnreadTitle";
import { InboxScopeError, inboxKeys, markRead, readInbox, type InboxItem, type InboxPage } from "./transport";

const t = i18n.getFixedT(null, "shell-home");

function categoryLabel(category: string): string {
  return (notificationCategories as readonly string[]).includes(category)
    ? categoryText[category as NotificationCategory].label
    : t("notifications.notification");
}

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
        title={<UnreadTitle title={title} isUnread={item.readAt === null} label={t("inbox.new")} />}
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
        title={<UnreadTitle title={title} isUnread={isUnread} label={t("inbox.new")} />}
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
    void inbox.fetchNextPage();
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
    return <Page type="overview"><DividerRowsSkeleton rows={6} label={t("loading.loadingYourInbox")} /></Page>;
  }
  if (inbox.status === "error" && (!inbox.data || inbox.error instanceof InboxScopeError || isAuthError(inbox.error))) {
    return (
      <Page type="overview">
        <PageFailure kind="load" title={t("inbox.couldNotLoadYourInbox")} onRetry={retry} />
      </Page>
    );
  }

  return (
    <Page
      type="overview"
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
        // One list, newest first, as Linear's inbox: an unread row carries its dot, so no "New" heading repeats it.
        <Rows aria-label={t("nav.inbox")}>
          {entries.flatMap((entry) => (entry.items.length > 1 ? runRows(entry) : [itemRow(entry.newest)]))}
        </Rows>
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
