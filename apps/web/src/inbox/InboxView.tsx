import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { categoryText } from "../notifications/NotificationChoices";
import { notificationCategories, type NotificationCategory } from "../notifications/choicesTransport";
import { viewPaths } from "../routes/paths";
import { isAuthError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, EmptyState, ListRow, Page, PageFailure, Rows } from "../ui/layout";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { InboxScopeError, inboxKeys, markRead, readInbox, type InboxItem, type InboxPage } from "./transport";

export const INBOX_DESCRIPTION = "Events you chose to see in the app, newest first.";

function categoryLabel(category: string): string {
  return (notificationCategories as readonly string[]).includes(category)
    ? categoryText[category as NotificationCategory].label
    : "Notification";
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

  function open(opened: InboxItem[], linkPath: string) {
    const ids = opened.filter((item) => item.readAt === null).map((item) => item.id);
    if (ids.length > 0) read.mutate({ ids }, {
      onError: () => toast.failed("Could not mark the notification as read. Try again."),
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
    return (
      <ListRow
        key={item.id}
        href={item.linkPath}
        onActivate={() => open([item], item.linkPath)}
        title={item.readAt === null ? <strong>{item.title}</strong> : item.title}
        status={item.readAt === null ? <StatusMark form="badge" tone="info" label="New" /> : undefined}
        meta={categoryLabel(item.category)}
        date={<DateText value={item.createdAt} withTime />}
        body={(
          <Actions>
            <Button label="Open" aria-label={`Open: ${item.title}`} variant="ghost" onClick={() => open([item], item.linkPath)} />
          </Actions>
        )}
      />
    );
  }

  function runRows(entry: InboxEntry) {
    const { newest } = entry;
    const title = `${entry.items.reduce((sum, item) => sum + failedChecks(item), 0)} checks failed`;
    const isUnread = entry.items.some((item) => item.readAt === null);
    const isShown = shownRuns.has(entry.key);
    return [
      <ListRow
        key={entry.key}
        href={FAILED_CHECKS_PATH}
        onActivate={() => open(entry.items, FAILED_CHECKS_PATH)}
        title={isUnread ? <strong>{title}</strong> : title}
        status={isUnread ? <StatusMark form="badge" tone="info" label="New" /> : undefined}
        meta={categoryLabel(newest.category)}
        date={<DateText value={newest.createdAt} withTime />}
        body={(
          <Actions>
            <Button label="Open" aria-label={`Open: ${title}`} variant="ghost" onClick={() => open(entry.items, FAILED_CHECKS_PATH)} />
            <Button
              label={isShown ? "Hide checks" : "Show checks"}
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

  const markAll = unread > 0 ? (
    <Button
      label="Mark all as read"
      variant="secondary"
      isLoading={read.isPending}
      onClick={() => read.mutate({ all: true }, {
        onSuccess: () => toast.done("Inbox marked as read"),
        onError: () => toast.failed("Could not mark the inbox as read. Try again."),
      })}
    />
  ) : undefined;

  if (inbox.status === "pending") {
    return <Page type="register" description={INBOX_DESCRIPTION}><DividerRowsSkeleton rows={6} label="Loading your inbox" /></Page>;
  }
  if (inbox.status === "error" && (!inbox.data || inbox.error instanceof InboxScopeError || isAuthError(inbox.error))) {
    return (
      <Page type="register" description={INBOX_DESCRIPTION}>
        <PageFailure kind="load" title="Could not load your inbox" onRetry={retry} />
      </Page>
    );
  }

  return (
    <Page
      type="register"
      description={INBOX_DESCRIPTION}
      secondaryActions={markAll}
      notice={refreshFailed ? (
        <PageFailure kind="refresh" title="Your inbox could not be refreshed" onRetry={retry} />
      ) : undefined}
    >
      {items.length === 0 ? (
        <EmptyState
          variant="first-use"
          hint={<>Choose what shows here in <Link href={viewPaths.notifications}>notification settings</Link>.</>}
        >
          Nothing here yet. Events you chose to see in the app will show here.
        </EmptyState>
      ) : (
        <Rows aria-label="Inbox">
          {groupRuns(items).flatMap((entry) => (entry.items.length > 1 ? runRows(entry) : [itemRow(entry.newest)]))}
        </Rows>
      )}
      {inbox.hasNextPage && (
        <Actions>
          <Button
            label="Show older"
            variant="secondary"
            isLoading={inbox.isFetchingNextPage}
            onClick={() => { void inbox.fetchNextPage(); }}
          />
        </Actions>
      )}
    </Page>
  );
}
