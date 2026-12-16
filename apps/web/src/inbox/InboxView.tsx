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
import { RelativeTime } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { parseInstant } from "../ui/format";
import { Actions, ContentStack, EmptyState, ListRow, Page, PageFailure, RowSection, Rows } from "../ui/layout";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import { InboxScopeError, inboxKeys, markRead, readInbox, type InboxItem, type InboxPage } from "./transport";

export const INBOX_DESCRIPTION = "Events you chose to see in the app, newest first.";

function categoryLabel(category: string): string {
  return (notificationCategories as readonly string[]).includes(category)
    ? categoryText[category as NotificationCategory].label
    : "Notification";
}

type InboxSection = "new" | "today" | "yesterday" | "older";

const SECTION_ORDER: readonly InboxSection[] = ["new", "today", "yesterday", "older"];

const SECTION_LABELS: Record<InboxSection, string> = {
  new: "New",
  today: "Earlier today",
  yesterday: "Yesterday",
  older: "Older",
};

/** The midnight that starts the viewer's own day, `daysBack` days before `now`. */
function startOfLocalDay(now: number, daysBack: number): number {
  const day = new Date(now);
  day.setHours(0, 0, 0, 0);
  day.setDate(day.getDate() - daysBack);
  return day.getTime();
}

/** Unread events are New; read ones go by the day they happened on in the viewer's time zone. */
function inboxSection(item: InboxItem, now: number): InboxSection {
  if (item.readAt === null) return "new";
  const at = parseInstant(item.createdAt)?.getTime();
  if (at === undefined) return "older";
  if (at >= startOfLocalDay(now, 0)) return "today";
  return at >= startOfLocalDay(now, 1) ? "yesterday" : "older";
}

export default function InboxView({ access }: { access: WorkspaceAccess }) {
  const queryClient = useQueryClient();
  const router = useRouter();
  const toast = useActionToast();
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
  const sections = SECTION_ORDER.map((section) => ({
    section,
    rows: items.filter((item) => inboxSection(item, now) === section),
  })).filter(({ rows }) => rows.length > 0);
  // How many times `Show older` brought rows into each section; a section it brought rows into opens again.
  const [reopened, setReopened] = useState<Partial<Record<InboxSection, number>>>({});

  function markItemRead(item: InboxItem) {
    if (item.readAt === null) read.mutate({ ids: [item.id] }, {
      onError: () => toast.failed("Could not mark the notification as read. Try again."),
    });
  }

  function open(item: InboxItem) {
    markItemRead(item);
    void router.navigate({ href: item.linkPath });
  }

  function showOlder() {
    const loaded = inbox.data?.pages.length ?? 0;
    void inbox.fetchNextPage().then(({ data }) => {
      if (!data || data.pages.length <= loaded) return;
      const landed = new Set(data.pages.slice(loaded).flatMap((page) => page.items).map((item) => inboxSection(item, Date.now())));
      setReopened((current) => {
        const next = { ...current };
        for (const section of landed) next[section] = (next[section] ?? 0) + 1;
        return next;
      });
    });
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
        <ContentStack>
          {sections.map(({ section, rows }, index) => {
            // New opens, or the newest day when nothing is unread; the key folds or opens a section again when that changes.
            const isOpen = index === 0 || reopened[section] !== undefined;
            return (
              <RowSection
                key={`${section}:${isOpen}:${reopened[section] ?? 0}`}
                label={SECTION_LABELS[section]}
                count={section === "new" ? Math.max(unread, rows.length) : rows.length}
                defaultIsOpen={isOpen}
              >
                <Rows aria-label={SECTION_LABELS[section]}>
                  {rows.map((item) => (
                    <ListRow
                      key={item.id}
                      href={item.linkPath}
                      onActivate={() => open(item)}
                      title={item.readAt === null ? <strong>{item.title}</strong> : item.title}
                      status={item.readAt === null ? <StatusMark form="badge" tone="info" label="New" /> : undefined}
                      meta={categoryLabel(item.category)}
                      date={<RelativeTime value={item.createdAt} now={now} />}
                    />
                  ))}
                </Rows>
              </RowSection>
            );
          })}
        </ContentStack>
      )}
      {inbox.hasNextPage && (
        <Actions>
          <Button
            label="Show older"
            variant="secondary"
            isLoading={inbox.isFetchingNextPage}
            onClick={showOlder}
          />
        </Actions>
      )}
    </Page>
  );
}
