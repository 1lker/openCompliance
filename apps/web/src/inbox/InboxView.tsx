import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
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
import { ApprovalAction } from "./ApprovalAction";
import { InboxScopeError, inboxKeys, markRead, readInbox, type InboxItem, type InboxPage } from "./transport";

export const INBOX_DESCRIPTION = "Events you chose to see in the app, newest first.";

function categoryLabel(category: string): string {
  return (notificationCategories as readonly string[]).includes(category)
    ? categoryText[category as NotificationCategory].label
    : "Notification";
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

  function markItemRead(item: InboxItem) {
    if (item.readAt === null) read.mutate({ ids: [item.id] }, {
      onError: () => toast.failed("Could not mark the notification as read. Try again."),
    });
  }

  function open(item: InboxItem) {
    markItemRead(item);
    void router.navigate({ href: item.linkPath });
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
          {items.map((item) => (
            <ListRow
              key={item.id}
              href={item.linkPath}
              onActivate={() => open(item)}
              title={item.readAt === null ? <strong>{item.title}</strong> : item.title}
              status={item.readAt === null ? <StatusMark form="badge" tone="info" label="New" /> : undefined}
              meta={categoryLabel(item.category)}
              date={<DateText value={item.createdAt} withTime />}
              body={(
                <Actions>
                  <ApprovalAction access={access} item={item} onReviewed={() => markItemRead(item)} />
                  <Button label="Open" aria-label={`Open: ${item.title}`} variant="ghost" size="sm" onClick={() => open(item)} />
                </Actions>
              )}
            />
          ))}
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
