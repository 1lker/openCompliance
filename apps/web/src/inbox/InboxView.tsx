import { useListSearch } from "../routes/useListSearch";
import { i18n } from "../i18n";
import { useTranslation, Trans } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { useInfiniteQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { useRouter } from "@tanstack/react-router";
import { useEffect, useRef, useState, type Ref } from "react";
import type { WorkspaceAccess } from "../api";
import { InboxPreview } from "./InboxPreview";
import { checkCount, inboxConnector, inboxConsequence, inboxTitle, isUndecided, runCheckName, saysFailed } from "./inboxTitle";
import { categoryText } from "../notifications/NotificationChoices";
import { notificationCategories, type NotificationCategory } from "../notifications/choicesTransport";
import type { WorkspaceRouteSession } from "../routes/workspaceRouteContext";
import { hrefForViewSearch, viewPaths } from "../routes/paths";
import { isAuthError } from "../shared/apiError";
import { useIsCompact } from "../ui/breakpoints";
import { DateText, RelativeTime } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { guide } from "../ui/GuideLinks";
import { InboxList, InboxReading, InboxReadingRow, InboxRow, InboxShowAll } from "../ui/InboxLayout";
import { Actions, EmptyState, FilterBar, InlineFacts, Page, PageFailure, Rows, SplitView } from "../ui/layout";
import { DividerRowsSkeleton } from "../ui/states/PageSkeleton";
import { InboxScopeError, inboxKeys, markRead, readInbox, type InboxItem, type InboxPage } from "./transport";

const t = i18n.getFixedT(null, "shell-home");

/** What to do about a missing backup is on the server, so its notice leads to the guide instead of a page of the app. */
const BACKUP_GUIDE_URL = guide("workspace-recovery", "back-up-every-night").site;

function guideUrl(item: InboxItem): string | undefined {
  return item.event === "backup_overdue" ? BACKUP_GUIDE_URL : undefined;
}

function categoryLabel(category: string): string {
  return (notificationCategories as readonly string[]).includes(category)
    ? categoryText[category as NotificationCategory].label
    : t("notifications.notification");
}

/** The event one collection run records once per check that failed or could not be decided. */
const RUN_EVENT = "check_failed";

/** How many checks of one run are listed before `Show all`. */
const RUN_PREVIEW_CHECKS = 10;

/** Where a run's checks are listed: under its row, or in the reading pane. */
type RunPlace = "list" | "pane";

/** One row of the list: a single event, or the checks of one collection run that came to the same result. */
type InboxEntry = { key: string; newest: InboxItem; items: InboxItem[] };

/**
 * Folds the failed checks of one collection run into one entry, and the undecided ones into another, at the place of the newest of them. The inbox item
 * names no run, and sources collected together each write their own items, so a run is the checks recorded in the
 * same minute. Everything else stays an entry of its own.
 */
function groupRuns(items: InboxItem[]): InboxEntry[] {
  const entries: InboxEntry[] = [];
  const runs = new Map<string, InboxEntry>();
  for (const item of items) {
    const run = item.event === RUN_EVENT && !item.accessEnded ? `run:${item.createdAt.slice(0, 16)}:${isUndecided(item)}` : undefined;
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

/** Where a run's checks open: the results they came to, as the email for the run does. */
function runPath(entry: InboxEntry) {
  return isUndecided(entry.newest) ? "/evidence?result=insufficient_evidence" : "/evidence?result=failed";
}

/** How many checks a run stands for: one item can stand for several checks of one source. */
function runCheckCount(entry: InboxEntry) {
  return entry.items.reduce((sum, item) => sum + checkCount(item), 0);
}

function runTitle(entry: InboxEntry) {
  const count = runCheckCount(entry);
  return t(isUndecided(entry.newest) ? "notices:batch.undecided" : "notices:batch.failed", { count, value: formatCount(count) });
}

/** The kind under an item's title, unless the title says it: "4 checks failed in AWS" needs no "Failed checks" under it. */
function itemKind(item: InboxItem) {
  return saysFailed(item) ? undefined : categoryLabel(item.category);
}

/** The kind under a run's title. "114 checks failed" says "Failed checks" itself; the undecided ones need the word. */
function runKind(entry: InboxEntry) {
  return isUndecided(entry.newest) ? categoryLabel(entry.newest.category) : undefined;
}

/** The oldest loaded member anchors a run in the address, even when the run spans two pages. */
function runKey(entry: InboxEntry): string {
  return `run:${entry.items.at(-1)?.id}`;
}

function listKey(place: RunPlace, entry: InboxEntry) {
  return `${place}:${entry.key}`;
}

function tileOf(item: InboxItem) {
  return { event: item.event, category: item.category, connector: inboxConnector(item) };
}

type InboxProps = Pick<WorkspaceRouteSession, "search" | "onNavigateSearch"> & { access: WorkspaceAccess };

export default function InboxView({ access, search: routeSearch, onNavigateSearch }: InboxProps) {
  const compact = useIsCompact();
  const params = new URLSearchParams(routeSearch);
  const { t } = useTranslation("shell-home");
  const queryClient = useQueryClient();
  const router = useRouter();
  const toast = useActionToast();
  const [shownRuns, setShownRuns] = useState<ReadonlySet<string>>(new Set());
  const [wholeRuns, setWholeRuns] = useState<ReadonlySet<string>>(new Set());
  const focusAfterShowAll = useRef<string | null>(null);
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
    // A large run goes in several requests, so some of its items may be read by the time one of them fails.
    onError: () => { void queryClient.invalidateQueries({ queryKey: inboxKeys.all(access) }); },
  });

  const retry = () => { void inbox.refetch(); };
  const refreshFailed = inbox.isRefetchError;
  const items = inbox.data?.pages.flatMap((page) => page.items) ?? [];
  const unread = inbox.data?.pages[0]?.unread ?? 0;
  const now = Date.now();
  const allEntries = groupRuns(items);
  // With nothing chosen the pane shows the newest notification of this visit, still unread until it is opened. It
  // stays the same one when a refresh brings a newer one, so what is being read never changes on its own.
  const [firstShown, setFirstShown] = useState<string | null>(null);
  const newestEntry = allEntries[0];
  if (firstShown === null && newestEntry) {
    setFirstShown(newestEntry.items.length > 1 ? runKey(newestEntry) : String(newestEntry.newest.id));
  }
  const chosen = params.get("item");
  const selection = compact ? null : chosen ?? firstShown;
  const selectedId = Number(selection?.match(/^(?:run:)?([1-9]\d*)$/)?.[1]);
  const isRun = selection?.startsWith("run:");
  const selectedEntry = allEntries.find((entry) => entry.items.some((item) => item.id === selectedId));
  const selected = selectedEntry?.items.find((item) => item.id === selectedId);
  // A later check opened from a link lists its whole run, which stays whole when another check is chosen.
  const openedRun = !isRun && selectedEntry && selected && selectedEntry.items.indexOf(selected) >= RUN_PREVIEW_CHECKS
    ? listKey("list", selectedEntry) : undefined;
  if (openedRun !== undefined && !wholeRuns.has(openedRun)) setWholeRuns(new Set(wholeRuns).add(openedRun));
  // A link to a row reached through Show older must also work on a fresh load. IDs descend across pages.
  const before = inbox.data?.pages.at(-1)?.nextBefore;
  const needsOlder = Number.isSafeInteger(selectedId) && before != null && selectedId < before && !selected;
  const { fetchNextPage, isFetching, isError } = inbox;
  useEffect(() => {
    if (needsOlder && !isFetching && !isError) void fetchNextPage();
  }, [needsOlder, before, isFetching, isError, fetchNextPage]);
  const search = useListSearch(t("inbox.searchLoaded"), "q", t("inbox.searchLoadedPlaceholder"));
  const entries = allEntries.filter((entry) => !search.q
    || (entry.items.length > 1 && search.matches(runTitle(entry)))
    || entry.items.some((item) => search.matches(inboxTitle(item), categoryLabel(item.category))));

  function itemSearch(id: string) {
    const next = new URLSearchParams(params);
    next.set("item", id);
    return `?${next}`;
  }

  function markOpened(opened: InboxItem[]) {
    const ids = opened.filter((item) => item.readAt === null).map((item) => item.id);
    if (ids.length > 0) read.mutate({ ids }, {
      onError: () => toast.failed(t("inbox.couldNotMarkTheNotificationAs")),
    });
  }

  function open(opened: InboxItem[], linkPath: string, nextSearch: string) {
    markOpened(opened);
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

  /** The checks of a run to list: the first ones, or all once asked for, once a later one was opened, or while one is searched for. */
  function runChecks(entry: InboxEntry, place: RunPlace) {
    const key = listKey(place, entry);
    const rest = entry.items.slice(RUN_PREVIEW_CHECKS);
    const isWhole = rest.length === 0 || wholeRuns.has(key)
      || (search.q !== "" && rest.some((item) => search.matches(inboxTitle(item))));
    return {
      items: isWhole ? entry.items : entry.items.slice(0, RUN_PREVIEW_CHECKS),
      // `Show all` goes away with the click; the first check it added takes focus.
      linkRef: (index: number) => index !== RUN_PREVIEW_CHECKS ? undefined : (link: HTMLAnchorElement | null) => {
        if (!link || focusAfterShowAll.current !== key) return;
        focusAfterShowAll.current = null;
        link.focus();
      },
      showAll: isWhole ? undefined : (
        <InboxShowAll
          key={`${key}:all`}
          label={t("showMoreRows", { value: formatCount(rest.reduce((sum, item) => sum + checkCount(item), 0)) })}
          name={runTitle(entry)}
          isRow={place === "list"}
          onClick={() => {
            focusAfterShowAll.current = key;
            setWholeRuns((whole) => new Set(whole).add(key));
          }}
        />
      ),
    };
  }

  function itemRow(item: InboxItem, isNested = false, linkRef?: Ref<HTMLAnchorElement>) {
    const nextSearch = itemSearch(String(item.id));
    const guideHref = guideUrl(item);
    return (
      <InboxRow
        key={item.id}
        tile={tileOf(item)}
        href={compact ? guideHref ?? item.linkPath : hrefForViewSearch(nextSearch)}
        isCurrent={!isRun && selected === item}
        onActivate={() => {
          if (!compact || !guideHref) return open([item], item.linkPath, nextSearch);
          markOpened([item]);
          window.open(guideHref, "_blank", "noopener");
        }}
        title={isNested ? runCheckName(item) : inboxTitle(item)}
        isUnread={item.readAt === null}
        unreadLabel={t("inbox.new")}
        // The run a check is listed under names their kind once.
        kind={isNested ? undefined : itemKind(item)}
        detail={compact ? inboxConsequence(item) : undefined}
        time={<RelativeTime value={item.createdAt} now={now} isCompact />}
        isNested={isNested}
        linkRef={linkRef}
      />
    );
  }

  function runRows(entry: InboxEntry) {
    const { newest } = entry;
    const nextSearch = itemSearch(runKey(entry));
    const isShown = shownRuns.has(entry.key);
    const checks = runChecks(entry, "list");
    return [
      <InboxRow
        key={entry.key}
        tile={{ event: newest.event, category: newest.category }}
        href={compact ? runPath(entry) : hrefForViewSearch(nextSearch)}
        isCurrent={selectedEntry === entry && (isRun || !isShown)}
        onActivate={() => open(entry.items, runPath(entry), nextSearch)}
        title={runTitle(entry)}
        isUnread={entry.items.some((item) => item.readAt === null)}
        unreadLabel={t("inbox.new")}
        kind={runKind(entry)}
        time={<RelativeTime value={newest.createdAt} now={now} isCompact />}
        more={{
          label: isShown ? t("inbox.hideChecks") : t("inbox.showChecks"),
          isOpen: isShown,
          onToggle: () => toggleRun(entry.key),
        }}
      />,
      ...(isShown ? [...checks.items.map((item, index) => itemRow(item, true, checks.linkRef(index))), checks.showAll] : []),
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

  const toolbar = <FilterBar committedSearch={search.q}>{search.input}</FilterBar>;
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
      ) : !entries.length ? (
        <EmptyState variant="no-results" headingLevel={2} />
      ) : (
        // One list, newest first, as Linear's inbox: an unread row carries its dot, so no "New" heading repeats it.
        <InboxList aria-label={t("nav.inbox")}>
          {entries.flatMap((entry) => (entry.items.length > 1 ? runRows(entry) : [itemRow(entry.newest)]))}
        </InboxList>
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
    return <Page type="overview" secondaryActions={markAll} toolbar={toolbar} notice={notice}>{list}</Page>;
  }

  // A search that leaves out the notification shown on its own takes it out of the pane too.
  const isListed = chosen !== null || (selectedEntry !== undefined && entries.includes(selectedEntry));
  const paneChecks = isRun && selectedEntry ? runChecks(selectedEntry, "pane") : undefined;
  const detail = isListed && selected && selectedEntry && (!isRun || selectedEntry.items.length > 1) ? (
    <InboxReading
      labelledBy="inbox-title"
      tile={isRun ? { event: selected.event, category: selected.category } : tileOf(selected)}
      title={<Heading level={2} id="inbox-title">{isRun ? runTitle(selectedEntry) : inboxTitle(selected)}</Heading>}
      facts={(
        <InlineFacts>
          {isRun ? runKind(selectedEntry) : itemKind(selected)}
          <DateText value={isRun ? selectedEntry.newest.createdAt : selected.createdAt} withTime />
        </InlineFacts>
      )}
      action={selected.accessEnded ? undefined : !isRun && guideUrl(selected) ? (
        <Button
          variant="primary"
          label={t("inbox.openBackupGuide")}
          href={guideUrl(selected)}
          target="_blank"
          rel="noopener noreferrer"
          onClick={() => markOpened([selected])}
        />
      ) : (
        <Button
          variant="primary"
          label={isRun ? t(isUndecided(selectedEntry.newest) ? "inbox.viewChecks" : "inbox.viewFailedChecks") : t("inbox.openRecord")}
          href={isRun ? runPath(selectedEntry) : selected.linkPath}
          onClick={() => markOpened(isRun ? selectedEntry.items : [selected])}
        />
      )}
    >
      {!paneChecks ? <InboxPreview access={access} item={selected} /> : (
        <>
          <Rows aria-label={categoryLabel(selected.category)}>
            {paneChecks.items.map((item, index) => (
              <InboxReadingRow key={item.id} tile={tileOf(item)} title={runCheckName(item)} href={item.linkPath} linkRef={paneChecks.linkRef(index)} />
            ))}
          </Rows>
          {paneChecks.showAll}
        </>
      )}
    </InboxReading>
  ) : needsOlder && !isError ? (
    <DividerRowsSkeleton rows={2} label={t("loading.loadingYourInbox")} />
  ) : (
    <EmptyState placement="region" variant="first-use">
      {selection ? t("inbox.unavailable") : t("inbox.selectNotification")}
    </EmptyState>
  );

  return (
    <Page type="split" secondaryActions={markAll} toolbar={toolbar}>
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
