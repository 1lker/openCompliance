import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { translate } from "../i18n/people";
import { DateText } from "../ui/DateText";
import { formatDate, formatDateTime } from "../ui/format";
import { PageFailure, Timeline, TimelineEntry, type TimelineEntryProps } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import type { AccountHistoryRecord, PastAccount } from "./accountsTransport";
import { accountHistoryQuery } from "./queries";

/**
 * An account's History in its peek (DESIGN.md pattern 1, History): what the system said about its roles over time, the
 * latest first. A change is placed between the two reads around it, and time without a read is named.
 */
export function AccountHistory({ access, historyId }: { access: WorkspaceAccess; historyId: string }) {
  const { t } = useTranslation("people");
  const query = useQuery(accountHistoryQuery(access, historyId));
  return (
    <PeekBlock title={t("accountHistory.history")}>
      {query.isPending ? (
        <RegionSkeleton label={t("accountHistory.loading")} rows={2} />
      ) : query.isError && !query.data ? (
        <PageFailure kind="load" title={t("accountHistory.couldNotLoad")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : (
        <Timeline aria-label={t("accountHistory.history")}>
          {query.data && eventsOf(query.data).map(({ key, props }) => <TimelineEntry key={key} {...props} />)}
        </Timeline>
      )}
    </PeekBlock>
  );
}

/** Whose account the system said it was. */
function nameText({ account, displayName }: PastAccount): string {
  return [displayName, account].filter((name, index, all) => name && all.indexOf(name) === index).join(" · ");
}

function hasSameAccess(one: PastAccount, other: PastAccount): boolean {
  return one.blocked === other.blocked && one.roles.join("\n") === other.roles.join("\n");
}

type HistoryEvent = { key: string; time: string; props: TimelineEntryProps };

/**
 * What the reads say, the latest first: each stretch with the same access, how it ended when no other followed it, and
 * the time without a read.
 */
function eventsOf({ entries, gaps }: AccountHistoryRecord): HistoryEvent[] {
  // Entries that name the account differently each say its name.
  const wasRenamed = new Set(entries.filter(({ account }) => account !== null).map(nameText)).size > 1;
  const events = entries.flatMap((entry, index): HistoryEvent[] => {
    const next = entries[index - 1];
    const began = beginningOf(entry, entries[index + 1], wasRenamed);
    const isOver = !entry.current && !(next && next.firstReadAt === entry.changedBy);
    return isOver ? [...endsOf(entry), began] : [began];
  });
  for (const { from, until } of gaps) {
    events.push({
      key: `gap ${from}`,
      time: from,
      props: {
        icon: "oc:evidenceGap",
        tone: "warning",
        title: translate("accountHistory.gap"),
        at: until ? `${formatDate(from)} – ${formatDate(until)}` : translate("accountHistory.gapSince", { date: formatDate(from) }),
        children: until && <Text as="p" color="secondary">{translate("accountHistory.gapNote")}</Text>,
      },
    });
  }
  return events.sort((one, other) => Date.parse(other.time) - Date.parse(one.time));
}

/** `previous` is the entry before it in time. The change happened between two reads, so no moment is said. */
function beginningOf(entry: PastAccount, previous: PastAccount | undefined, wasRenamed: boolean): HistoryEvent {
  const { account, blocked, firstReadAt, notBefore, reach, roles } = entry;
  const isRenamed = previous && previous.changedBy === firstReadAt && hasSameAccess(previous, entry);
  return {
    key: entry.id,
    time: firstReadAt,
    props: {
      icon: previous ? "oc:draft" : "oc:add",
      title: (
        <bdi>
          {account === null ? translate("accountHistory.rolesErased")
            : roles.length > 0 ? roles.join(", ") : translate("accountList.roleUnknown")}
        </bdi>
      ),
      status: (reach === "high" || blocked) && (
        <StatusMark form="plain" label={translate(blocked ? "accountList.blocked" : "accountList.highAccess")} />
      ),
      by: [wasRenamed && account !== null && <bdi key="name">{nameText(entry)}</bdi>],
      at: <DateText value={firstReadAt} withTime />,
      children: (
        <Text as="p" color="secondary">
          {notBefore
            ? translate(isRenamed ? "accountHistory.renamedAfter" : "accountHistory.changedAfter", { from: formatDateTime(notBefore) })
            : translate(previous ? "accountHistory.readAgain" : "accountHistory.firstRead")}
        </Text>
      ),
    },
  };
}

/** How the entry was over, the latest first: a read that no longer covered the account, or no longer listed it, with or without knowing whether access remained. */
function endsOf({ account, changedBy, closedAt, id, lastReadAt, unlistedSince, unreadSince }: PastAccount): HistoryEvent[] {
  const end = (time: string, title: string, props: Partial<TimelineEntryProps> = {}): HistoryEvent => ({
    key: `${time} ${id}`, time, props: { icon: "oc:ended", title, at: <DateText value={time} withTime />, ...props },
  });
  const ends: HistoryEvent[] = [];
  if (unreadSince) ends.push(end(unreadSince, translate("accountHistory.noLongerRead"), { icon: "oc:evidenceGap" }));
  if (closedAt) ends.push(end(closedAt, translate("accountList.closed")));
  if (unlistedSince) {
    ends.push(end(unlistedSince, translate("accountList.unlisted"), {
      icon: "oc:evidenceGap",
      children: <Text as="p" color="secondary">{translate("accountList.endedUnclear")}</Text>,
    }));
  }
  if (ends.length > 0) return ends;
  if (!changedBy) return [end(lastReadAt, translate("accountHistory.connectionChanged"), { icon: "oc:notConnected" })];
  return [end(changedBy, translate(account === null ? "accountHistory.changedOrClosed" : "accountList.closed"))];
}
