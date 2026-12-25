import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { formatDate, formatDateTime } from "../ui/format";
import { ContentStack, DividerRows, PageFailure, TimelineEntry } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import type { PastAccount } from "./accountsTransport";
import { accountHistoryQuery } from "./queries";

/**
 * An account's History in its peek (DESIGN.md pattern 1, History): what the system said about its roles over time, the
 * latest first. A change is placed between the two reads around it, and time without a read is named.
 */
export function AccountHistory({ access, historyId }: { access: WorkspaceAccess; historyId: string }) {
  const { t } = useTranslation("people");
  const query = useQuery(accountHistoryQuery(access, historyId));
  const entries = query.data?.entries ?? [];
  const wasRenamed = new Set(entries.filter(({ account }) => account !== null).map(nameText)).size > 1;
  return (
    <PeekBlock title={t("accountHistory.history")}>
      {query.isPending ? (
        <RegionSkeleton label={t("accountHistory.loading")} rows={2} />
      ) : query.isError && !query.data ? (
        <PageFailure kind="load" title={t("accountHistory.couldNotLoad")} isRetrying={query.isRefetching}
          onRetry={() => void query.refetch()} />
      ) : (
        <ContentStack>
          <DividerRows>
            {entries.map((entry, index) => (
              <HistoryEntry key={entry.id} entry={entry} next={entries[index - 1]} previous={entries[index + 1]}
                wasRenamed={wasRenamed} />
            ))}
          </DividerRows>
          {query.data?.gaps.map(({ from, until }) => (
            <Text key={from} type="supporting" color="secondary">
              {until
                ? t("accountHistory.gap", { from: formatDate(from), until: formatDate(until) })
                : t("accountHistory.gapSince", { from: formatDate(from) })}
            </Text>
          ))}
        </ContentStack>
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

/** `next` is the entry after it in time, which tells how it ended when both reads follow each other, and `previous` the one before. */
function HistoryEntry({ entry, next, previous, wasRenamed }: {
  entry: PastAccount;
  next: PastAccount | undefined;
  previous: PastAccount | undefined;
  /** Whether the entries of the account name it differently, so each says its own name. */
  wasRenamed: boolean;
}) {
  const { t } = useTranslation("people");
  const between = entry.notBefore && { from: formatDateTime(entry.notBefore), until: formatDateTime(entry.firstReadAt) };
  const end = entry.current || (next && next.firstReadAt === entry.changedBy) ? null
    : entry.unreadSince ? t("accountHistory.unreadSince", { date: formatDateTime(entry.unreadSince) })
    : entry.changedBy ? t(entry.account === null ? "accountHistory.changedOrNotListed" : "accountHistory.notListed", { date: formatDateTime(entry.changedBy) })
      : t("accountHistory.connectionChanged", { date: formatDateTime(entry.lastReadAt) });
  return (
    <TimelineEntry
      title={<bdi>{entry.account === null ? t("accountHistory.rolesErased")
        : entry.roles.length > 0 ? entry.roles.join(", ") : t("accountList.roleUnknown")}</bdi>}
      status={entry.reach === "high" || entry.blocked ? (
        <StatusMark form="plain" label={t(entry.blocked ? "accountList.blocked" : "accountList.highAccess")} />
      ) : undefined}
      meta={[
        wasRenamed && entry.account !== null && <bdi key="name">{nameText(entry)}</bdi>,
        between
          ? t(previous && hasSameAccess(previous, entry) && previous.changedBy === entry.firstReadAt
            ? "accountHistory.renamedBetween" : "accountHistory.beganBetween", between)
          : t(previous ? "accountHistory.readAgain" : "accountHistory.firstRead", { date: formatDateTime(entry.firstReadAt) }),
        end,
      ]}
    />
  );
}
