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
              <HistoryEntry key={entry.id} entry={entry} next={entries[index - 1]} />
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

/** `next` is the entry after it in time, which tells how it ended when both reads follow each other. */
function HistoryEntry({ entry, next }: { entry: PastAccount; next: PastAccount | undefined }) {
  const { t } = useTranslation("people");
  const end = entry.current || (next && next.firstReadAt === entry.changedBy) ? null
    : entry.changedBy ? t("accountHistory.notListed", { date: formatDateTime(entry.changedBy) })
      : t("accountHistory.connectionChanged", { date: formatDateTime(entry.lastReadAt) });
  return (
    <TimelineEntry
      title={<bdi>{entry.account === null ? t("accountHistory.rolesErased")
        : entry.roles.length > 0 ? entry.roles.join(", ") : t("accountList.roleUnknown")}</bdi>}
      status={entry.reach === "high" || entry.blocked ? (
        <StatusMark form="plain" label={t(entry.blocked ? "accountList.blocked" : "accountList.highAccess")} />
      ) : undefined}
      meta={[
        entry.notBefore
          ? t("accountHistory.beganBetween", { from: formatDateTime(entry.notBefore), until: formatDateTime(entry.firstReadAt) })
          : t("accountHistory.firstRead", { date: formatDateTime(entry.firstReadAt) }),
        end,
      ]}
    />
  );
}
