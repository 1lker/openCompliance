import { CodeBlock } from "@astryxdesign/core/CodeBlock";
import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { getAuditEngagementFollowUp } from "../audit-engagements/transport";
import { connectionState } from "../connectors/connectionState";
import { INVENTORY_PROVIDERS, loadInventory, type InventoryProvider } from "../connectors/transport";
import { memberLabel } from "../members/memberText";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { InboxMessage, InboxMessages } from "../ui/InboxLayout";
import { Facts, PageFailure, PaneProperties } from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { inboxConnector, inboxConsequence } from "./inboxTitle";
import type { InboxItem } from "./transport";

/** The events whose notification is about one follow-up of an audit. */
const FOLLOW_UP_EVENTS: ReadonlySet<string> = new Set(["auditor_follow_up", "auditor_reply", "auditor_resolved"]);

function followUpOf(item: InboxItem): { engagement: string; followUp: string } | undefined {
  if (!FOLLOW_UP_EVENTS.has(item.event)) return;
  const params = new URLSearchParams(item.linkPath.split("?")[1]);
  const engagement = params.get("engagement");
  const followUp = params.get("followUp");
  return engagement && followUp ? { engagement, followUp } : undefined;
}

/** The connection as it is now, which may have changed since the notification. */
function ConnectorPreview({ access, provider }: { access: WorkspaceAccess; provider: InventoryProvider }) {
  const { t } = useTranslation(["evidence-connectors", "shell-home"]);
  const inventory = useQuery({
    queryKey: ["inbox", ...sessionScopeKey(access), "connectors"],
    queryFn: ({ signal }) => loadInventory(access, withRequestTimeout(signal)),
  });
  if (inventory.isPending) return <RegionSkeleton rows={3} label={t("shell-home:loading.loadingYourInbox")} />;
  if (inventory.isError) {
    return <PageFailure kind="refresh" title={t("connectors.theLatestConnectorStateCouldNotBe")} onRetry={() => { void inventory.refetch(); }} />;
  }
  const connector = inventory.data.find((entry) => entry.provider === provider);
  if (!connector) return null;
  const { state, detail } = connectionState(connector);
  return (
    <PaneProperties>
      <Facts
        placement="peek"
        items={[
          {
            label: t("connectors.status"),
            value: <ConnectorHealthText state={state} reason={detail} />,
          },
          { label: t("connectors.account"), value: connector.resourceName ?? connector.resources[0] },
          { label: t("connectors.lastAttempt"), value: connector.lastAttemptAt && <DateText value={connector.lastAttemptAt} withTime /> },
          { label: t("connectors.lastCompleteRun"), value: connector.lastCompleteRunAt && <DateText value={connector.lastCompleteRunAt} withTime /> },
          { label: t("connectors.nextRun"), value: connector.nextRunAt && <DateText value={connector.nextRunAt} withTime /> },
        ]}
      />
    </PaneProperties>
  );
}

/** The question an auditor asked and the latest answers, so the reader knows what is wanted before opening the audit. */
function FollowUpPreview({ access, engagement, followUp }: { access: WorkspaceAccess; engagement: string; followUp: string }) {
  const { t } = useTranslation("shell-home");
  const thread = useQuery({
    queryKey: ["inbox", ...sessionScopeKey(access), "follow-up", engagement, followUp],
    queryFn: async ({ signal }) => {
      const answer = await getAuditEngagementFollowUp(engagement, followUp, undefined, withRequestTimeout(signal));
      if (!sameMemberScope(answer.access, access)) throw new Error("Invalid follow-up scope");
      return answer;
    },
  });
  if (thread.isPending) return <RegionSkeleton rows={3} label={t("loading.loadingYourInbox")} />;
  // The audit may no longer be open to this member; the notification and its link stay as they are.
  if (thread.isError) return null;
  const written = [thread.data.followUp, ...[...thread.data.entries].reverse()].filter((entry) => entry.message);
  return (
    <InboxMessages aria-label={t("notifications.auditorFollowUp")}>
      {written.map((entry) => (
        <InboxMessage
          key={entry.id}
          name={memberLabel({ displayName: entry.author?.displayName ?? entry.authorDisplayName ?? "" })}
          time={<DateText value={entry.recordedAt} withTime />}
          text={entry.message ?? ""}
        />
      ))}
    </InboxMessages>
  );
}

/** Shows on the server why the nightly backup does not finish. */
const BACKUP_LOG_COMMAND = "docker compose logs backup";

/** The command that says why no backup finished: the reason is on the server, not in the app. */
function BackupPreview() {
  const { t } = useTranslation("shell-home");
  return (
    <PaneProperties>
      <Facts
        placement="stack"
        items={[{ label: t("inbox.backupCommand"), value: <CodeBlock code={BACKUP_LOG_COMMAND} isWrapped /> }]}
      />
    </PaneProperties>
  );
}

/** What the notification is about, read from its record, so the pane answers more than the row did. */
export function InboxPreview({ access, item }: { access: WorkspaceAccess; item: InboxItem }) {
  if (item.accessEnded) return null;
  if (item.event === "backup_overdue") return <BackupPreview />;
  const consequence = inboxConsequence(item);
  if (consequence) return <Text>{consequence}</Text>;
  const provider = INVENTORY_PROVIDERS.find((known) => known === inboxConnector(item));
  if (provider && !lacksViewCapability(access, "connectors")) return <ConnectorPreview access={access} provider={provider} />;
  const thread = followUpOf(item);
  return thread ? <FollowUpPreview key={item.id} access={access} {...thread} /> : null;
}
