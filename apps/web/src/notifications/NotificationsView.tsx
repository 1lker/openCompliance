import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ConnectorHealth, WorkspaceAccess } from "../api";
import { SIGNED_IN_PERSON_LABEL } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import "../ui/icons";
import {
  FilterBar,
  FilterSelector,
  InlineFacts,
  ItemLines,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  SettingRow,
  SettingRows,
  SettingsGroup,
  TightStack,
} from "../ui/layout";
import { NotSetUp, SET_BY_SERVER_NOTE } from "../ui/NotSetUp";
import { ServerCapabilityNotSetUp, serverCapabilityGuideHref } from "../server-setup/ServerCapabilityNotSetUp";
import { Person } from "../ui/Person";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { StatusMark } from "../ui/status/StatusMark";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  deliveryChannels, deliveryStatuses, type ChannelHealth, type ChannelHealthState, type Delivery,
  type DeliveryChannel, type DeliveryEvent, type DeliveryFailure, type DeliveryStatus, type LogChannel,
  type NotificationSettings,
} from "./transport";
import type { ChoiceSource, NotificationChoice } from "./choicesTransport";
import { choiceLabel, MyNotificationChoices, WorkspaceNotificationDefaults } from "./NotificationChoices";
import type { Loaded, NotificationsController } from "./useNotifications";
import { ActionLink } from "../ui/layout/ActionLink";

export const NOTIFICATIONS_DESCRIPTION = "Which events reach you, and how: as they happen, in your digest, or not at all.";

const eventLabels: Record<DeliveryEvent, string> = {
  work_digest: "Digest",
  collection_incomplete: "Scheduled collection incomplete",
  policy_acknowledgement_reminder: "Policy acknowledgement reminder",
  check_failed: "Failed checks",
  connector_attention: "Connector needs attention",
  auditor_follow_up: "Auditor follow-up",
  auditor_reply: "Reply to a follow-up",
  auditor_resolved: "Follow-up resolved",
  engagement_access: "Audit access",
  assignment: "Assigned work",
  approval_requested: "Approval asked",
  policy_approval_requested: "Policy approval asked",
  approval_decided: "Decision recorded",
  mention: "Mention",
  test: "Test message",
};

const UNKNOWN_EVENT_LABEL = "Notification";

function deliveryEventLabel(event: string): string {
  return Object.hasOwn(eventLabels, event) ? eventLabels[event as DeliveryEvent] : UNKNOWN_EVENT_LABEL;
}

const channelLabels: Record<LogChannel, string> = {
  email: "Email",
  webhook: "Webhook",
  slack: "Slack",
  teams: "Microsoft Teams",
};

const channelNotSetUpConsequence: Record<DeliveryChannel, string> = {
  email: "Email digests, alerts and test messages cannot be sent until email is set up.",
  webhook: "Webhook alerts and test messages cannot be sent until a webhook is set up.",
};

const failureLabels: Record<DeliveryFailure, string> = {
  unreachable: "Server unreachable",
  rejected: "Refused by the receiving server",
  timeout: "No answer in time",
  no_contact_address: "No contact email",
  member_inactive: "Member deactivated",
  not_configured: "Channel not set up",
  before_setup: "Raised before this channel was set up",
  blocked_destination: "Address not allowed",
  opted_out: "Turned off by the member",
};

const sourceLabels: Record<ChoiceSource, string> = {
  member: "member's choice",
  workspace: "workspace default",
  role: "default",
};

/** Which choice caused a message to a member: `As it happens, member's choice`. */
function choiceText(delivery: Delivery): string | null {
  const choice = delivery.choice as NotificationChoice | null | undefined;
  const source = delivery.choiceSource as ChoiceSource | null | undefined;
  if (!choice || !source) return null;
  return `${choiceLabel(choice)}, ${sourceLabels[source]}`;
}

const statusFilterLabels: Record<DeliveryStatus, string> = {
  sent: "Sent",
  pending: "Queued or retrying",
  failed: "Failed",
  suppressed: "Not sent",
};

const emptyFilterTitles: Record<DeliveryStatus, string> = {
  sent: "No sent messages",
  pending: "Nothing queued or retrying",
  failed: "No failed messages",
  suppressed: "No messages held back",
};

const ALL_STATUSES = "all";

// Delivery statuses use the same icon-based status family as Channels above: check for Sent,
// warning for Retrying, error for Delivery failed, clock for Queued, plain for Not sent.
function DeliveryStatusMark({ delivery, size }: { delivery: Delivery; size?: "body" | "supporting" }) {
  const status = delivery.status as DeliveryStatus;
  if (status === "sent") return <StatusMark form="done" label="Sent" size={size} />;
  if (status === "failed") return <StatusMark form="failure" label="Delivery failed" size={size} />;
  if (status === "suppressed") return <StatusMark form="plain" label="Not sent" size={size} />;
  if (delivery.attempts > 0) return <StatusMark form="attention" label="Retrying" size={size} />;
  return <StatusMark form="plain" icon="clock" label="Queued" size={size} />;
}

function DeliveryStatusText({ delivery, inline = false }: { delivery: Delivery; inline?: boolean }) {
  const failure = delivery.failure ? failureLabels[delivery.failure as DeliveryFailure] : null;
  const attempts = failure && delivery.attempts > 0
    ? `${delivery.attempts} ${delivery.attempts === 1 ? "attempt" : "attempts"}`
    : null;
  const nextAttempt = delivery.nextAttemptAt && delivery.attempts > 0 ? (
    <Text type="supporting" color="secondary">Next attempt <DateText value={delivery.nextAttemptAt} withTime /></Text>
  ) : null;
  if (inline) {
    return (
      <InlineFacts
        items={[
          <DeliveryStatusMark key="status" delivery={delivery} size="supporting" />,
          failure,
          attempts,
          nextAttempt,
          choiceText(delivery),
        ]}
      />
    );
  }
  const failureFacts = failure ? <InlineFacts items={[failure, attempts]} /> : null;
  const choice = choiceText(delivery);
  return (
    <TightStack>
      <DeliveryStatusMark delivery={delivery} />
      {failureFacts}
      {nextAttempt}
      {choice && <Text type="supporting" color="secondary">{choice}</Text>}
    </TightStack>
  );
}

function Recipient({
  delivery,
  viewerMemberId,
  size = "body",
}: {
  delivery: Delivery;
  viewerMemberId?: string;
  size?: "body" | "supporting";
}) {
  if (!delivery.recipientMemberId) return <Text>Webhook endpoint</Text>;
  return (
    <Person
      person={{ id: delivery.recipientMemberId, displayName: delivery.recipientName ?? "", active: true }}
      markers={delivery.recipientMemberId === viewerMemberId ? SIGNED_IN_PERSON_LABEL : undefined}
      showId={!delivery.recipientName}
      inline
      size={size}
    />
  );
}

function testRecipientText(settings: NotificationSettings) {
  if (settings.email && settings.webhook) return "your email and the webhook";
  if (settings.email) return "your email";
  if (settings.webhook) return "the webhook";
  return "configured channels";
}

// The server judges each channel from the newest message attempted on it in the whole log.
const channelHealth: Record<ChannelHealthState, ConnectorHealth> = {
  not_set_up: "not_configured",
  needs_attention: "degraded",
  connected: "verified",
};

function isChannelSetUp(channel: DeliveryChannel, channels: readonly ChannelHealth[], settings: NotificationSettings | null) {
  const entry = channels.find((item) => item.channel === channel);
  if (entry) return entry.health !== "not_set_up";
  return settings?.[channel] ?? false;
}

function ChannelRow({ channel, channels, settings }: {
  channel: DeliveryChannel;
  channels: readonly ChannelHealth[];
  settings: NotificationSettings | null;
}) {
  const state = channels.find((entry) => entry.channel === channel);
  const healthKey: ChannelHealthState = (state?.health as ChannelHealthState | undefined)
    ?? (settings?.[channel] ? "connected" : "not_set_up");
  const health = channelHealth[healthKey];
  const failure = state?.lastFailure ? failureLabels[state.lastFailure as DeliveryFailure] : null;
  return (
    <SettingRow
      label={channelLabels[channel]}
      description={!state?.lastAttemptAt ? (
        "No messages yet."
      ) : state.lastStatus === "sent" ? (
        <>Last message sent <DateText value={state.lastAttemptAt} withTime /></>
      ) : (
        <InlineFacts
          items={[
            `Last attempt not delivered: ${failure ?? "no answer"}`,
            <DateText value={state.lastAttemptAt} withTime />,
          ]}
        />
      )}
      value={<ConnectorHealthText state={health} />}
    />
  );
}

function hour(value: number) {
  return `${String(value).padStart(2, "0")}:00 UTC`;
}

function unit(value: number, singular: string, plural: string) {
  return `${value} ${value === 1 ? singular : plural}`;
}

function retryWait(seconds: number) {
  if (seconds < 60) return unit(seconds, "second", "seconds");
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const remaining = seconds % 60;
  return [
    hours > 0 ? unit(hours, "hour", "hours") : null,
    minutes > 0 ? unit(minutes, "minute", "minutes") : null,
    remaining > 0 ? unit(remaining, "second", "seconds") : null,
  ].filter(Boolean).join(" ");
}

function Reminders({ settings }: { settings: NotificationSettings }) {
  return (
    <SettingsGroup
      title="Reminders"
      headingId="notifications-reminders"
      description={SET_BY_SERVER_NOTE}
    >
      <SettingRows aria-label="Reminders">
        <SettingRow label="Daily digest" value={<Text>Each member, from {hour(settings.digestHourUtc)}</Text>} />
        <SettingRow
          label="Due soon"
          value={(
            <Text>
              {settings.dueSoonDays == null ? "Not set. Digests list overdue work only."
                : `Within ${settings.dueSoonDays} ${settings.dueSoonDays === 1 ? "day" : "days"}`}
            </Text>
          )}
        />
        <SettingRow label="Collection alert" value={<Text>Operators, once when scheduled collection is incomplete</Text>} />
        <SettingRow
          label="Retries"
          value={<Text>Up to {settings.maxAttempts} attempts, first retry after {retryWait(settings.retrySeconds)}</Text>}
        />
      </SettingRows>
    </SettingsGroup>
  );
}

function DeliveryLog({
  loaded,
  viewerMemberId,
  loading,
  status,
  after,
  nextAfter,
  pageNumber,
  firstPageHref,
  getPageHref,
  onStatusChange,
}: {
  loaded: Loaded;
  viewerMemberId?: string;
  loading: boolean;
  status: DeliveryStatus | null;
  after: string | null;
  nextAfter: string | null;
  pageNumber: number;
  firstPageHref: string;
  getPageHref: (page: number) => string;
  onStatusChange: (status: DeliveryStatus | null) => void;
}) {
  const narrowColumns: TableColumn<Delivery>[] = [
    {
      key: "message",
      header: "Message",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (delivery) => (
        <ItemLines
          lead={deliveryEventLabel(delivery.event)}
          supporting={(
            <InlineFacts
              items={[
                delivery.recipientMemberId ? (
                  <Recipient key="recipient" delivery={delivery} viewerMemberId={viewerMemberId} size="supporting" />
                ) : (
                  delivery.channel === "webhook"
                    ? "Webhook endpoint"
                    : channelLabels[delivery.channel as LogChannel]
                ),
                delivery.recipientMemberId ? channelLabels[delivery.channel as LogChannel] : null,
                <DateText key="created" value={delivery.createdAt} withTime />,
              ]}
            />
          )}
          body={<DeliveryStatusText delivery={delivery} inline />}
        />
      ),
    },
  ];
  const columns: TableColumn<Delivery>[] = [
    {
      key: "message",
      header: "Message",
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (delivery) => <Text weight="semibold">{deliveryEventLabel(delivery.event)}</Text>,
    },
    {
      key: "recipient",
      header: "Recipient",
      width: proportional(1.8, { minWidth: 0 }),
      renderCell: (delivery) => <Recipient delivery={delivery} viewerMemberId={viewerMemberId} />,
    },
    {
      key: "channel",
      header: "Channel",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (delivery) => <Text>{channelLabels[delivery.channel as LogChannel]}</Text>,
    },
    {
      key: "status",
      header: "Status",
      width: proportional(2.7, { minWidth: 0 }),
      renderCell: (delivery) => <DeliveryStatusText delivery={delivery} />,
    },
    {
      key: "created",
      header: "Created",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (delivery) => <DateText value={delivery.createdAt} withTime />,
    },
  ];
  const count = loaded.deliveries.length;
  const showAll = () => onStatusChange(null);
  const countText = count > 0
    ? `${count} ${count === 1 ? "message" : "messages"}${nextAfter ? " shown" : ""} · newest first`
    : undefined;

  return (
    <Region
      title="Delivery log"
      headingId="notifications-log"
      description={loaded.settings ? `Send test queues a test message to ${testRecipientText(loaded.settings)}.` : undefined}
    >
      {(count > 0 || status !== null || after !== null) && (
        <FilterBar count={countText}>
          <FilterSelector
            label="Status"
            options={[
              { value: ALL_STATUSES, label: "All messages" },
              ...deliveryStatuses.map((value) => ({ value, label: statusFilterLabels[value] })),
            ]}
            value={status ?? ALL_STATUSES}
            defaultValue={ALL_STATUSES}
            onChange={(value) => onStatusChange(value === ALL_STATUSES ? null : value as DeliveryStatus)}
          />
        </FilterBar>
      )}
      {count === 0 && after !== null ? (
        <EmptyState
          isCompact
          title="No messages on this page"
          description="The log changed since this page was read; it starts again on the first page."
          headingLevel={3}
          actions={<ActionLink href={firstPageHref} label="Go to the first page" />}
        />
      ) : count === 0 && status !== null ? (
        <EmptyState
          isCompact
          title={emptyFilterTitles[status]}
          description="Choose All messages to see the rest of the log."
          headingLevel={3}
          actions={<Button label="Show all" variant="secondary" onClick={showAll} />}
        />
      ) : count === 0 ? (
        <EmptyState
          isCompact
          title="No messages yet"
          description={loaded.settings
            ? `Daily digests start from ${hour(loaded.settings.digestHourUtc)} for members with work due.`
            : "Every message the server sends or holds back is listed here, newest first."}
          headingLevel={3}
        />
      ) : (
        <RegisterTable
          kind="log"
          aria-label="Delivery log"
          aria-busy={loading}
          data={loaded.deliveries}
          idKey="id"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
      {(after !== null || nextAfter !== null) && (
        <Pagination
          variant="none"
          label="Delivery log pages"
          page={pageNumber}
          hasMore={nextAfter !== null}
          isDisabled={loading}
          onChange={() => undefined}
          getPageHref={getPageHref}
        />
      )}
    </Region>
  );
}

export function NotificationsAction({ controller }: { controller: NotificationsController }) {
  const { state, send, sending, refresh } = controller;
  if (state.kind === "unavailable" || state.kind === "error") return null;
  const loaded = state.kind === "ready" ? state.loaded : state.last;
  return (
    <>
      <Button label="Refresh" variant="secondary" isLoading={state.kind === "loading"} onClick={refresh} />
      {loaded?.settings && (
        <Button
          label="Send test"
          variant="secondary"
          isLoading={sending}
          tooltip={`Send a test message to ${testRecipientText(loaded.settings)}`}
          onClick={send}
        />
      )}
    </>
  );
}

function ChannelsSection({ shown, access }: { shown: Loaded; access: WorkspaceAccess | undefined }) {
  const configured = deliveryChannels.filter((channel) => isChannelSetUp(channel, shown.channels, shown.settings));
  const unconfigured = deliveryChannels.filter((channel) => !isChannelSetUp(channel, shown.channels, shown.settings));
  if (configured.length === 0) {
    return (
      <SettingsGroup
        title="Channels"
        headingId="notifications-channels"
      >
        <ServerCapabilityNotSetUp
          capability="notifications"
          consequence="Daily digests, collection alerts and test messages cannot be sent until email or a webhook is set up."
          access={access}
          showSteps
        />
      </SettingsGroup>
    );
  }
  return (
    <SettingsGroup
      title="Channels"
      headingId="notifications-channels"
      description={SET_BY_SERVER_NOTE}
    >
      <SettingRows aria-label="Notification channels">
        {configured.map((channel) => (
          <ChannelRow key={channel} channel={channel} channels={shown.channels} settings={shown.settings} />
        ))}
      </SettingRows>
      {unconfigured.map((channel) => (
        <NotSetUp
          key={channel}
          capability={channelLabels[channel]}
          consequence={channelNotSetUpConsequence[channel]}
          access={access}
          setupGuideHref={serverCapabilityGuideHref.notifications}
          guideAdvice="Your server administrator turns it on in the server's settings, as the guide lists."
        />
      ))}
    </SettingsGroup>
  );
}

/** Settings, Notifications, for a member who does not administer the workspace: their own choices only. */
export function MemberNotificationsView({ access }: { access: WorkspaceAccess }) {
  return (
    <Page type="settings">
      <MyNotificationChoices access={access} />
    </Page>
  );
}

export default function NotificationsView({ controller }: { controller: NotificationsController }) {
  const {
    access, state, refresh, send, sending, testResult, clearTestResult,
    status, after, nextAfter, pageNumber, firstPageHref, getPageHref, setStatus,
  } = controller;

  const personal = access ? (
    <>
      <MyNotificationChoices access={access} />
      <WorkspaceNotificationDefaults access={access} />
    </>
  ) : null;
  if (state.kind === "unavailable") {
    return (
      <Page type="settings">
        {personal}
        <PageFailure
          kind="denied"
          headingLevel={2}
          title="Notifications unavailable"
        />
      </Page>
    );
  }
  const shown = state.kind === "ready" ? state.loaded : state.last;
  if (!shown) {
    return state.kind === "error"
      ? (
        <Page type="settings">
          {personal}
          <PageFailure
            kind="load"
            headingLevel={2}
            title="Could not load notifications"
            description="The notification settings and delivery log could not be read. Try again."
            onRetry={refresh}
          />
        </Page>
      )
      : <WorkspacePending view="notifications" />;
  }
  const anyChannelSetUp = deliveryChannels.some((channel) => isChannelSetUp(channel, shown.channels, shown.settings));
  const showDeliveryLog = anyChannelSetUp || shown.deliveries.length > 0 || status !== null || after !== null;
  const refreshNotice = state.kind === "error" ? (
    <PageFailure
      kind="refresh"
      title="Notifications could not be refreshed"
      loadedAt={shown.loadedAt}
      onRetry={refresh}
    />
  ) : undefined;
  const testNotice = testResult ? (
    testResult.kind === "queued" ? (
      <Banner
        status="info"
        role="status"
        title={testResult.settings
          ? `Test message queued for ${testRecipientText(testResult.settings)}`
          : "Test message queued"}
        isDismissable
        onDismiss={clearTestResult}
      />
    ) : (
      <Banner
        status="error"
        role="alert"
        collapsible={false}
        title={testResult.message}
        endContent={testResult.retryable
          ? <Button label="Retry" variant="secondary" isDisabled={sending} onClick={send} />
          : undefined}
      />
    )
  ) : undefined;
  const notice = refreshNotice ?? testNotice;
  return (
    <Page type="settings" isBusy={state.kind === "loading"} notice={notice}>
      {personal}
      <ChannelsSection shown={shown} access={access} />
      {shown.settings && <Reminders settings={shown.settings} />}
      {showDeliveryLog && (
        <DeliveryLog
          loaded={shown}
          viewerMemberId={access?.memberId}
          loading={state.kind === "loading"}
          status={status}
          after={after}
          nextAfter={nextAfter}
          pageNumber={pageNumber}
          firstPageHref={firstPageHref}
          getPageHref={getPageHref}
          onStatusChange={setStatus}
        />
      )}
    </Page>
  );
}
