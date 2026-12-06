import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect } from "react";
import type { ConnectorHealth, WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import "../ui/icons";
import { NotSetUp } from "../ui/NotSetUp";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { LifecycleText, type LifecycleState } from "../ui/status/LifecycleText";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  deliveryChannels, deliveryStatuses, type ChannelHealth, type ChannelHealthState, type Delivery,
  type DeliveryChannel, type DeliveryEvent, type DeliveryFailure, type DeliveryStatus, type NotificationSettings,
} from "./transport";
import type { Loaded, NotificationsController } from "./useNotifications";
import "./notifications.css";

export const NOTIFICATIONS_DESCRIPTION = "Email and webhook messages about due, overdue and failed work.";

const eventLabels: Record<DeliveryEvent, string> = {
  work_digest: "Daily digest",
  collection_incomplete: "Scheduled collection incomplete",
  test: "Test message",
};

const channelLabels: Record<DeliveryChannel, string> = { email: "Email", webhook: "Webhook" };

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
};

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

// A delivery is work: sent is done, queued or retrying is in progress, held back is plain, and a failed delivery is a failure.
function deliveryState(delivery: Delivery): LifecycleState<"delivery"> {
  const status = delivery.status as DeliveryStatus;
  if (status === "sent" || status === "failed" || status === "suppressed") return status;
  return delivery.attempts > 0 ? "retrying" : "queued";
}

function DeliveryStatusText({ delivery }: { delivery: Delivery }) {
  const failure = delivery.failure ? failureLabels[delivery.failure as DeliveryFailure] : null;
  return (
    <VStack gap={0.5} className="notifications-detail">
      <LifecycleText kind="delivery" state={deliveryState(delivery)} />
      {failure && (
        <Text type="supporting" color="secondary" className="oc-facts-line">
          <Fact>{failure}</Fact>
          {delivery.attempts > 0 && (
            <Fact>{delivery.attempts} {delivery.attempts === 1 ? "attempt" : "attempts"}</Fact>
          )}
        </Text>
      )}
      {delivery.nextAttemptAt && delivery.attempts > 0 && (
        <Text type="supporting" color="secondary">Next attempt <DateText value={delivery.nextAttemptAt} withTime /></Text>
      )}
    </VStack>
  );
}

function Recipient({ delivery }: { delivery: Delivery }) {
  if (!delivery.recipientMemberId) return <Text>Webhook endpoint</Text>;
  return (
    <Person
      person={{ id: delivery.recipientMemberId, displayName: delivery.recipientName ?? "", active: true }}
      showId={!delivery.recipientName}
    />
  );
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
    <ListItem
      label={<Text weight="semibold">{channelLabels[channel]}</Text>}
      description={(
        <VStack gap={0.5} className="notifications-detail">
          <ConnectorHealthText state={health} />
          {!state?.lastAttemptAt ? (
            <Text type="supporting" color="secondary">No messages yet.</Text>
          ) : state.lastStatus === "sent" ? (
            <Text type="supporting" color="secondary">Last message sent <DateText value={state.lastAttemptAt} withTime /></Text>
          ) : (
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>Last attempt not delivered: {failure ?? "no answer"}</Fact>
              <Fact><DateText value={state.lastAttemptAt} withTime /></Fact>
            </Text>
          )}
        </VStack>
      )}
    />
  );
}

function hour(value: number) {
  return `${String(value).padStart(2, "0")}:00 UTC`;
}

function Reminders({ settings, isNarrow }: { settings: NotificationSettings; isNarrow: boolean }) {
  return (
    <Region title="Reminders" headingId="notifications-reminders">
      <MetadataList
        orientation={isNarrow ? "vertical" : "horizontal"}
        label={isNarrow ? { position: "top" } : undefined}
      >
        <MetadataListItem label="Daily digest">
          <Text>Each member, from {hour(settings.digestHourUtc)}</Text>
        </MetadataListItem>
        <MetadataListItem label="Due soon">
          <Text>
            {settings.dueSoonDays == null ? "Not set, digests list overdue work only"
              : `Within ${settings.dueSoonDays} ${settings.dueSoonDays === 1 ? "day" : "days"}`}
          </Text>
        </MetadataListItem>
        <MetadataListItem label="Collection alert">
          <Text>Operators, once per streak of incomplete scheduled runs</Text>
        </MetadataListItem>
        <MetadataListItem label="Retries">
          <Text>Up to {settings.maxAttempts} attempts, first retry after {settings.retrySeconds} s</Text>
        </MetadataListItem>
      </MetadataList>
    </Region>
  );
}

function DeliveryLog({
  loaded,
  loading,
  isNarrow,
  status,
  after,
  nextAfter,
  pageNumber,
  firstPageHref,
  getPageHref,
  onStatusChange,
}: {
  loaded: Loaded;
  loading: boolean;
  isNarrow: boolean;
  status: DeliveryStatus | null;
  after: string | null;
  nextAfter: string | null;
  pageNumber: number;
  firstPageHref: string;
  getPageHref: (page: number) => string;
  onStatusChange: (status: DeliveryStatus | null) => void;
}) {
  const message: TableColumn<Delivery> = {
    key: "message",
    header: "Message",
    renderCell: (delivery) => (
      <VStack gap={isNarrow ? 1 : 0.5}>
        <Text weight="semibold">{eventLabels[delivery.event as DeliveryEvent]}</Text>
        {isNarrow && (
          <>
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{channelLabels[delivery.channel as DeliveryChannel]}</Fact>
              <Fact><DateText value={delivery.createdAt} withTime /></Fact>
            </Text>
            <Recipient delivery={delivery} />
            <DeliveryStatusText delivery={delivery} />
          </>
        )}
      </VStack>
    ),
  };
  const columns: TableColumn<Delivery>[] = isNarrow ? [message] : [
    message,
    { key: "recipient", header: "Recipient", renderCell: (delivery) => <Recipient delivery={delivery} /> },
    { key: "channel", header: "Channel", renderCell: (delivery) => <Text>{channelLabels[delivery.channel as DeliveryChannel]}</Text> },
    { key: "status", header: "Status", renderCell: (delivery) => <DeliveryStatusText delivery={delivery} /> },
    { key: "created", header: "Created", renderCell: (delivery) => <DateText value={delivery.createdAt} withTime /> },
  ];
  const count = loaded.deliveries.length;
  const showAll = () => onStatusChange(null);
  const statusFilter = (
    <Selector
      label="Status"
      width={isNarrow ? "100%" : undefined}
      options={[
        { value: ALL_STATUSES, label: "All messages" },
        ...deliveryStatuses.map((value) => ({ value, label: statusFilterLabels[value] })),
      ]}
      value={status ?? ALL_STATUSES}
      onChange={(value) => onStatusChange(value === ALL_STATUSES ? null : value as DeliveryStatus)}
    />
  );
  const countText = count > 0 ? (
    <Text type="supporting" color="secondary" role="status" hasTabularNumbers>
      {count} {count === 1 ? "message" : "messages"}{nextAfter ? " shown" : ""} · newest first
    </Text>
  ) : null;
  return (
    <Region title="Delivery log" headingId="notifications-log">
      <VStack gap={3} className="oc-whole-times">
        {(count > 0 || status !== null || after !== null) && (
          isNarrow ? (
            <VStack gap={2}>
              {statusFilter}
              {countText}
            </VStack>
          ) : (
            <HStack gap={3} vAlign="end" justify="between" wrap="wrap">
              {statusFilter}
              {countText}
            </HStack>
          )
        )}
        {count === 0 && after !== null ? (
          <EmptyState
            isCompact
            title="No messages on this page"
            description="The log changed since this page was read; it starts again on the first page."
            headingLevel={3}
            actions={<Link href={firstPageHref} hasUnderline>Go to the first page</Link>}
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
              ? `Each member's first digest is sent from ${hour(loaded.settings.digestHourUtc)} when they have work due. Send a test message to check delivery now.`
              : "Every message the server sends or holds back is listed here, newest first."}
            headingLevel={3}
          />
        ) : (
          <Table
            aria-label="Delivery log"
            aria-busy={loading}
            data={loaded.deliveries}
            idKey="id"
            density="compact"
            dividers="rows"
            hasHover
            verticalAlign="middle"
            columns={columns}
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
      </VStack>
    </Region>
  );
}

export function NotificationsAction({ controller }: { controller: NotificationsController }) {
  const { state, send, sending, refresh } = controller;
  const loaded = state.kind === "ready" ? state.loaded : state.kind === "unavailable" ? undefined : state.last;
  if (state.kind === "unavailable") return null;
  return (
    <HStack gap={2} wrap="wrap">
      <Button label="Refresh" variant="secondary" isLoading={state.kind === "loading"} onClick={refresh} />
      {loaded?.settings && (
        <Button label="Send test" variant="secondary" isLoading={sending} onClick={send} />
      )}
    </HStack>
  );
}

function ChannelsSection({ shown, access }: { shown: Loaded; access: WorkspaceAccess | undefined }) {
  const configured = deliveryChannels.filter((channel) => isChannelSetUp(channel, shown.channels, shown.settings));
  const unconfigured = deliveryChannels.filter((channel) => !isChannelSetUp(channel, shown.channels, shown.settings));
  if (configured.length === 0) {
    return (
      <NotSetUp
        capability="Email and webhook notifications"
        consequence="Daily digests, collection alerts and test messages cannot be sent until email or a webhook is set up."
        access={access}
        headingLevel={2}
      />
    );
  }
  return (
    <Region title="Channels" headingId="notifications-channels">
      <VStack gap={3}>
        <List aria-label="Notification channels" hasDividers edge="flush">
          {configured.map((channel) => (
            <ChannelRow key={channel} channel={channel} channels={shown.channels} settings={shown.settings} />
          ))}
        </List>
        {unconfigured.map((channel) => (
          <NotSetUp
            key={channel}
            capability={channelLabels[channel]}
            consequence={channelNotSetUpConsequence[channel]}
            access={access}
          />
        ))}
      </VStack>
    </Region>
  );
}

export default function NotificationsView({ controller }: { controller: NotificationsController }) {
  const {
    access, state, refresh, send, testResult, clearTestResult,
    status, after, nextAfter, pageNumber, firstPageHref, getPageHref, setStatus,
  } = controller;
  const isNarrow = useIsNarrow();
  const toast = useActionToast();
  useEffect(() => {
    if (!testResult) return;
    if (testResult.kind === "queued") {
      toast.done("Test message queued. Refresh to see its result.");
    } else {
      toast.failed(testResult.message, testResult.retryable ? { retry: send } : undefined);
    }
    clearTestResult();
  }, [testResult, toast, send, clearTestResult]);

  if (state.kind === "unavailable") {
    return (
      <Banner
        status="warning"
        role="alert"
        title={<Heading level={2}>Notifications unavailable</Heading>}
        description="Only operators of a private workspace can see notifications."
      />
    );
  }
  const shown = state.kind === "ready" ? state.loaded : state.last;
  if (!shown) {
    return state.kind === "error"
      ? (
        <Banner
          status="error"
          role="alert"
          title={<Heading level={2}>Could not load notifications</Heading>}
          description="The notification settings and delivery log could not be read. Try again."
          endContent={<Button label="Retry" variant="secondary" onClick={refresh} />}
        />
      )
      : <WorkspacePending view="notifications" />;
  }
  const anyChannelSetUp = deliveryChannels.some((channel) => isChannelSetUp(channel, shown.channels, shown.settings));
  const showDeliveryLog = anyChannelSetUp || shown.deliveries.length > 0 || status !== null || after !== null;
  return (
    <VStack gap={5} aria-busy={state.kind === "loading"}>
      {state.kind === "error" && (
        <Banner
          status="warning"
          role="status"
          title="Notifications could not be refreshed"
          description={<>Showing the log loaded at <DateText value={shown.loadedAt} withTime />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={refresh} />}
        />
      )}
      <ChannelsSection shown={shown} access={access} />
      {shown.settings && <Reminders settings={shown.settings} isNarrow={isNarrow} />}
      {showDeliveryLog && (
        <DeliveryLog
          loaded={shown}
          loading={state.kind === "loading"}
          isNarrow={isNarrow}
          status={status}
          after={after}
          nextAfter={nextAfter}
          pageNumber={pageNumber}
          firstPageHref={firstPageHref}
          getPageHref={getPageHref}
          onStatusChange={setStatus}
        />
      )}
    </VStack>
  );
}
