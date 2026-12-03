import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { StatusDot, type StatusDotVariant } from "@astryxdesign/core/StatusDot";
import { pixel, proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useToast } from "@astryxdesign/core/Toast";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, type ComponentProps } from "react";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { DateText } from "../ui/DateText";
import "../ui/icons";
import type { OcIconName } from "../ui/icons";
import { Person } from "../ui/Person";
import { WorkspacePending } from "../WorkspaceFeedback";
import type {
  Delivery, DeliveryChannel, DeliveryEvent, DeliveryFailure, DeliveryStatus, NotificationSettings,
} from "./transport";
import type { Loaded, NotificationsController } from "./useNotifications";
import "./notifications.css";

export const NOTIFICATIONS_DESCRIPTION = "Email and webhook messages about due, overdue and failed work";

const eventLabels: Record<DeliveryEvent, string> = {
  work_digest: "Daily digest",
  collection_incomplete: "Scheduled collection incomplete",
  test: "Test message",
};

const channelLabels: Record<DeliveryChannel, string> = { email: "Email", webhook: "Webhook" };

const failureLabels: Record<DeliveryFailure, string> = {
  unreachable: "Server unreachable",
  rejected: "Refused by the receiving server",
  timeout: "No answer in time",
  no_contact_address: "No contact email",
  member_inactive: "Member deactivated",
  not_configured: "Channel not set up",
};

type StatusForm = { label: string; icon: OcIconName | IconName; color: ComponentProps<typeof Icon>["color"] };

// Delivery states are icon and text with no pill; only a failed delivery needs attention.
function statusForm(delivery: Delivery): StatusForm {
  const status = delivery.status as DeliveryStatus;
  if (status === "sent") return { label: "Sent", icon: "oc:sent", color: "secondary" };
  if (status === "failed") return { label: "Failed", icon: "oc:needsAttention", color: "warning" };
  if (status === "suppressed") return { label: "Not sent", icon: "oc:notSent", color: "secondary" };
  return { label: delivery.attempts > 0 ? "Retrying" : "Queued", icon: "oc:queued", color: "secondary" };
}

function DeliveryStatusText({ delivery }: { delivery: Delivery }) {
  const form = statusForm(delivery);
  const failure = delivery.failure ? failureLabels[delivery.failure as DeliveryFailure] : null;
  return (
    <VStack gap={0.5}>
      <HStack gap={1.5} vAlign="center" className="oc-status-text">
        <Icon icon={form.icon} size="sm" color={form.color} />
        <Text type="body">{form.label}</Text>
      </HStack>
      {failure && (
        <Text type="supporting">
          {[failure, delivery.attempts > 0 ? `${delivery.attempts} ${delivery.attempts === 1 ? "attempt" : "attempts"}` : null]
            .filter(Boolean).join(" · ")}
        </Text>
      )}
      {delivery.nextAttemptAt && delivery.attempts > 0 && (
        <Text type="supporting">Next attempt <DateText value={delivery.nextAttemptAt} withTime /></Text>
      )}
    </VStack>
  );
}

function Recipient({ delivery }: { delivery: Delivery }) {
  if (!delivery.recipientMemberId) return <Text type="supporting">Webhook endpoint</Text>;
  return (
    <Person
      person={{ id: delivery.recipientMemberId, displayName: delivery.recipientName ?? "", active: true }}
      showId={!delivery.recipientName}
    />
  );
}

type ChannelHealth = { label: string; icon: OcIconName; variant: StatusDotVariant };

// The newest delivery that reached the channel decides its health; messages never attempted
// (suppressed, or queued) say nothing about it.
function lastAttempt(deliveries: readonly Delivery[], channel: DeliveryChannel) {
  return deliveries.find((delivery) => delivery.channel === channel && delivery.status !== "suppressed"
    && delivery.attempts > 0);
}

function channelHealth(configured: boolean, last: Delivery | undefined): ChannelHealth {
  if (!configured) return { label: "Not connected", icon: "oc:notConnected", variant: "neutral" };
  if (last && last.status !== "sent") return { label: "Needs attention", icon: "oc:needsAttention", variant: "warning" };
  return { label: "Connected", icon: "oc:connected", variant: "neutral" };
}

function ChannelRow({ channel, settings, deliveries }: {
  channel: DeliveryChannel; settings: NotificationSettings | null; deliveries: readonly Delivery[];
}) {
  const configured = settings?.[channel] === true;
  const last = lastAttempt(deliveries, channel);
  const health = channelHealth(configured, last);
  const failure = last?.failure ? failureLabels[last.failure as DeliveryFailure] : null;
  return (
    <ListItem
      label={<Text weight="semibold">{channelLabels[channel]}</Text>}
      description={(
        <VStack gap={0.5} className="notifications-detail">
          <HStack gap={1.5} vAlign="center">
            <StatusDot
              className="notifications-health-dot"
              variant={health.variant}
              label={health.label}
              icon={<Icon icon={health.icon} size="xsm" />}
            />
            <Text weight="medium" aria-hidden="true">{health.label}</Text>
          </HStack>
          <Text type="supporting">
            {!configured ? "Set up on the server that runs Open Compliance."
              : !last ? "No messages yet."
                : last.status === "sent" ? <>Last message sent <DateText value={last.finishedAt ?? last.createdAt} withTime /></>
                  : <>Last attempt not delivered: {failure ?? "no answer"} · <DateText value={last.createdAt} withTime /></>}
          </Text>
        </VStack>
      )}
    />
  );
}

function hour(value: number) {
  return `${String(value).padStart(2, "0")}:00 UTC`;
}

function Reminders({ settings }: { settings: NotificationSettings }) {
  return (
    <VStack as="section" gap={2} aria-labelledby="notifications-reminders">
      <Heading level={2} id="notifications-reminders">Reminders</Heading>
      <MetadataList columns="multi">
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
    </VStack>
  );
}

function DeliveryLog({ loaded, isNarrow, onLoadOlder, loadingOlder }: {
  loaded: Loaded; isNarrow: boolean; onLoadOlder: () => void; loadingOlder: boolean;
}) {
  const when: TableColumn<Delivery> = {
    key: "created",
    header: "Created",
    width: pixel(180),
    renderCell: (delivery) => <DateText value={delivery.createdAt} withTime />,
  };
  const message: TableColumn<Delivery> = {
    key: "message",
    header: "Message",
    width: proportional(2, { minWidth: isNarrow ? 0 : 200 }),
    renderCell: (delivery) => (
      <VStack gap={0.5}>
        <Text weight="semibold">{eventLabels[delivery.event as DeliveryEvent]}</Text>
        {isNarrow && (
          <>
            <Text type="supporting">
              {channelLabels[delivery.channel as DeliveryChannel]} · <DateText value={delivery.createdAt} withTime />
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
    { key: "recipient", header: "Recipient", width: proportional(2, { minWidth: 180 }), renderCell: (delivery) => <Recipient delivery={delivery} /> },
    { key: "channel", header: "Channel", width: pixel(104), renderCell: (delivery) => <Text>{channelLabels[delivery.channel as DeliveryChannel]}</Text> },
    { key: "status", header: "Status", width: proportional(2, { minWidth: 200 }), renderCell: (delivery) => <DeliveryStatusText delivery={delivery} /> },
    when,
  ];
  const count = loaded.deliveries.length;
  return (
    <VStack as="section" gap={2} aria-labelledby="notifications-log">
      <HStack gap={2} hAlign="between" vAlign="center" wrap="wrap">
        <Heading level={2} id="notifications-log">Delivery log</Heading>
        {count > 0 && (
          <Text type="supporting">{count} {count === 1 ? "message" : "messages"}{loaded.nextAfter ? " shown" : ""} · newest first</Text>
        )}
      </HStack>
      {count === 0 ? (
        <EmptyState
          title="No messages yet"
          description={loaded.settings
            ? `Each member's first digest is sent from ${hour(loaded.settings.digestHourUtc)} when they have work due. Send a test message to check delivery now.`
            : "Every message the server sends or holds back is listed here, newest first."}
          headingLevel={3}
        />
      ) : (
        <VStack className="notifications-table-frame">
          <Table aria-label="Delivery log" data={loaded.deliveries} idKey="id" density="compact" verticalAlign="top"
            columns={columns} />
        </VStack>
      )}
      {loaded.nextAfter && (
        <HStack><Button label="Show older" variant="secondary" isLoading={loadingOlder} onClick={onLoadOlder} /></HStack>
      )}
    </VStack>
  );
}

export function NotificationsAction({ controller }: { controller: NotificationsController }) {
  const { state, send, sending, refresh } = controller;
  const loaded = state.kind === "ready" ? state.loaded : state.kind === "unavailable" ? undefined : state.last;
  if (state.kind === "unavailable") return null;
  return (
    <HStack gap={2} wrap="wrap">
      <Button label="Refresh" variant="secondary" isLoading={state.kind === "loading"} onClick={refresh} />
      <Button label="Send test" variant="primary" isLoading={sending} isDisabled={!loaded?.settings} onClick={send} />
    </HStack>
  );
}

export default function NotificationsView({ controller }: { controller: NotificationsController }) {
  const { state, refresh, testResult, clearTestResult, loadOlder, loadingOlder } = controller;
  const isNarrow = useIsNarrow();
  const showToast = useToast();
  useEffect(() => {
    if (testResult?.kind !== "queued") return;
    showToast({ body: "Test message queued. Refresh to see its result." });
    clearTestResult();
  }, [testResult, showToast, clearTestResult]);

  if (state.kind === "unavailable") {
    return (
      <EmptyState
        title="Notifications unavailable"
        description="Only operators of a private workspace can see notifications."
        headingLevel={2}
      />
    );
  }
  const shown = state.kind === "ready" ? state.loaded : state.last;
  if (!shown) {
    return state.kind === "error"
      ? <Banner status="error" role="alert" title="Could not load notifications" endContent={<Button label="Retry" onClick={refresh} />} />
      : <WorkspacePending view="notifications" />;
  }
  return (
    <VStack as="section" gap={5} aria-label="Notifications" aria-busy={state.kind === "loading"}>
      {state.kind === "error" && (
        <Banner
          status="warning"
          role="status"
          title="Notifications could not be refreshed"
          description={<>Showing the log loaded at <DateText value={shown.loadedAt} withTime />.</>}
          endContent={<Button label="Retry" onClick={refresh} />}
        />
      )}
      {testResult?.kind === "failed" && (
        <Banner status="error" role="alert" title={testResult.message} />
      )}
      <VStack as="section" gap={2} aria-labelledby="notifications-channels">
        <Heading level={2} id="notifications-channels">Channels</Heading>
        <List aria-label="Notification channels" hasDividers>
          <ChannelRow channel="email" settings={shown.settings} deliveries={shown.deliveries} />
          <ChannelRow channel="webhook" settings={shown.settings} deliveries={shown.deliveries} />
        </List>
      </VStack>
      {shown.settings && <Reminders settings={shown.settings} />}
      <DeliveryLog loaded={shown} isNarrow={isNarrow} onLoadOlder={loadOlder} loadingOlder={loadingOlder} />
    </VStack>
  );
}
