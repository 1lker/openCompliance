import { i18n } from "../i18n";
import { formatCount } from "../ui/format";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ConnectorHealth, WorkspaceAccess } from "../api";
import { SIGNED_IN_PERSON_LABEL } from "../people/useMemberPeople";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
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
import { Pager } from "../ui/states";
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
import { PageUnavailable } from "../routes/ViewUnavailable";

const t = i18n.getFixedT(null, "shell-home");


const eventLabels: Record<DeliveryEvent, string> = {
  get work_digest() { return t("notifications.digest"); },
  get collection_incomplete() { return t("notifications.scheduledCollectionIncomplete"); },
  get policy_acknowledgement_reminder() { return t("notifications.policyAcknowledgementReminder"); },
  get check_failed() { return t("home.failedChecks"); },
  get connector_attention() { return t("notifications.connectorNeedsAttention"); },
  get auditor_follow_up() { return t("notifications.auditorFollowUp"); },
  get auditor_reply() { return t("notifications.replyToAFollowUp"); },
  get auditor_resolved() { return t("notifications.followUpResolved"); },
  get engagement_access() { return t("notifications.auditAccess"); },
  get assignment() { return t("notifications.assignedWork"); },
  get approval_requested() { return t("notifications.approvalAsked"); },
  get policy_approval_requested() { return t("notifications.policyApprovalAsked"); },
  get approval_decided() { return t("notifications.decisionRecorded"); },
  get mention() { return t("notifications.mention"); },
  get test() { return t("notifications.testMessage"); },
};


function deliveryEventLabel(event: string): string {
  return Object.hasOwn(eventLabels, event) ? eventLabels[event as DeliveryEvent] : t("notifications.notification");
}

const channelLabels: Record<LogChannel, string> = {
  get email() { return t("notifications.email"); },
  get webhook() { return t("notifications.webhook"); },
  get slack() { return t("nav.slack"); },
  get teams() { return t("notifications.microsoftTeams"); },
};

const channelNotSetUpConsequence: Record<DeliveryChannel, string> = {
  get email() { return t("notifications.emailDigestsAlertsAndTestMessages"); },
  get webhook() { return t("notifications.webhookAlertsAndTestMessagesCannot"); },
};

const failureLabels: Record<DeliveryFailure, string> = {
  get unreachable() { return t("notifications.serverUnreachable"); },
  get rejected() { return t("notifications.refusedByTheReceivingServer"); },
  get timeout() { return t("notifications.noAnswerInTime"); },
  get no_contact_address() { return t("notifications.noContactEmail"); },
  get member_inactive() { return t("notifications.memberDeactivated"); },
  get not_configured() { return t("notifications.channelNotSetUp"); },
  get before_setup() { return t("notifications.raisedBeforeThisChannelWasSet"); },
  get blocked_destination() { return t("notifications.addressNotAllowed"); },
  get opted_out() { return t("notifications.turnedOffByTheMember"); },
};

const sourceLabels: Record<ChoiceSource, string> = {
  get member() { return t("notifications.memberSChoice"); },
  get workspace() { return t("notifications.workspaceDefault"); },
  role: "default",
};

/** Which choice caused a message to a member: `As it happens, member's choice`. */
function choiceText(delivery: Delivery): string | null {
  const choice = delivery.choice as NotificationChoice | null | undefined;
  const source = delivery.choiceSource as ChoiceSource | null | undefined;
  if (!choice || !source) return null;
  return t("notifications.source", { choice: choiceLabel(choice), source: sourceLabels[source] });
}

const statusFilterLabels: Record<DeliveryStatus, string> = {
  get sent() { return t("notifications.sent"); },
  get pending() { return t("notifications.queuedOrRetrying"); },
  get failed() { return t("shell.failed"); },
  get suppressed() { return t("notifications.notSent"); },
};

const emptyFilterTitles: Record<DeliveryStatus, string> = {
  get sent() { return t("notifications.noSentMessages"); },
  get pending() { return t("notifications.nothingQueuedOrRetrying"); },
  get failed() { return t("notifications.noFailedMessages"); },
  get suppressed() { return t("notifications.noMessagesHeldBack"); },
};

const ALL_STATUSES = "all";

// Delivery statuses use the same icon-based status family as Channels above: check for Sent,
// warning for Retrying, error for Delivery failed, clock for Queued, plain for Not sent.
function DeliveryStatusMark({ delivery, size }: { delivery: Delivery; size?: "body" | "supporting" }) {
  const status = delivery.status as DeliveryStatus;
  if (status === "sent") return <StatusMark form="done" label={t("notifications.sent")} size={size} />;
  if (status === "failed") return <StatusMark form="failure" label={t("notifications.deliveryFailed")} size={size} />;
  if (status === "suppressed") return <StatusMark form="plain" label={t("notifications.notSent")} size={size} />;
  if (delivery.attempts > 0) return <StatusMark form="attention" label={t("notifications.retrying")} size={size} />;
  return <StatusMark form="plain" icon="clock" label={t("notifications.queued")} size={size} />;
}

function DeliveryStatusText({ delivery, inline = false }: { delivery: Delivery; inline?: boolean }) {
  const failure = delivery.failure ? failureLabels[delivery.failure as DeliveryFailure] : null;
  const attempts = failure && delivery.attempts > 0
    ? t("notifications.attempt", { count: delivery.attempts, value: formatCount(delivery.attempts) })
    : null;
  const nextAttempt = delivery.nextAttemptAt && delivery.attempts > 0 ? (
    <Text type="supporting" color="secondary">{t("notifications.nextAttempt")} <DateText value={delivery.nextAttemptAt} withTime /></Text>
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
  if (!delivery.recipientMemberId) return <Text>{t("notifications.webhookEndpoint")}</Text>;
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
  if (settings.email && settings.webhook) return t("notifications.yourEmailAndTheWebhook");
  if (settings.email) return t("notifications.yourEmail");
  if (settings.webhook) return t("notifications.theWebhook");
  return t("notifications.configuredChannels");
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
        t("notifications.noMessagesYet")
      ) : state.lastStatus === "sent" ? (
        <>{t("notifications.lastMessageSent")} <DateText value={state.lastAttemptAt} withTime /></>
      ) : (
        <InlineFacts
          items={[
            t("notifications.lastFailure", { reason: failure ?? t("notifications.noAnswer") }),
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

function retryWait(seconds: number) {
  if (seconds < 60) return t("notifications.second", { count: seconds, value: formatCount(seconds) });
  const hours = Math.floor(seconds / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  const remaining = seconds % 60;
  return [
    hours > 0 ? t("notifications.hour", { count: hours, value: formatCount(hours) }) : null,
    minutes > 0 ? t("notifications.minute", { count: minutes, value: formatCount(minutes) }) : null,
    remaining > 0 ? t("notifications.second", { count: remaining, value: formatCount(remaining) }) : null,
  ].filter(Boolean).join(" ");
}

function Reminders({ settings }: { settings: NotificationSettings }) {
  return (
    <SettingsGroup
      title={t("notifications.reminders")}
      headingId="notifications-reminders"
      description={SET_BY_SERVER_NOTE}
    >
      <SettingRows aria-label={t("notifications.reminders")}>
        <SettingRow label={t("notifications.dailyDigest")} value={<Text>{t("notifications.each", { hour: hour(settings.digestHourUtc) })}</Text>} />
        <SettingRow
          label={t("home.dueSoon")}
          value={(
            <Text>
              {settings.dueSoonDays == null ? t("notifications.notSetDigestsListOverdueWork")
                : t("notifications.within", { count: settings.dueSoonDays, value: formatCount(settings.dueSoonDays) })}
            </Text>
          )}
        />
        <SettingRow label={t("notifications.collectionAlert")} value={<Text>{t("notifications.operatorsOnceWhenScheduledCollectionIs")}</Text>} />
        <SettingRow
          label={t("notifications.retries")}
          value={<Text>{t("notifications.retriesAfter", { max: formatCount(settings.maxAttempts), wait: retryWait(settings.retrySeconds) })}</Text>}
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
      header: t("notifications.message"),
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
                    ? t("notifications.webhookEndpoint")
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
      header: t("notifications.message"),
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (delivery) => <Text weight="semibold">{deliveryEventLabel(delivery.event)}</Text>,
    },
    {
      key: "recipient",
      header: t("notifications.recipient"),
      width: proportional(1.8, { minWidth: 0 }),
      renderCell: (delivery) => <Recipient delivery={delivery} viewerMemberId={viewerMemberId} />,
    },
    {
      key: "channel",
      header: t("notifications.channel"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (delivery) => <Text>{channelLabels[delivery.channel as LogChannel]}</Text>,
    },
    {
      key: "status",
      header: t("notifications.status"),
      width: proportional(2.7, { minWidth: 0 }),
      renderCell: (delivery) => <DeliveryStatusText delivery={delivery} />,
    },
    {
      key: "created",
      header: t("notifications.created"),
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (delivery) => <DateText value={delivery.createdAt} withTime />,
    },
  ];
  const count = loaded.deliveries.length;
  const showAll = () => onStatusChange(null);
  const countText = count > 0
    ? t(nextAfter ? "notifications.shown" : "notifications.messages", { count, value: formatCount(count) })
    : undefined;

  return (
    <Region
      title={t("notifications.deliveryLog")}
      headingId="notifications-log"
      description={loaded.settings ? t("notifications.sendHelp", { target: testRecipientText(loaded.settings) }) : undefined}
    >
      {(count > 0 || status !== null || after !== null) && (
        <FilterBar count={countText}>
          <FilterSelector
            label={t("notifications.status")}
            options={[
              { value: ALL_STATUSES, label: t("notifications.allMessages") },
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
          title={t("notifications.noMessagesOnThisPage")}
          description={t("notifications.theLogChangedSinceThisPage")}
          headingLevel={3}
          actions={<ActionLink href={firstPageHref} label={t("notifications.goToTheFirstPage")} />}
        />
      ) : count === 0 && status !== null ? (
        <EmptyState
          isCompact
          title={emptyFilterTitles[status]}
          description={t("notifications.chooseAllMessagesToSeeThe")}
          headingLevel={3}
          actions={<Button label={t("notifications.showAll")} variant="secondary" onClick={showAll} />}
        />
      ) : count === 0 ? (
        <EmptyState
          isCompact
          title={t("notifications.noMessagesYetLabel")}
          description={loaded.settings
            ? t("notifications.start", { hour: hour(loaded.settings.digestHourUtc) })
            : t("notifications.everyMessageTheServerSendsOr")}
          headingLevel={3}
        />
      ) : (
        <RegisterTable
          kind="log"
          aria-label={t("notifications.deliveryLog")}
          aria-busy={loading}
          data={loaded.deliveries}
          idKey="id"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
      {(after !== null || nextAfter !== null) && (
        <Pager
          label={t("notifications.deliveryLogPages")}
          page={pageNumber}
          pageSize={REGISTER_PAGE_SIZE}
          itemCount={count}
          hasMore={nextAfter !== null}
          isDisabled={loading}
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
      <Button label={t("notifications.refresh")} variant="secondary" isLoading={state.kind === "loading"} onClick={refresh} />
      {loaded?.settings && (
        <Button
          label={t("notifications.sendTest")}
          variant="secondary"
          isLoading={sending}
          tooltip={t("notifications.send", { target: testRecipientText(loaded.settings) })}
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
        title={t("notifications.channels")}
        headingId="notifications-channels"
      >
        <ServerCapabilityNotSetUp
          capability="notifications"
          consequence={t("notifications.dailyDigestsCollectionAlertsAndTest")}
          access={access}
          showSteps
        />
      </SettingsGroup>
    );
  }
  return (
    <SettingsGroup
      title={t("notifications.channels")}
      headingId="notifications-channels"
      description={SET_BY_SERVER_NOTE}
    >
      <SettingRows aria-label={t("notifications.notificationChannels")}>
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
          guideAdvice={t("notifications.yourServerAdministratorTurnsItOn")}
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
        <PageUnavailable />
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
            title={t("notifications.couldNotLoadNotifications")}
            description={t("notifications.theNotificationSettingsAndDeliveryLog")}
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
      title={t("notifications.notificationsCouldNotBeRefreshed")}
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
          ? t("notifications.queuedFor", { target: testRecipientText(testResult.settings) })
          : t("notifications.testMessageQueued")}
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
          ? <Button label={t("shell.retry")} variant="secondary" isDisabled={sending} onClick={send} />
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
