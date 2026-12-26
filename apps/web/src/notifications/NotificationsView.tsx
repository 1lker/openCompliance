import { useListSearch } from "../routes/useListSearch";
import { i18n } from "../i18n";
import { formatCount, formatHourUtc } from "../ui/format";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import type { ConnectorHealth, WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import "../ui/icons";
import {
  Facts,
  EmptyState as SearchEmpty,
  FilterBar,
  FilterSelector,
  InlineFacts,
  InlineRow,
  ItemLines,
  Notice,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  RowHoverActions,
  SettingRow,
  SettingRows,
  SettingsGroup,
  TightStack,
} from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { ServerCapabilityNotSetUp, serverCapabilityGuideHref } from "../server-setup/ServerCapabilityNotSetUp";
import { Person } from "../ui/Person";
import { Pager } from "../ui/states";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { StatusMark } from "../ui/status/StatusMark";
import { WorkspacePending } from "../WorkspaceFeedback";
import {
  deliveryChannels, deliveryStatuses, type ChannelHealth, type ChannelHealthState, type Delivery,
  type DeliveryChannel, type DeliveryEvent, type DeliveryFailure, type DeliveryStatus, type LogChannel,
  type NotificationSettings, type WorkspaceReminderSettings,
  readDelivery, retryDelivery, saveReminderSettings,
} from "./transport";
import { testRecipientText } from "./NotificationsAction";
import { recordLabels } from "./recordLabels";
import { Destinations } from "./Destinations";
import { EmailChannelActions, emailRelaySummary, setsUpEmailHere, useEmailSettings } from "./EmailSetup";
import { SlackMessagesActions, useSlackMessages } from "./SlackMessages";
import { ReminderDrawer, weekdayLabel } from "./ReminderDrawer";
import type { ChoiceSource, NotificationChoice } from "./choicesTransport";
import { choiceLabel, MyNotificationChoices, WorkspaceNotificationDefaults } from "./NotificationChoices";
import type { Loaded, NotificationsController } from "./useNotifications";
import { ActionLink } from "../ui/layout/ActionLink";
import { canManageSignIn } from "../workspace-session/capabilities";
import { PageUnavailable } from "../routes/ViewUnavailable";

const t = i18n.getFixedT(null, "shell-home");


const eventLabels: Record<Exclude<DeliveryEvent, keyof typeof recordLabels>, string> = {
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
  get offboarding_overdue() { return t("notifications.offboardingOverdue"); },
  get vendor_signal_changed() { return t("notifications.vendorSignalChanged"); },
  get new_hire_overdue() { return t("notifications.newHireOverdue"); },
  get access_review_assigned() { return t("notifications.accessReviewAssigned"); },
  get access_review_overdue() { return t("notifications.accessReviewOverdue"); },
  get access_review_not_started() { return t("notifications.accessReviewNotStarted"); },
  get audit_request_asked() { return t("notifications.auditRequestAsked"); },
  get audit_requests_added() { return t("notifications.auditRequestsAdded"); },
  get audit_request_answered() { return t("notifications.auditRequestAnswered"); },
  get audit_request_returned() { return t("notifications.auditRequestReturned"); },
  get audit_request_message() { return t("notifications.auditRequestMessage"); },
  get audit_completed() { return t("notifications.auditCompleted"); },
  get trust_center_proof_expiring() { return t("notifications.trustCenterProofExpiring"); },
  get trust_center_proof_expired() { return t("notifications.trustCenterProofExpired"); },
  get policy_exception_ending() { return t("notifications.policyExceptionEnding"); },
  get mention() { return t("notifications.mention"); },
  get comment_reply() { return t("notifications.commentReply"); },
  get requested_task_finished() { return t("notifications.requestedTaskFinished"); },
  get returned_for_changes() { return t("notifications.returnedForChanges"); },
  get retest_ready() { return t("notifications.retestReady"); },
  get finding_reported() { return t("notifications.findingReported"); },
  get backup_overdue() { return t("notifications.backupOverdue"); },
  get test() { return t("notifications.testMessage"); },
};


function deliveryEventLabel(event: string): string {
  if (Object.hasOwn(recordLabels, event)) return recordLabels[event as keyof typeof recordLabels];
  return Object.hasOwn(eventLabels, event) ? eventLabels[event as keyof typeof eventLabels] : t("notifications.notification");
}

const channelLabels: Record<LogChannel, string> = {
  get email() { return t("notifications.email"); },
  get webhook() { return t("notifications.webhook"); },
  get slack() { return t("nav.slack"); },
  get teams() { return t("notifications.microsoftTeams"); },
  get slack_direct() { return t("notifications.slackMessages.channel"); },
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
  get no_access() { return t("notifications.memberCanNoLongerOpenIt"); },
  get not_configured() { return t("notifications.channelNotSetUp"); },
  get before_setup() { return t("notifications.raisedBeforeThisChannelWasSet"); },
  get blocked_destination() { return t("notifications.addressNotAllowed"); },
  get opted_out() { return t("notifications.turnedOffByTheMember"); },
  get slack_person_not_found() { return t("notifications.slackMessages.personNotFound"); },
  get slack_person_unclear() { return t("notifications.slackMessages.personUnclear"); },
  get slack_access_refused() { return t("notifications.slackMessages.accessRefused"); },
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
  if (!delivery.recipientMemberId) return <Text>{delivery.destinationName?.trim() || t("notifications.webhookEndpoint")}</Text>;
  return (
    <Person
      person={{ id: delivery.recipientMemberId, displayName: delivery.recipientName ?? "", active: true }}
      markers={delivery.recipientMemberId === viewerMemberId ? t("notifications.you") : undefined}
      showId={!delivery.recipientName}
      inline
      size={size}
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

function ChannelRow({ channel, channels, settings, summary, actions }: {
  channel: DeliveryChannel;
  channels: readonly ChannelHealth[];
  settings: NotificationSettings | null;
  /** What the channel sends through, ahead of its last message, when Settings set it up. */
  summary?: ReactNode;
  actions?: ReactNode;
}) {
  const state = channels.find((entry) => entry.channel === channel);
  const healthKey: ChannelHealthState = (state?.health as ChannelHealthState | undefined)
    ?? (settings?.[channel] ? "connected" : "not_set_up");
  const health = channelHealth[healthKey];
  return (
    <ChannelStateRow label={channelLabels[channel]} state={state} health={health} summary={summary} actions={actions} />
  );
}

/** One channel: how its last message went, its state and its actions. */
function ChannelStateRow({ label, state, health, summary, actions }: {
  label: string;
  state?: Pick<ChannelHealth, "lastStatus" | "lastFailure" | "lastAttemptAt">;
  health: ConnectorHealth;
  summary?: ReactNode;
  actions?: ReactNode;
}) {
  const failure = state?.lastFailure ? failureLabels[state.lastFailure as DeliveryFailure] : null;
  const lastMessage = !state?.lastAttemptAt ? (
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
  );
  return (
    <SettingRow
      label={label}
      description={summary ? <InlineFacts items={[summary, lastMessage]} /> : lastMessage}
      value={actions
        ? <InlineRow justify="end"><ConnectorHealthText state={health} />{actions}</InlineRow>
        : <ConnectorHealthText state={health} />}
    />
  );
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

/**
 * When reminders go out. The digest hour, weekly day and due-soon window are the workspace's own, which an
 * administrator edits here; how often a failed message is tried again stays with the server.
 */
function Reminders({ settings, workspaceSettings, access, onChanged }: {
  settings: NotificationSettings | null;
  workspaceSettings: WorkspaceReminderSettings | null;
  access: WorkspaceAccess | undefined;
  onChanged: () => void;
}) {
  const toast = useActionToast();
  const [editing, setEditing] = useState(false);
  const [error, setError] = useState("");
  const save = useMutation({
    mutationFn: (input: Parameters<typeof saveReminderSettings>[1]) => saveReminderSettings(access!, input),
    onSuccess: () => {
      setEditing(false);
      onChanged();
      toast.done(t("notifications.saved"));
    },
    onError: (failure) => {
      if (!isAuthError(failure)) setError(t("notifications.saveFailed"));
    },
  });
  const shown = workspaceSettings ?? settings;
  if (!shown) return null;
  return (
    <SettingsGroup
      isDescriptionShown
      title={t("notifications.reminders")}
      headingId="notifications-reminders"
      description={workspaceSettings ? undefined : t("notifications.managed")}
      actions={workspaceSettings && access ? (
        <Button label={t("notifications.editReminders")} variant="secondary" onClick={() => { setError(""); setEditing(true); }} />
      ) : undefined}
    >
      <SettingRows aria-label={t("notifications.reminders")}>
        <SettingRow label={t("notifications.dailyDigest")} value={<Text>{t("notifications.each", { hour: formatHourUtc(shown.digestHourUtc) })}</Text>} />
        {workspaceSettings && (
          <SettingRow label={t("notifications.weeklyDigest")} value={<Text>{weekdayLabel(workspaceSettings.weeklyDigestDay)}</Text>} />
        )}
        <SettingRow
          label={t("home.dueSoon")}
          value={(
            <Text>
              {shown.dueSoonDays == null ? t("notifications.notSetDigestsListOverdueWork")
                : t("notifications.within", { count: shown.dueSoonDays, value: formatCount(shown.dueSoonDays) })}
            </Text>
          )}
        />
        <SettingRow label={t("notifications.collectionAlert")} value={<Text>{t("notifications.operatorsOnceWhenScheduledCollectionIs")}</Text>} />
        <SettingRow
          label={t("notifications.retries")}
          description={workspaceSettings ? t("notifications.managed") : undefined}
          value={<Text>{shown.maxAttempts === 1
            ? t("notifications.oneAttempt")
            : t("notifications.retriesAfter", { max: formatCount(shown.maxAttempts), wait: retryWait(shown.retrySeconds) })}</Text>}
        />
      </SettingRows>
      <OverlayPresence value={editing && workspaceSettings ? workspaceSettings : undefined}>
        {(current) => (
          <ReminderDrawer
            settings={current}
            busy={save.isPending}
            error={error}
            onClose={() => setEditing(false)}
            onSave={(input) => save.mutate(input)}
          />
        )}
      </OverlayPresence>
    </SettingsGroup>
  );
}

/** What a refused retry says, by the server's error code. */
function retryFailure(error: unknown): string {
  switch (apiErrorCode(error)) {
    case "notification_delivery_not_failed":
      return t("notifications.alreadyRetried");
    case "notifications_not_configured":
      return t("notifications.missingChannel");
    case "encryption_not_configured":
      return t("notifications.missingSecret");
    default:
      return t("notifications.retryFailed");
  }
}

/**
 * One logged message as it stands now, read again from the server when it opens: who or what it went to, each attempt's
 * outcome, and, for a failed one, the action that queues it again as a new message.
 */
function DeliveryDialog({ access, delivery: listed, viewerMemberId, retrying, onRetry, onClose }: {
  access: WorkspaceAccess;
  delivery: Delivery;
  viewerMemberId?: string;
  retrying: boolean;
  onRetry: (delivery: Delivery) => void;
  onClose: () => void;
}) {
  const query = useQuery({
    queryKey: ["notification-delivery", ...sessionScopeKey(access), listed.id] as const,
    queryFn: ({ signal }) => readDelivery(access, listed.id, signal),
    staleTime: 0,
  });
  const delivery = query.data ?? listed;
  const failure = delivery.failure ? failureLabels[delivery.failure as DeliveryFailure] : null;
  return (
    <InfoDialog
      title={deliveryEventLabel(delivery.event)}
      onClose={onClose}
      footer={delivery.status === "failed" ? (
        <Button label={t("notifications.sendAgain")} variant="primary" isLoading={retrying} onClick={() => onRetry(delivery)} />
      ) : undefined}
    >
      {query.isPending && <InlineTextSkeleton label={t("notifications.refreshMessage")} />}
      <Facts placement="peek" aria-label={t("notifications.message")}>
        <MetadataListItem label={t("notifications.status")}><DeliveryStatusMark delivery={delivery} /></MetadataListItem>
        <MetadataListItem label={t("notifications.to")}><Recipient delivery={delivery} viewerMemberId={viewerMemberId} /></MetadataListItem>
        <MetadataListItem label={t("notifications.channel")}>{channelLabels[delivery.channel as LogChannel]}</MetadataListItem>
        {failure && <MetadataListItem label={t("notifications.why")}>{failure}</MetadataListItem>}
        {delivery.httpStatus != null && <MetadataListItem label={t("notifications.answer")}>{t("notifications.httpStatus", { code: delivery.httpStatus })}</MetadataListItem>}
        {delivery.attempts > 0 && <MetadataListItem label={t("notifications.attempts")}>{formatCount(delivery.attempts)}</MetadataListItem>}
        <MetadataListItem label={t("notifications.created")}><DateText value={delivery.createdAt} withTime /></MetadataListItem>
        {delivery.finishedAt && (
          <MetadataListItem label={delivery.status === "sent" ? t("notifications.sent") : t("notifications.ended")}><DateText value={delivery.finishedAt} withTime /></MetadataListItem>
        )}
        {delivery.nextAttemptAt && delivery.status === "pending" && (
          <MetadataListItem label={t("notifications.nextAttempt")}><DateText value={delivery.nextAttemptAt} withTime /></MetadataListItem>
        )}
        {delivery.retriedFromDeliveryId != null && (
          <MetadataListItem label={t("notifications.retriedFrom")}>{t("notifications.original", { id: delivery.retriedFromDeliveryId })}</MetadataListItem>
        )}
      </Facts>
    </InfoDialog>
  );
}

function DeliveryLog({
  loaded,
  access,
  viewerMemberId,
  onChanged,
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
  access: WorkspaceAccess | undefined;
  viewerMemberId?: string;
  /** Reads the page again after a message is queued again. */
  onChanged: () => void;
  loading: boolean;
  status: DeliveryStatus | null;
  after: string | null;
  nextAfter: string | null;
  pageNumber: number;
  firstPageHref: string;
  getPageHref: (page: number) => string;
  onStatusChange: (status: DeliveryStatus | null) => void;
}) {
  const toast = useActionToast();
  const [opened, setOpened] = useState<Delivery>();
  const retry = useMutation({
    mutationFn: (delivery: Delivery) => retryDelivery(access!, delivery.id),
    onSuccess: () => {
      setOpened(undefined);
      onChanged();
      toast.done(t("notifications.requeued"));
    },
    onError: (failure) => {
      if (isAuthError(failure)) return;
      toast.failed(retryFailure(failure));
      onChanged();
    },
  });
  const menu = (delivery: Delivery) => access && (
    <RowHoverActions isBusy={retry.isPending && retry.variables?.id === delivery.id}>
      <MoreMenu
        alignment="end"
        label={t("notifications.actionsFor", { event: deliveryEventLabel(delivery.event), id: delivery.id })}
        items={[
          { label: t("notifications.details"), onClick: () => setOpened(delivery) },
          ...(delivery.status === "failed"
            ? [{ label: t("notifications.sendAgain"), isDisabled: retry.isPending, onClick: () => retry.mutate(delivery) }]
            : []),
        ]}
      />
    </RowHoverActions>
  );
  const narrowColumns: TableColumn<Delivery>[] = [
    {
      key: "message",
      header: t("notifications.message"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (delivery) => (
        <InlineRow vAlign="start" wrap="nowrap" fill="start" justify="between">
        <ItemLines
          lead={deliveryEventLabel(delivery.event)}
          supporting={(
            <InlineFacts
              items={[
                delivery.recipientMemberId ? (
                  <Recipient key="recipient" delivery={delivery} viewerMemberId={viewerMemberId} size="supporting" />
                ) : (
                  delivery.destinationName?.trim()
                    || (delivery.channel === "webhook" ? t("notifications.webhookEndpoint") : channelLabels[delivery.channel as LogChannel])
                ),
                delivery.recipientMemberId || delivery.destinationName?.trim() ? channelLabels[delivery.channel as LogChannel] : null,
                <DateText key="created" value={delivery.createdAt} withTime />,
              ]}
            />
          )}
          body={<DeliveryStatusText delivery={delivery} inline />}
        />
        {menu(delivery)}
        </InlineRow>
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
    { key: "actions", header: <VisuallyHidden>{t("notifications.actions")}</VisuallyHidden>, width: pixel(56), align: "end", renderCell: menu },
  ];
  const search = useListSearch(t("notifications.searchLog"), "q", t("notifications.searchLogPlaceholder"));
  const visible = loaded.deliveries.filter((delivery) => search.matches(
    deliveryEventLabel(delivery.event), delivery.recipientName, delivery.destinationName,
    channelLabels[delivery.channel as LogChannel], statusFilterLabels[delivery.status as DeliveryStatus],
  ));
  const count = loaded.deliveries.length;
  const showAll = () => onStatusChange(null);
  const countText = visible.length > 0
    ? t(nextAfter ? "notifications.shown" : "notifications.messages", { count: visible.length, value: formatCount(visible.length) })
    : undefined;

  return (
    <Region
      title={t("notifications.deliveryLog")}
      headingId="notifications-log"
      description={loaded.settings ? t("notifications.sendHelp", { target: testRecipientText(loaded.settings) }) : undefined}
    >
      <FilterBar committedSearch={search.q} count={countText}>
        {search.input}
        <FilterSelector
          label={t("notifications.status")}
          isLabelHidden
          options={[
            { value: ALL_STATUSES, label: t("notifications.allMessages") },
            ...deliveryStatuses.map((value) => ({ value, label: statusFilterLabels[value] })),
          ]}
          value={status ?? ALL_STATUSES}
          defaultValue={ALL_STATUSES}
          onChange={(value) => onStatusChange(value === ALL_STATUSES ? null : value as DeliveryStatus)}
        />
      </FilterBar>
      {count > 0 && !visible.length ? (
        <SearchEmpty variant="no-results" />
      ) : count === 0 && after !== null ? (
        <EmptyState
          isCompact
          title={t("notifications.noMessagesOnThisPage")}
          description={t("notifications.theLogChangedSinceThisPage")}
          headingLevel={3}
          actions={<ActionLink href={firstPageHref} label={t("notifications.goToTheFirstPage")} />}
        />
      ) : count === 0 && status !== null ? (
        <OcEmptyState variant="no-results"
          hint={t("notifications.chooseAllMessagesToSeeThe")}
          action={<Button label={t("notifications.showAll")} variant="secondary" onClick={showAll} />}>
          {emptyFilterTitles[status]}
        </OcEmptyState>
      ) : count === 0 ? (
        <EmptyState
          isCompact
          title={t("notifications.noMessagesYetLabel")}
          description={loaded.settings
            ? t("notifications.start", { hour: formatHourUtc(loaded.settings.digestHourUtc) })
            : t("notifications.everyMessageTheServerSendsOr")}
          headingLevel={3}
        />
      ) : (
        <RegisterTable
          kind="log"
          aria-label={t("notifications.deliveryLog")}
          aria-busy={loading}
          data={visible}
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
      <OverlayPresence value={access ? opened : undefined}>
        {(delivery) => (
          <DeliveryDialog
            access={access!}
            delivery={delivery}
            viewerMemberId={viewerMemberId}
            retrying={retry.isPending}
            onRetry={(current) => retry.mutate(current)}
            onClose={() => setOpened(undefined)}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}

function ChannelsSection({ shown, access, onChanged }: {
  shown: Loaded;
  access: WorkspaceAccess | undefined;
  onChanged: () => void;
}) {
  const email = useEmailSettings(access).data;
  const configured = deliveryChannels.filter((channel) => isChannelSetUp(channel, shown.channels, shown.settings));
  const unconfigured = deliveryChannels.filter((channel) => !isChannelSetUp(channel, shown.channels, shown.settings));
  if (access && setsUpEmailHere(email)) {
    // Email is set up right here. The server's own webhook stays a server setting; workspace webhooks are
    // added under Destinations below, so a notice about the server's webhook would say the same thing twice.
    const mayChange = canManageSignIn(access);
    const actions = mayChange ? <EmailChannelActions access={access} settings={email} onChanged={onChanged} /> : undefined;
    return (
      <SettingsGroup title={t("notifications.channels")} headingId="notifications-channels" isDescriptionShown
        description={mayChange ? undefined : t("notifications.emailSetup.administratorsOnly")}>
        <SettingRows aria-label={t("notifications.notificationChannels")}>
          {configured.includes("email") ? (
            <ChannelRow
              channel="email"
              channels={shown.channels}
              settings={shown.settings}
              summary={emailRelaySummary(email)}
              actions={actions}
            />
          ) : (
            <SettingRow label={channelLabels.email} description={emailRelaySummary(email)} value={actions} />
          )}
          {configured.filter((channel) => channel !== "email").map((channel) => (
            <ChannelRow key={channel} channel={channel} channels={shown.channels} settings={shown.settings} />
          ))}
        </SettingRows>
      </SettingsGroup>
    );
  }
  if (configured.length === 0) {
    return (
      <SettingsGroup
        title={t("notifications.channels")}
        headingId="notifications-channels"
      >
        <ServerCapabilityNotSetUp
          capability="notifications"
          consequence={t("notifications.setupRequired")}
          access={access}
          showSteps
        />
      </SettingsGroup>
    );
  }
  return (
    <SettingsGroup
      isDescriptionShown
      title={t("notifications.channels")}
      headingId="notifications-channels"
      description={t("notifications.managed")}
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
          setupGuide={serverCapabilityGuideHref.notifications}
          guideAdvice={t("notifications.serverGuide")}
        />
      ))}
    </SettingsGroup>
  );
}

/**
 * Direct Slack messages to members, through a Slack app of the workspace's own. Absent on an example server, which
 * can set up none.
 */
function SlackMessagesSection({ access, onChanged }: { access: WorkspaceAccess; onChanged: () => void }) {
  const query = useSlackMessages(access);
  const settings = query.data;
  if (query.isError) {
    return (
      <SettingsGroup title={t("notifications.slackMessages.title")} headingId="notifications-slack-messages">
        <PageFailure
          kind="load"
          headingLevel={3}
          title={t("notifications.slackMessages.loadFailed")}
          isRetrying={query.isFetching}
          onRetry={() => void query.refetch()}
        />
      </SettingsGroup>
    );
  }
  if (!settings || (!settings.connection && !settings.canChange)) return null;
  const { connection } = settings;
  const actions = settings.canChange
    ? <SlackMessagesActions access={access} settings={settings} onChanged={onChanged} /> : undefined;
  const label = t("notifications.slackMessages.workspace");
  const isWorking = connection?.tokenOpens && (!connection.lastStatus || connection.lastStatus === "sent");
  return (
    <SettingsGroup title={t("notifications.slackMessages.title")} headingId="notifications-slack-messages">
      {connection && connection.extraPermissions.length > 0 && (
        <Notice
          status="warning"
          title={t("notifications.slackMessages.extra", { permissions: connection.extraPermissions.join(", ") })}
        />
      )}
      <SettingRows aria-label={t("notifications.slackMessages.title")}>
        {!connection ? (
          <SettingRow label={label} description={t("notifications.slackMessages.notSetUp")} value={actions} />
        ) : !connection.tokenOpens ? (
          <SettingRow label={label} description={t("notifications.slackMessages.tokenLost")} value={actions} />
        ) : (
          <ChannelStateRow
            label={label}
            state={connection}
            health={isWorking ? "verified" : "degraded"}
            summary={connection.teamName}
            actions={actions}
          />
        )}
      </SettingRows>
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
            description={t("notifications.loadFailure")}
            onRetry={refresh}
          />
        </Page>
      )
      : <WorkspacePending view="notifications" />;
  }
  const anyChannelSetUp = deliveryChannels.some((channel) => isChannelSetUp(channel, shown.channels, shown.settings));
  const showDeliveryLog = Boolean(controller.q) || anyChannelSetUp || shown.destinations.length > 0 || shown.deliveries.length > 0
    || status !== null || after !== null;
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
      <ChannelsSection shown={shown} access={access} onChanged={refresh} />
      {access && <SlackMessagesSection access={access} onChanged={refresh} />}
      {access && (
        <Destinations
          access={access}
          destinations={shown.destinations}
          encryptionConfigured={shown.encryptionConfigured}
          onChanged={refresh}
        />
      )}
      <Reminders settings={shown.settings} workspaceSettings={shown.workspaceSettings} access={access} onChanged={refresh} />
      {showDeliveryLog && (
        <DeliveryLog
          loaded={shown}
          access={access}
          viewerMemberId={access?.memberId}
          onChanged={refresh}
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
