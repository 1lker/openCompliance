import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { choiceSources, notificationChoices } from "./choicesTransport";

export type Delivery = components["schemas"]["Delivery"];
export type NotificationSettings = components["schemas"]["NotificationSettings"];
export type ChannelHealth = components["schemas"]["ChannelHealth"];
export type NotificationLog = {
  settings: NotificationSettings | null;
  channels: ChannelHealth[];
  deliveries: Delivery[];
  nextAfter: string | null;
};

export const deliveryEvents = [
  "work_digest",
  "collection_incomplete",
  "policy_acknowledgement_reminder",
  "check_failed",
  "connector_attention",
  "auditor_follow_up",
  "auditor_reply",
  "auditor_resolved",
  "engagement_access",
  "assignment",
  "approval_requested",
  "policy_approval_requested",
  "approval_decided",
  "mention",
  "test",
] as const;
/** The server's own channels. */
export const deliveryChannels = ["email", "webhook"] as const;
/** Every channel a logged message can have gone out on: the server's, and workspace destinations. */
export const logChannels = ["email", "webhook", "slack", "teams"] as const;
export const deliveryStatuses = ["pending", "sent", "failed", "suppressed"] as const;
export const deliveryFailures = [
  "unreachable", "rejected", "timeout", "no_contact_address", "member_inactive", "not_configured", "before_setup",
  "blocked_destination", "opted_out",
] as const;
export const channelHealths = ["not_set_up", "needs_attention", "connected"] as const;

export type DeliveryEvent = (typeof deliveryEvents)[number];
export type DeliveryChannel = (typeof deliveryChannels)[number];
export type LogChannel = (typeof logChannels)[number];
export type DeliveryStatus = (typeof deliveryStatuses)[number];
export type DeliveryFailure = (typeof deliveryFailures)[number];
export type ChannelHealthState = (typeof channelHealths)[number];

const notificationsPath = "/api/notifications";

function isDelivery(value: unknown): value is Delivery {
  return isRecord(value) && isNonNegativeSafeInteger(value.id) && isNonBlankString(value.event)
    && isOneOf(logChannels, value.channel) && isOneOf(deliveryStatuses, value.status)
    && (value.recipientMemberId === null || typeof value.recipientMemberId === "string")
    && (value.recipientName === null || typeof value.recipientName === "string")
    && isNonNegativeSafeInteger(value.attempts) && (value.failure === null || isOneOf(deliveryFailures, value.failure))
    && isTimestamp(value.createdAt)
    && (value.nextAttemptAt === null || isTimestamp(value.nextAttemptAt))
    && (value.finishedAt === null || isTimestamp(value.finishedAt))
    && (value.choice === undefined || value.choice === null || isOneOf(notificationChoices, value.choice))
    && (value.choiceSource === undefined || value.choiceSource === null || isOneOf(choiceSources, value.choiceSource));
}

function isChannelHealth(value: unknown): value is ChannelHealth {
  return isRecord(value) && isOneOf(deliveryChannels, value.channel) && isOneOf(channelHealths, value.health)
    && (value.lastStatus === null || isOneOf(deliveryStatuses, value.lastStatus))
    && (value.lastFailure === null || isOneOf(deliveryFailures, value.lastFailure))
    && (value.lastAttemptAt === null || isTimestamp(value.lastAttemptAt));
}

function isSettings(value: unknown): value is NotificationSettings {
  return isRecord(value) && typeof value.email === "boolean" && typeof value.webhook === "boolean"
    && (value.dueSoonDays === null || isNonNegativeSafeInteger(value.dueSoonDays))
    && isNonNegativeSafeInteger(value.digestHourUtc)
    && isNonNegativeSafeInteger(value.maxAttempts) && isNonNegativeSafeInteger(value.retrySeconds);
}

function decode(payload: Record<string, unknown>): NotificationLog {
  const { settings, channels, deliveries, nextAfter } = payload;
  if ((settings !== null && !isSettings(settings)) || !Array.isArray(channels) || !channels.every(isChannelHealth)
    || !Array.isArray(deliveries) || !deliveries.every(isDelivery)
    || (nextAfter !== null && (typeof nextAfter !== "string" || !/^[1-9][0-9]*$/.test(nextAfter)))) {
    throw new Error("Invalid notification log");
  }
  return { settings, channels, deliveries, nextAfter };
}

export type LogQuery = { after: string | null; status: DeliveryStatus | null };

export async function listDeliveries(access: WorkspaceAccess, { after, status }: LogQuery, signal: AbortSignal) {
  const params = new URLSearchParams();
  if (status) params.set("status", status);
  if (after) params.set("after", after);
  const query = params.toString();
  return decode(await requestControlPayload(query ? `${notificationsPath}?${query}` : notificationsPath, access, { signal }));
}

export async function sendTest(access: WorkspaceAccess, signal: AbortSignal) {
  return decode(await requestControlPayload(`${notificationsPath}/test`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
    signal,
  }));
}
