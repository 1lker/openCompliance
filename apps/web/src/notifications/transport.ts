import { isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type Delivery = components["schemas"]["Delivery"];
export type NotificationSettings = components["schemas"]["NotificationSettings"];
export type ChannelHealth = components["schemas"]["ChannelHealth"];
export type NotificationLog = {
  settings: NotificationSettings | null;
  channels: ChannelHealth[];
  deliveries: Delivery[];
  nextAfter: string | null;
};

export const deliveryEvents = ["work_digest", "collection_incomplete", "test"] as const;
export const deliveryChannels = ["email", "webhook"] as const;
export const deliveryStatuses = ["pending", "sent", "failed", "suppressed"] as const;
export const deliveryFailures = [
  "unreachable", "rejected", "timeout", "no_contact_address", "member_inactive", "not_configured", "before_setup",
] as const;
export const channelHealths = ["not_set_up", "needs_attention", "connected"] as const;

export type DeliveryEvent = (typeof deliveryEvents)[number];
export type DeliveryChannel = (typeof deliveryChannels)[number];
export type DeliveryStatus = (typeof deliveryStatuses)[number];
export type DeliveryFailure = (typeof deliveryFailures)[number];
export type ChannelHealthState = (typeof channelHealths)[number];

const notificationsPath = "/api/notifications";

function oneOf<T extends string>(values: readonly T[], value: unknown): value is T {
  return typeof value === "string" && (values as readonly string[]).includes(value);
}

function isTimestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isDelivery(value: unknown): value is Delivery {
  return isRecord(value) && isCount(value.id) && oneOf(deliveryEvents, value.event)
    && oneOf(deliveryChannels, value.channel) && oneOf(deliveryStatuses, value.status)
    && (value.recipientMemberId === null || typeof value.recipientMemberId === "string")
    && (value.recipientName === null || typeof value.recipientName === "string")
    && isCount(value.attempts) && (value.failure === null || oneOf(deliveryFailures, value.failure))
    && isTimestamp(value.createdAt)
    && (value.nextAttemptAt === null || isTimestamp(value.nextAttemptAt))
    && (value.finishedAt === null || isTimestamp(value.finishedAt));
}

function isChannelHealth(value: unknown): value is ChannelHealth {
  return isRecord(value) && oneOf(deliveryChannels, value.channel) && oneOf(channelHealths, value.health)
    && (value.lastStatus === null || oneOf(deliveryStatuses, value.lastStatus))
    && (value.lastFailure === null || oneOf(deliveryFailures, value.lastFailure))
    && (value.lastAttemptAt === null || isTimestamp(value.lastAttemptAt));
}

function isSettings(value: unknown): value is NotificationSettings {
  return isRecord(value) && typeof value.email === "boolean" && typeof value.webhook === "boolean"
    && (value.dueSoonDays === null || isCount(value.dueSoonDays))
    && isCount(value.digestHourUtc)
    && isCount(value.maxAttempts) && isCount(value.retrySeconds);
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
