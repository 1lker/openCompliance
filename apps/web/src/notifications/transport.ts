import { isRecord, type WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";

export type Delivery = components["schemas"]["Delivery"];
export type NotificationSettings = components["schemas"]["NotificationSettings"];
export type NotificationLog = {
  settings: NotificationSettings | null;
  deliveries: Delivery[];
  nextAfter: string | null;
};

export const deliveryEvents = ["work_digest", "collection_incomplete", "test"] as const;
export const deliveryChannels = ["email", "webhook"] as const;
export const deliveryStatuses = ["pending", "sent", "failed", "suppressed"] as const;
export const deliveryFailures = [
  "unreachable", "rejected", "timeout", "no_contact_address", "member_inactive", "not_configured",
] as const;

export type DeliveryEvent = (typeof deliveryEvents)[number];
export type DeliveryChannel = (typeof deliveryChannels)[number];
export type DeliveryStatus = (typeof deliveryStatuses)[number];
export type DeliveryFailure = (typeof deliveryFailures)[number];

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

function isSettings(value: unknown): value is NotificationSettings {
  return isRecord(value) && typeof value.email === "boolean" && typeof value.webhook === "boolean"
    && (value.dueSoonDays === null || isCount(value.dueSoonDays))
    && isCount(value.incompleteRuns) && isCount(value.digestHourUtc)
    && isCount(value.maxAttempts) && isCount(value.retrySeconds);
}

function decode(payload: Record<string, unknown>): NotificationLog {
  const { settings, deliveries, nextAfter } = payload;
  if ((settings !== null && !isSettings(settings)) || !Array.isArray(deliveries) || !deliveries.every(isDelivery)
    || (nextAfter !== null && (typeof nextAfter !== "string" || !/^[1-9][0-9]*$/.test(nextAfter)))) {
    throw new Error("Invalid notification log");
  }
  return { settings, deliveries, nextAfter };
}

export async function listDeliveries(access: WorkspaceAccess, after: string | null, signal: AbortSignal) {
  const path = after ? `${notificationsPath}?${new URLSearchParams({ after })}` : notificationsPath;
  return decode(await requestControlPayload(path, access, { signal }));
}

export async function sendTest(access: WorkspaceAccess, signal: AbortSignal) {
  return decode(await requestControlPayload(`${notificationsPath}/test`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}",
    signal,
  }));
}
