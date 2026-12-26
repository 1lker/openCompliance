import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";
import { choiceSources, notificationChoices } from "./choicesTransport";

export type Delivery = components["schemas"]["Delivery"];
export type NotificationSettings = components["schemas"]["NotificationSettings"];
export type ChannelHealth = components["schemas"]["ChannelHealth"];
export type Destination = components["schemas"]["NotificationDestination"];
export type DestinationKind = components["schemas"]["NotificationDestinationKind"];
export type DestinationEvent = components["schemas"]["NotificationCategory"];
export type WorkspaceReminderSettings = components["schemas"]["WorkspaceNotificationSettings"];
export type NotificationLog = {
  settings: NotificationSettings | null;
  channels: ChannelHealth[];
  deliveries: Delivery[];
  nextAfter: string | null;
  /** The workspace's own destinations; empty on a server that reports none. */
  destinations: Destination[];
  /** Whether the server can seal a destination's address, so destinations can be added. */
  encryptionConfigured: boolean;
  /** The workspace's reminder schedule; null on a server that does not report it. */
  workspaceSettings: WorkspaceReminderSettings | null;
};

export const recordEvents = [
  "evidence.submitted",
  "evidence.decided",
  "control.created",
  "control.updated",
  "risk.updated",
  "policy.published",
  "vendor.updated",
  "task.completed",
  "connector.health_changed",
  "check.result_changed",
  "audit.phase_changed",
] as const;
export type RecordEvent = (typeof recordEvents)[number];

export const deliveryEvents = [
  ...recordEvents,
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
  "offboarding_overdue",
  "new_hire_overdue",
  "vendor_signal_changed",
  "access_review_assigned",
  "access_review_overdue",
  "access_review_not_started",
  "audit_request_asked",
  "audit_requests_added",
  "audit_request_answered",
  "audit_request_returned",
  "audit_request_message",
  "audit_completed",
  "trust_center_proof_expiring",
  "trust_center_proof_expired",
  "policy_exception_ending",
  "mention",
  "comment_reply",
  "requested_task_finished",
  "returned_for_changes",
  "retest_ready",
  "finding_reported",
  "backup_overdue",
  "test",
] as const;
/** The server's own channels. */
export const deliveryChannels = ["email", "webhook"] as const;
/** Every channel a logged message can have gone out on: the server's, and workspace destinations. */
export const logChannels = ["email", "webhook", "slack", "teams", "slack_direct"] as const;
export const deliveryStatuses = ["pending", "sent", "failed", "suppressed"] as const;
export const deliveryFailures = [
  "unreachable", "rejected", "timeout", "no_contact_address", "member_inactive", "no_access", "not_configured", "before_setup",
  "blocked_destination", "opted_out", "slack_person_not_found", "slack_person_unclear", "slack_access_refused",
] as const;
export const channelHealths = ["not_set_up", "needs_attention", "connected"] as const;
export const destinationKinds = ["slack", "teams", "webhook"] as const;
export const destinationEvents = [
  "failed_checks", "connector_health", "assignments", "approvals", "due_reminders", "auditor_follow_ups",
  "engagement_access", "work_digest",
] as const satisfies readonly DestinationEvent[];
export const destinationHealths = ["paused", "delivery_failed", "needs_attention", "connected"] as const;
export type DestinationHealth = (typeof destinationHealths)[number];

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

function isDestination(value: unknown): value is Destination {
  return isRecord(value) && isNonBlankString(value.id) && typeof value.name === "string"
    && isOneOf(destinationKinds, value.kind) && typeof value.enabled === "boolean"
    && Array.isArray(value.recordEvents) && value.recordEvents.every((event) => isOneOf(recordEvents, event))
    && Array.isArray(value.events) && value.events.every((event) => isOneOf(destinationEvents, event))
    && typeof value.targetHint === "string" && typeof value.hasSigningSecret === "boolean"
    && isOneOf(destinationHealths, value.health)
    && (value.lastStatus === null || isOneOf(deliveryStatuses, value.lastStatus))
    && (value.lastFailure === null || isOneOf(deliveryFailures, value.lastFailure))
    && (value.lastAttemptAt === null || isTimestamp(value.lastAttemptAt));
}

function isWorkspaceSettings(value: unknown): value is WorkspaceReminderSettings {
  return isRecord(value) && isNonNegativeSafeInteger(value.digestHourUtc) && value.digestHourUtc <= 23
    && isNonNegativeSafeInteger(value.weeklyDigestDay) && value.weeklyDigestDay >= 1 && value.weeklyDigestDay <= 7
    && (value.dueSoonDays === null || isNonNegativeSafeInteger(value.dueSoonDays))
    && isNonNegativeSafeInteger(value.maxAttempts) && isNonNegativeSafeInteger(value.retrySeconds);
}

function decode(payload: Record<string, unknown>): NotificationLog {
  const { settings, channels, deliveries, nextAfter } = payload;
  // Older servers answer without these three; the screen then offers no destinations and reads the server's reminders.
  const destinations = payload.destinations ?? [];
  const workspaceSettings = payload.workspaceSettings ?? null;
  if ((settings !== null && !isSettings(settings)) || !Array.isArray(channels) || !channels.every(isChannelHealth)
    || !Array.isArray(deliveries) || !deliveries.every(isDelivery)
    || (nextAfter !== null && (typeof nextAfter !== "string" || !/^[1-9][0-9]*$/.test(nextAfter)))
    || !Array.isArray(destinations) || !destinations.every(isDestination)
    || (workspaceSettings !== null && !isWorkspaceSettings(workspaceSettings))) {
    throw new Error("Invalid notification log");
  }
  return {
    settings, channels, deliveries, nextAfter, destinations, workspaceSettings,
    encryptionConfigured: payload.encryptionConfigured === true,
  };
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

function write(access: WorkspaceAccess, path: string, method: "POST" | "PATCH" | "PUT" | "DELETE", body?: object) {
  return requestControlPayload(`${notificationsPath}${path}`, access, {
    method,
    headers: { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

function destinationOf(payload: Record<string, unknown>): Destination {
  if (!isDestination(payload.destination)) throw new Error("Invalid notification destination");
  return payload.destination;
}

function deliveryOf(payload: Record<string, unknown>): Delivery {
  if (!isDelivery(payload.delivery)) throw new Error("Invalid notification delivery");
  return payload.delivery;
}

export type DestinationInput = { kind: DestinationKind; name: string; url: string; events: DestinationEvent[]; recordEvents: RecordEvent[] };
export type DestinationChange = { name?: string; url?: string; events?: DestinationEvent[]; recordEvents?: RecordEvent[]; enabled?: boolean };

/** Adds a destination. A signed webhook answers with its signing secret, which the server never shows again. */
export async function createDestination(access: WorkspaceAccess, input: DestinationInput) {
  const payload = await write(access, "/destinations", "POST", { ...input, enabled: true });
  const signingSecret = typeof payload.signingSecret === "string" ? payload.signingSecret : null;
  return { destination: destinationOf(payload), signingSecret };
}

/** Changes what is named: an address left out keeps the sealed one. */
export async function updateDestination(access: WorkspaceAccess, id: string, change: DestinationChange) {
  return destinationOf(await write(access, `/destinations/${encodeURIComponent(id)}`, "PATCH", change));
}

export async function removeDestination(access: WorkspaceAccess, id: string) {
  await write(access, `/destinations/${encodeURIComponent(id)}`, "DELETE");
}

/** Replaces a signed webhook's signing secret at once; the answer holds the new one, shown once. */
export async function rotateDestinationSecret(access: WorkspaceAccess, id: string) {
  const payload = await write(access, `/destinations/${encodeURIComponent(id)}/rotate-secret`, "POST");
  if (typeof payload.signingSecret !== "string") throw new Error("Invalid signing secret");
  return { destination: destinationOf(payload), signingSecret: payload.signingSecret };
}

/** Queues a test message to one destination. */
export async function testDestination(access: WorkspaceAccess, id: string) {
  return deliveryOf(await write(access, `/destinations/${encodeURIComponent(id)}/test`, "POST"));
}

/** One logged message as it stands now. */
export async function readDelivery(access: WorkspaceAccess, id: number, signal: AbortSignal) {
  return deliveryOf(await requestControlPayload(`${notificationsPath}/deliveries/${id}`, access, { signal }));
}

/** Queues a failed message again, as a new delivery. */
export async function retryDelivery(access: WorkspaceAccess, id: number) {
  return deliveryOf(await write(access, `/deliveries/${id}/retry`, "POST"));
}

export type ReminderInput = { digestHourUtc: number; weeklyDigestDay: number; dueSoonDays: number | null };

/** Saves the workspace's reminder schedule over the server's defaults. */
export async function saveReminderSettings(access: WorkspaceAccess, input: ReminderInput) {
  await write(access, "/settings", "PUT", input);
}
