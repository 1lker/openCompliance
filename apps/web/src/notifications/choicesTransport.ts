import type { WorkspaceAccess } from "../api";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isOneOf, isRecord } from "../shared/decoders";

/** The kinds of events a member chooses for, in the order the API lists them. */
export const notificationCategories = [
  "assignments",
  "approvals",
  "due_reminders",
  "auditor_follow_ups",
  "failed_checks",
  "connector_health",
  "engagement_access",
] as const;
export type NotificationCategory = (typeof notificationCategories)[number];

/** How one kind of event reaches a member: one message as it happens, a line in their digest, or nothing. */
export const notificationChoices = ["immediate", "digest", "off"] as const;
export type NotificationChoice = (typeof notificationChoices)[number];

export const choiceSources = ["member", "workspace", "role"] as const;
export type ChoiceSource = (typeof choiceSources)[number];

export const digestCadences = ["daily", "weekly", "off"] as const;
export type DigestCadence = (typeof digestCadences)[number];

export type MyChoice = {
  category: NotificationCategory;
  /** How it reaches the member by email. */
  choice: NotificationChoice;
  source: ChoiceSource;
  defaultChoice: NotificationChoice;
  /** Whether it shows in the member's in-app inbox. */
  inApp: boolean;
  defaultInApp: boolean;
};

/** One kind of event's choice as it is saved: email and in-app. */
export type ChoiceInput = { category: NotificationCategory; choice: NotificationChoice; inApp: boolean };

export type MyNotificationPreferences = {
  categories: MyChoice[];
  digest: DigestCadence;
  digestHourUtc: number;
  weeklyDigestDay: number;
  emailConfigured: boolean;
  hasContactEmail: boolean;
};

export type WorkspaceDefault = {
  category: NotificationCategory;
  choice: NotificationChoice;
  productDefault: NotificationChoice;
  inApp: boolean;
};

export const notificationChoiceKeys = {
  mine: (access: WorkspaceAccess) => ["notification-preferences", ...sessionScopeKey(access)] as const,
  defaults: (access: WorkspaceAccess) => ["notification-defaults", ...sessionScopeKey(access)] as const,
};

/** An answer for another member than the one whose session asked. */
export class NotificationScopeError extends Error {}

async function request(path: string, access: WorkspaceAccess, options: RequestInit): Promise<Record<string, unknown>> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new NotificationScopeError();
  }
  return payload;
}

function isHour(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 23;
}

function isWeekday(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 7;
}

function isMyChoice(value: unknown): value is MyChoice {
  return isRecord(value) && isOneOf(notificationCategories, value.category)
    && isOneOf(notificationChoices, value.choice) && isOneOf(choiceSources, value.source)
    && isOneOf(notificationChoices, value.defaultChoice) && typeof value.inApp === "boolean"
    && typeof value.defaultInApp === "boolean";
}

function isWorkspaceDefault(value: unknown): value is WorkspaceDefault {
  return isRecord(value) && isOneOf(notificationCategories, value.category)
    && isOneOf(notificationChoices, value.choice) && isOneOf(notificationChoices, value.productDefault)
    && typeof value.inApp === "boolean";
}

function decodeMine(payload: Record<string, unknown>): MyNotificationPreferences {
  const { categories, digest, digestHourUtc, weeklyDigestDay, emailConfigured, hasContactEmail } = payload;
  if (!Array.isArray(categories) || !categories.every(isMyChoice) || !isOneOf(digestCadences, digest)
    || !isHour(digestHourUtc) || !isWeekday(weeklyDigestDay) || typeof emailConfigured !== "boolean"
    || typeof hasContactEmail !== "boolean") {
    throw new Error("Invalid notification preferences");
  }
  return { categories, digest, digestHourUtc, weeklyDigestDay, emailConfigured, hasContactEmail };
}

function decodeDefaults(payload: Record<string, unknown>): WorkspaceDefault[] {
  const { categories } = payload;
  if (!Array.isArray(categories) || !categories.every(isWorkspaceDefault)) {
    throw new Error("Invalid notification defaults");
  }
  return categories;
}

const minePath = "/api/me/notifications/preferences";
const defaultsPath = "/api/notifications/defaults";

export async function readMyPreferences(access: WorkspaceAccess, signal: AbortSignal) {
  return decodeMine(await request(minePath, access, { signal }));
}

export async function saveMyPreferences(
  access: WorkspaceAccess,
  input: { categories: ChoiceInput[]; digest: DigestCadence },
  signal: AbortSignal,
) {
  return decodeMine(await request(minePath, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  }));
}

export async function readWorkspaceDefaults(access: WorkspaceAccess, signal: AbortSignal) {
  return decodeDefaults(await request(defaultsPath, access, { signal }));
}

export async function saveWorkspaceDefaults(
  access: WorkspaceAccess,
  categories: ChoiceInput[],
  signal: AbortSignal,
) {
  return decodeDefaults(await request(defaultsPath, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ categories }),
    signal,
  }));
}
