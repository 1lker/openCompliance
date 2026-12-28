import { queryOptions } from "@tanstack/react-query";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { isRecord, isTimestamp } from "../shared/decoders";

export const TASK_SYNC_PROVIDERS = ["linear", "asana", "slack"] as const;
export type TaskSyncProvider = (typeof TASK_SYNC_PROVIDERS)[number];

/** One provider user mapped to one member. */
export type TaskSyncUser = { remote: string; memberId: string };
/** A mapped provider user as the server reads it back: with the member's name. */
export type TaskSyncMappedUser = { remote: string; member: { id: string; displayName: string; active?: boolean } };
export type TaskSyncRecordKind = "task" | "action";
export type TaskSyncLinkState = "waiting" | "in_sync" | "conflict";
/** One local record paired with one remote record. `title` is absent when the local record no longer exists. */
export type TaskSyncLink = { kind: TaskSyncRecordKind; id: number; remote: string; title?: string; state: TaskSyncLinkState };
/** An open free-form task or corrective action that can be linked. */
export type TaskSyncRecord = { kind: TaskSyncRecordKind; id: number; title: string };

/** A tracker as saved. Its credential and signing secret never come back from the server. */
export type TaskSyncTracker = {
  openState?: string;
  doneState?: string;
  users: TaskSyncMappedUser[];
  links: TaskSyncLink[];
  readable: boolean;
  /** Somebody mapped here is refused until an administrator who may manage them saves this again with its secret. */
  saveAgain: boolean;
  /** When it was last saved in the app; absent when the server's file sets it. */
  updatedAt?: string;
};
export type TaskSyncSlack = { team: string; users: TaskSyncMappedUser[]; readable: boolean; saveAgain: boolean; updatedAt?: string };

export type TaskSyncSettings = {
  /** `file`: the server's JSON file sets task sync and the app shows it read-only. */
  source: "file" | "app";
  canSaveSecrets: boolean;
  /** False on an example or demo server and where the server's file sets task sync. */
  canChange: boolean;
  linear?: TaskSyncTracker;
  asana?: TaskSyncTracker;
  slack?: TaskSyncSlack;
  linkable: TaskSyncRecord[];
};

/** One provider's whole set-up. A token or secret left out keeps the saved one. */
export type TaskSyncSave = {
  token?: string;
  secret?: string;
  openState?: string;
  doneState?: string;
  team?: string;
  users: TaskSyncUser[];
  links?: { kind: TaskSyncRecordKind; id: number; remote: string }[];
};

const SETTINGS_PATH = "/api/task-sync-settings";
const KINDS: ReadonlySet<unknown> = new Set<TaskSyncRecordKind>(["task", "action"]);
const STATES: ReadonlySet<unknown> = new Set<TaskSyncLinkState>(["waiting", "in_sync", "conflict"]);

function isUser(value: unknown): value is TaskSyncMappedUser {
  return isRecord(value) && typeof value.remote === "string" && isRecord(value.member)
    && typeof value.member.id === "string" && typeof value.member.displayName === "string"
    && (value.member.active === undefined || typeof value.member.active === "boolean");
}

function isLink(value: unknown): value is TaskSyncLink {
  return isRecord(value) && KINDS.has(value.kind) && typeof value.id === "number" && typeof value.remote === "string"
    && (value.title === undefined || typeof value.title === "string") && STATES.has(value.state);
}

function isLinkable(value: unknown): value is TaskSyncRecord {
  return isRecord(value) && KINDS.has(value.kind) && typeof value.id === "number" && typeof value.title === "string";
}

function isOptionalText(value: unknown): value is string | undefined {
  return value === undefined || typeof value === "string";
}

function isOptionalTimestamp(value: unknown): value is string | undefined {
  return value === undefined || isTimestamp(value);
}

function decodeTracker(value: unknown): TaskSyncTracker | undefined {
  if (value === undefined) return undefined;
  if (
    !isRecord(value) || !isOptionalText(value.openState) || !isOptionalText(value.doneState)
    || !Array.isArray(value.users) || !value.users.every(isUser)
    || !Array.isArray(value.links) || !value.links.every(isLink)
    || typeof value.readable !== "boolean" || typeof value.saveAgain !== "boolean" || !isOptionalTimestamp(value.updatedAt)
  ) {
    throw new Error("Invalid task sync tracker");
  }
  return {
    ...(value.openState === undefined ? {} : { openState: value.openState }),
    ...(value.doneState === undefined ? {} : { doneState: value.doneState }),
    users: value.users,
    links: value.links,
    readable: value.readable,
    saveAgain: value.saveAgain,
    ...(value.updatedAt === undefined ? {} : { updatedAt: value.updatedAt }),
  };
}

function decodeSlack(value: unknown): TaskSyncSlack | undefined {
  if (value === undefined) return undefined;
  if (
    !isRecord(value) || typeof value.team !== "string"
    || !Array.isArray(value.users) || !value.users.every(isUser) || typeof value.readable !== "boolean"
    || typeof value.saveAgain !== "boolean" || !isOptionalTimestamp(value.updatedAt)
  ) {
    throw new Error("Invalid task sync Slack settings");
  }
  return {
    team: value.team,
    users: value.users,
    readable: value.readable,
    saveAgain: value.saveAgain,
    ...(value.updatedAt === undefined ? {} : { updatedAt: value.updatedAt }),
  };
}

export function decodeTaskSyncSettings(payload: unknown): TaskSyncSettings {
  if (
    !isRecord(payload) || (payload.source !== "file" && payload.source !== "app")
    || typeof payload.canSaveSecrets !== "boolean" || typeof payload.canChange !== "boolean"
    || !Array.isArray(payload.linkable) || !payload.linkable.every(isLinkable)
  ) {
    throw new Error("Invalid task sync settings");
  }
  const linear = decodeTracker(payload.linear);
  const asana = decodeTracker(payload.asana);
  const slack = decodeSlack(payload.slack);
  return {
    source: payload.source,
    canSaveSecrets: payload.canSaveSecrets,
    canChange: payload.canChange,
    ...(linear ? { linear } : {}),
    ...(asana ? { asana } : {}),
    ...(slack ? { slack } : {}),
    linkable: payload.linkable,
  };
}

/** Query keys of task sync, scoped to the signed-in session. */
export const taskSyncKeys = {
  settings: (access: WorkspaceAccess) => ["task-sync", ...sessionScopeKey(access), "settings"] as const,
};

export function taskSyncSettingsQuery(access: WorkspaceAccess) {
  return queryOptions({
    queryKey: taskSyncKeys.settings(access),
    queryFn: ({ signal }) => readTaskSyncSettings(access, signal),
  });
}

export async function readTaskSyncSettings(access: WorkspaceAccess, signal: AbortSignal): Promise<TaskSyncSettings> {
  return decodeTaskSyncSettings(await requestControlPayload(SETTINGS_PATH, access, { signal }));
}

/** Refused with `revision_changed` when someone saved the provider since `read`. */
export async function saveTaskSync(
  access: WorkspaceAccess,
  provider: TaskSyncProvider,
  save: TaskSyncSave,
  read: TaskSyncSettings,
): Promise<TaskSyncSettings> {
  return decodeTaskSyncSettings(await requestControlPayload(`${SETTINGS_PATH}/${provider}`, access, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...save, expectedUpdatedAt: read[provider]?.updatedAt ?? null }),
  }));
}

export async function removeTaskSync(access: WorkspaceAccess, provider: TaskSyncProvider): Promise<TaskSyncSettings> {
  return decodeTaskSyncSettings(await requestControlPayload(`${SETTINGS_PATH}/${provider}`, access, { method: "DELETE" }));
}

function plainUser(user: TaskSyncMappedUser): TaskSyncUser {
  return { remote: user.remote, memberId: user.member.id };
}

/** What a provider holds now, as a save that changes nothing: the base every single change starts from. */
export function savedOf(settings: TaskSyncSettings, provider: TaskSyncProvider): TaskSyncSave | undefined {
  if (provider === "slack") {
    return settings.slack ? { team: settings.slack.team, users: settings.slack.users.map(plainUser) } : undefined;
  }
  const tracker = settings[provider];
  if (!tracker) return undefined;
  return {
    ...(tracker.openState === undefined ? {} : { openState: tracker.openState }),
    ...(tracker.doneState === undefined ? {} : { doneState: tracker.doneState }),
    users: tracker.users.map(plainUser),
    links: tracker.links.map(({ kind, id, remote }) => ({ kind, id, remote })),
  };
}

/** The people without one pair: an ID that someone else gave to another member stays. */
export function withoutUser(users: readonly TaskSyncUser[], user: TaskSyncUser): TaskSyncUser[] {
  return users.filter((item) => item.remote !== user.remote || item.memberId !== user.memberId);
}

/** The people with one more; the same pair is not added twice when a save that went through is sent again. */
export function withUser(users: readonly TaskSyncUser[], user: TaskSyncUser): TaskSyncUser[] {
  return [...withoutUser(users, user), user];
}

type SavedLink = NonNullable<TaskSyncSave["links"]>[number];

/** The linked records without one link: a remote record that someone else linked to another record stays. */
export function withoutLink(links: readonly SavedLink[], link: SavedLink): SavedLink[] {
  return links.filter((item) => item.remote !== link.remote || item.kind !== link.kind || item.id !== link.id);
}

/** The linked records with one more, never the same link twice. */
export function withLink(links: readonly SavedLink[], link: SavedLink): SavedLink[] {
  return [...withoutLink(links, link), link];
}

/** The settings an administrator types in the connection form; people and links are changed one at a time. */
const CONNECTION_FIELDS = ["openState", "doneState", "team"] as const;

/** What the connection form opened on, and what was typed in it. */
export type ConnectionEdit = { opened: TaskSyncSave | undefined; typed: Partial<TaskSyncSave> };

/** What was typed, over what is saved now: a field the person left as it was takes the saved value. */
export function connectionOver({ opened, typed }: ConnectionEdit, saved: TaskSyncSave | undefined): Partial<TaskSyncSave> {
  const next = { ...typed };
  for (const field of CONNECTION_FIELDS) {
    if (typed[field] !== undefined && typed[field] === opened?.[field]) next[field] = saved?.[field];
  }
  return next;
}

/** The first field that someone else changed and that the person changed too, to another value. */
export function connectionConflict({ opened, typed }: ConnectionEdit, saved: TaskSyncSave | undefined) {
  return CONNECTION_FIELDS.find((field) => typed[field] !== undefined && typed[field] !== opened?.[field]
    && saved?.[field] !== opened?.[field] && saved?.[field] !== typed[field]);
}
