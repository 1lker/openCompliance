import type { WorkspaceAccess } from "../api";
import { sameMemberScope, sessionScopeKey } from "../shared/access";
import { ApiError, errorCodeFromPayload } from "../shared/apiError";
import { isRecord } from "../shared/decoders";
import { INBOX_MARK_LIMIT } from "../shared/limits";

/** One event in the member's inbox. */
export type InboxItem = {
  id: number;
  category: string;
  event: string;
  title: string;
  linkPath: string;
  createdAt: string;
  readAt: string | null;
  /** The member may no longer open the record: the title is empty. */
  accessEnded: boolean;
};

export type InboxPage = { items: InboxItem[]; unread: number; nextBefore: number | null };

export const inboxKeys = {
  all: (access: WorkspaceAccess) => ["inbox", ...sessionScopeKey(access)] as const,
  page: (access: WorkspaceAccess, before: number | null) => ["inbox", ...sessionScopeKey(access), "page", before] as const,
  unread: (access: WorkspaceAccess) => ["inbox", ...sessionScopeKey(access), "unread"] as const,
};

/** An answer for another member than the one whose session asked. */
export class InboxScopeError extends Error {}

async function request(path: string, access: WorkspaceAccess, options: RequestInit): Promise<Record<string, unknown>> {
  const response = await fetch(path, { ...options, cache: "no-store" });
  const payload: unknown = await response.json().catch(() => undefined);
  if (!response.ok) throw new ApiError(response.status, errorCodeFromPayload(payload), payload);
  if (!isRecord(payload) || !isRecord(payload.access)
    || !sameMemberScope(payload.access as Pick<WorkspaceAccess, "workspaceId" | "memberId" | "role">, access)) {
    throw new InboxScopeError();
  }
  return payload;
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isItem(value: unknown): value is InboxItem {
  return isRecord(value) && typeof value.id === "number" && typeof value.category === "string"
    && typeof value.event === "string" && typeof value.title === "string"
    && typeof value.linkPath === "string" && value.linkPath.startsWith("/") && !value.linkPath.startsWith("//")
    && typeof value.accessEnded === "boolean" && typeof value.createdAt === "string" && (value.readAt === null || typeof value.readAt === "string");
}

export async function readInbox(access: WorkspaceAccess, before: number | null, signal: AbortSignal): Promise<InboxPage> {
  const path = before === null ? "/api/me/inbox" : `/api/me/inbox?before=${before}`;
  const payload = await request(path, access, { signal });
  const { items, unread, nextBefore } = payload;
  if (!Array.isArray(items) || !items.every(isItem) || !isCount(unread)
    || !(nextBefore === null || nextBefore === undefined || typeof nextBefore === "number")) {
    throw new Error("Invalid inbox");
  }
  return { items, unread, nextBefore: nextBefore ?? null };
}

export async function readUnread(access: WorkspaceAccess, signal: AbortSignal): Promise<number> {
  const payload = await request("/api/me/inbox/unread", access, { signal });
  if (!isCount(payload.unread)) throw new Error("Invalid unread count");
  return payload.unread;
}

type MarkReadInput = { ids: number[] } | { all: true };

/**
 * Marks items as read and returns how many stay unread. A run can hold more items than one request may name, so its ids
 * go in groups, one after the other: the last answer then counts them all.
 */
export async function markRead(access: WorkspaceAccess, input: MarkReadInput, signal: AbortSignal): Promise<number> {
  if ("all" in input) return sendRead(access, input, signal);
  let unread = await sendRead(access, { ids: input.ids.slice(0, INBOX_MARK_LIMIT) }, signal);
  for (let sent = INBOX_MARK_LIMIT; sent < input.ids.length; sent += INBOX_MARK_LIMIT) {
    unread = await sendRead(access, { ids: input.ids.slice(sent, sent + INBOX_MARK_LIMIT) }, signal);
  }
  return unread;
}

async function sendRead(access: WorkspaceAccess, input: MarkReadInput, signal: AbortSignal): Promise<number> {
  const payload = await request("/api/me/inbox/read", access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input),
    signal,
  });
  if (!isCount(payload.unread)) throw new Error("Invalid unread count");
  return payload.unread;
}
