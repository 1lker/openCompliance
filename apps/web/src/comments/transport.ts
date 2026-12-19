import { inlineCount, translate } from "../i18n/people";
import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { declaredContentType, type DocumentLimits } from "../evidence-documents/transport";
import { sameMemberScope } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonBlankString, isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

type Schemas = components["schemas"];
export type RecordKind = Schemas["RecordKind"];
export type RecordComment = Schemas["Comment"];
/** A thread: the comment that opened it, its replies oldest first, and who resolved it. */
export type CommentThread = Schemas["CommentThread"];
/** One page of a record's threads, newest first, with who may be mentioned there. */
export type RecordComments = Schemas["RecordComments"];
export type CommentPerson = Schemas["PersonRef"];
export type CommentFile = Schemas["CommentFile"];

/** Longest comment, in characters, as the API accepts it. */
export const COMMENT_MAX = 4000;
/** Most members one comment may mention. */
export const MENTIONS_MAX = 10;

const commentsPath = "/api/comments";
const recordKinds: readonly RecordKind[] = ["control", "policy", "risk", "evidence_request", "vendor", "test"];

/** The response does not describe the signed-in member's view of the record. */
export class CommentsScopeError extends Error {
  constructor() {
    super("Comments response does not match the signed-in member");
    this.name = "CommentsScopeError";
  }
}

function isText(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0 && !value.includes("\0");
}

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]*$/.test(value);
}

/** A test is named by its rule ID, every other record by its number. */
function isRecordId(kind: RecordKind, value: unknown): value is string {
  return kind === "test"
    ? typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)
    : isId(value);
}

function isPerson(value: unknown): value is CommentPerson {
  return isRecord(value) && isText(value.id) && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function decodeComment(value: unknown): RecordComment {
  if (!isRecord(value) || !isId(value.id) || !(value.replyToId === null || isId(value.replyToId))
    || !isPerson(value.author) || typeof value.deleted !== "boolean"
    || !(value.deleted ? value.body === "" : isText(value.body))
    || !isTimestamp(value.createdAt) || !(value.editedAt === null || isTimestamp(value.editedAt))
    || !Array.isArray(value.mentions) || !value.mentions.every(isPerson)
    || typeof value.mentionOpen !== "boolean"
    || !Array.isArray(value.files) || !value.files.every(isCommentFile)) {
    throw new CommentsScopeError();
  }
  return {
    id: value.id,
    replyToId: value.replyToId,
    author: value.author,
    body: value.body as string,
    createdAt: value.createdAt,
    editedAt: value.editedAt,
    deleted: value.deleted,
    mentions: value.mentions,
    mentionOpen: value.mentionOpen,
    files: value.files,
  };
}

function isCommentFile(value: unknown): value is CommentFile {
  return isRecord(value) && isId(value.id) && isText(value.fileName) && isText(value.contentType)
    && Number.isSafeInteger(value.sizeBytes) && Number(value.sizeBytes) > 0;
}

/** Where a member who reads a comment downloads one of its files. */
export function commentFileHref(commentId: string, fileId: string): string {
  return `${commentsPath}/${encodeURIComponent(commentId)}/files/${encodeURIComponent(fileId)}`;
}

/**
 * Attaches a file to a comment the signed-in member wrote. The server checks its type and size and computes its hash;
 * an exact retry with the same request ID answers the stored file.
 */
export async function attachCommentFile(
  access: WorkspaceAccess,
  commentId: string,
  file: File,
  requestId: string,
  signal: AbortSignal,
): Promise<CommentFile> {
  const params = new URLSearchParams({
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    fileName: file.name,
  });
  const response = await fetch(`${commentsPath}/${encodeURIComponent(commentId)}/files?${params}`, {
    method: "POST",
    headers: { "Content-Type": declaredContentType(file) || "application/octet-stream" },
    cache: "no-store",
    body: await file.arrayBuffer(),
    signal,
  });
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json().catch(() => undefined);
  if (!isCommentFile(payload)) throw new CommentsScopeError();
  return payload;
}

function decodeCommentThread(value: unknown): CommentThread {
  if (!isRecord(value) || !Array.isArray(value.replies)) throw new CommentsScopeError();
  const comment = decodeComment(value.comment);
  const replies = value.replies.map(decodeComment);
  const { resolution } = value;
  if (comment.replyToId !== null || replies.some((reply) => reply.replyToId !== comment.id)
    || !(resolution === null || (isRecord(resolution) && isPerson(resolution.by) && isTimestamp(resolution.at)))) {
    throw new CommentsScopeError();
  }
  return {
    comment,
    replies,
    resolution: resolution === null ? null : { by: resolution.by as CommentPerson, at: resolution.at as string },
  };
}

function isFileLimits(value: unknown): value is DocumentLimits {
  return isRecord(value) && isNonNegativeSafeInteger(value.maxBytes) && Array.isArray(value.contentTypes)
    && value.contentTypes.every(isNonBlankString);
}

function decodeRecordComments(payload: unknown, access: WorkspaceAccess, kind: RecordKind, recordId: string): RecordComments {
  if (!isRecord(payload) || !isRecord(payload.record)) throw new CommentsScopeError();
  const received = decodeWorkspaceAccess(payload.access);
  if (!sameMemberScope(received, access)) throw new CommentsScopeError();
  const { record, total, openThreads, threads, nextBefore, mentionable, canComment, fileLimits } = payload;
  if (record.kind !== kind || record.id !== recordId || !isText(record.title)
    || !(record.controlId === null || isId(record.controlId)) || !recordKinds.includes(record.kind as RecordKind)
    || !isNonNegativeSafeInteger(total) || !isNonNegativeSafeInteger(openThreads) || !Array.isArray(threads)
    || !(nextBefore === null || isId(nextBefore)) || !Array.isArray(mentionable) || !mentionable.every(isPerson)
    || typeof canComment !== "boolean" || !(fileLimits === null || isFileLimits(fileLimits))) {
    throw new CommentsScopeError();
  }
  return {
    access: received,
    record: { kind, id: recordId, title: record.title, controlId: record.controlId },
    total,
    openThreads,
    threads: threads.map(decodeCommentThread),
    nextBefore,
    mentionable,
    canComment,
    fileLimits,
  };
}

/** Reads one page of a record's threads, newest first, with the members who may be mentioned there. */
export async function loadComments(
  access: WorkspaceAccess,
  kind: RecordKind,
  recordId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<RecordComments> {
  const params = new URLSearchParams({ recordKind: kind, recordId });
  if (before) params.set("before", before);
  const response = await fetch(`${commentsPath}?${params}`, { signal, cache: "no-store" });
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json().catch(() => undefined);
  return decodeRecordComments(payload, access, kind, recordId);
}

export type CommentCounts = Pick<Schemas["OpenThreadCount"], "total" | "openThreads">;

/** Live comments and open threads by record ID, including fully resolved discussions. */
export async function loadCommentCounts(
  access: WorkspaceAccess,
  kind: RecordKind,
  signal: AbortSignal,
): Promise<ReadonlyMap<string, CommentCounts>> {
  const params = new URLSearchParams({ recordKind: kind, includeResolved: "true" });
  const response = await fetch(`${commentsPath}/open-threads?${params}`, { signal, cache: "no-store" });
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json().catch(() => undefined);
  if (!isRecord(payload) || payload.recordKind !== kind || !Array.isArray(payload.records)) throw new CommentsScopeError();
  if (!sameMemberScope(decodeWorkspaceAccess(payload.access), access)) throw new CommentsScopeError();
  const counts = new Map<string, CommentCounts>();
  for (const entry of payload.records) {
    if (!isRecord(entry) || !isRecordId(kind, entry.recordId) || !isNonNegativeSafeInteger(entry.total)
      || !isNonNegativeSafeInteger(entry.openThreads) || entry.openThreads > entry.total) {
      throw new CommentsScopeError();
    }
    counts.set(entry.recordId, { total: entry.total, openThreads: entry.openThreads });
  }
  return counts;
}

async function post(path: string, body: unknown, signal: AbortSignal): Promise<unknown> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    signal,
    body: JSON.stringify(body),
  });
  if (!response.ok) throw await readApiError(response);
  return response.json().catch(() => undefined);
}

/**
 * Adds a comment to a record, mentioning `mentionMemberIds`: a new thread, or with `replyToId` a reply in the thread
 * that comment opened. An exact retry with the same request ID answers the saved comment.
 */
export async function addComment(
  access: WorkspaceAccess,
  input: {
    kind: RecordKind;
    recordId: string;
    body: string;
    mentionMemberIds: readonly string[];
    requestId: string;
    replyToId: string | null;
  },
  signal: AbortSignal,
): Promise<RecordComment> {
  const body: Schemas["NewComment"] = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId: input.requestId,
    recordKind: input.kind,
    recordId: input.recordId,
    body: input.body,
    mentionMemberIds: [...input.mentionMemberIds],
    ...(input.replyToId ? { replyToId: input.replyToId } : {}),
  };
  return decodeComment(await post(commentsPath, body, signal));
}

/** Marks the signed-in member's mention in a comment done; it leaves their My work. */
export async function markMentionDone(access: WorkspaceAccess, commentId: string, signal: AbortSignal): Promise<RecordComment> {
  const body: Schemas["MentionDone"] = { workspaceId: access.workspaceId, memberId: access.memberId };
  return decodeComment(await post(`${commentsPath}/${encodeURIComponent(commentId)}/done`, body, signal));
}

/** Resolves (`resolve`) or reopens the thread that comment `commentId` opened; answers the thread as it now stands. */
export async function changeThreadResolution(
  access: WorkspaceAccess,
  commentId: string,
  change: "resolve" | "reopen",
  signal: AbortSignal,
): Promise<CommentThread> {
  const body: Schemas["ThreadResolutionChange"] = { workspaceId: access.workspaceId, memberId: access.memberId };
  return decodeCommentThread(await post(`${commentsPath}/${encodeURIComponent(commentId)}/${change}`, body, signal));
}

/** Changes the text of a comment the signed-in member wrote; its mentions stay. */
export async function editComment(access: WorkspaceAccess, commentId: string, text: string, signal: AbortSignal): Promise<RecordComment> {
  const body: Schemas["CommentEdit"] = { workspaceId: access.workspaceId, memberId: access.memberId, body: text };
  return decodeComment(await post(`${commentsPath}/${encodeURIComponent(commentId)}/edit`, body, signal));
}

/** Deletes a comment the signed-in member wrote: its text goes, and it stays only while replies stand under it. */
export async function deleteComment(access: WorkspaceAccess, commentId: string, signal: AbortSignal): Promise<RecordComment> {
  const body: Schemas["CommentDeletion"] = { workspaceId: access.workspaceId, memberId: access.memberId };
  return decodeComment(await post(`${commentsPath}/${encodeURIComponent(commentId)}/delete`, body, signal));
}

/** The total includes replies. Only open threads still need attention. */
export function commentFact(counts?: CommentCounts): string | null {
  if (!counts?.total) return null;
  const total = translate("recordComments.total", { count: counts.total, value: inlineCount(counts.total) });
  return counts.openThreads
    ? translate("recordComments.withOpen", { total, count: counts.openThreads, value: inlineCount(counts.openThreads) })
    : total;
}

/** How the composer writes a mention token into its draft before it is sent: `<@member-id>`. */
const MENTION_TOKEN = /<@([^<>\s]+)>/g;

/** The serialized token the composer inserts for a mentioned member. */
export function mentionToken(memberId: string): string {
  return `<@${memberId}>`;
}

/**
 * Turns the composer's draft into what is sent: each mention token becomes `@Name` in the text, and
 * the mentioned members are listed once each, in the order named. A token of someone who is not in `people`
 * (who left the list after being picked) is dropped, because a member ID is never text, and counted in
 * `droppedMentions`, so the composer can keep the draft and say so instead of sending it without the name.
 */
export function draftToComment(draft: string, people: readonly CommentPerson[]): {
  body: string;
  mentionMemberIds: string[];
  droppedMentions: number;
} {
  const byId = new Map(people.map((person) => [person.id, person]));
  const mentioned: string[] = [];
  let droppedMentions = 0;
  const body = draft.replace(MENTION_TOKEN, (_, id: string) => {
    const person = byId.get(id);
    if (!person) {
      droppedMentions += 1;
      return "";
    }
    if (!mentioned.includes(id)) mentioned.push(id);
    return `@${person.displayName || "member"}`;
  }).trim();
  return { body, mentionMemberIds: mentioned, droppedMentions };
}

/**
 * A draft in parts, to put it back into a composer: its text, and each mention token of a member in `people` as that
 * member. A token of anyone else is dropped, as `draftToComment` drops it.
 */
export function draftParts(draft: string, people: readonly CommentPerson[]): ({ text: string } | { mention: CommentPerson })[] {
  const byId = new Map(people.map((person) => [person.id, person]));
  const parts: ({ text: string } | { mention: CommentPerson })[] = [];
  let end = 0;
  for (const match of draft.matchAll(MENTION_TOKEN)) {
    const person = byId.get(match[1] ?? "");
    if (match.index > end) parts.push({ text: draft.slice(end, match.index) });
    if (person) parts.push({ mention: person });
    end = match.index + match[0].length;
  }
  if (end < draft.length) parts.push({ text: draft.slice(end) });
  return parts;
}

/** A comment's text in parts, with each `@Name` of a member it mentions marked, for display. */
export function commentParts(comment: Pick<RecordComment, "body" | "mentions">): { text: string; mention?: CommentPerson }[] {
  const named = comment.mentions
    .filter((person) => person.displayName.trim().length > 0)
    .sort((left, right) => right.displayName.length - left.displayName.length);
  if (named.length === 0) return [{ text: comment.body }];
  const parts: { text: string; mention?: CommentPerson }[] = [];
  let rest = comment.body;
  let plain = "";
  while (rest.length > 0) {
    const person = rest.startsWith("@") ? named.find((candidate) => rest.startsWith(`@${candidate.displayName}`)) : undefined;
    if (person) {
      if (plain) parts.push({ text: plain });
      plain = "";
      const text = `@${person.displayName}`;
      parts.push({ text, mention: person });
      rest = rest.slice(text.length);
    } else {
      plain += rest[0];
      rest = rest.slice(1);
    }
  }
  if (plain) parts.push({ text: plain });
  return parts;
}
