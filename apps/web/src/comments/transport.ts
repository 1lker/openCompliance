import { decodeWorkspaceAccess, type WorkspaceAccess } from "../api";
import type { components } from "../generated/schema";
import { sameMemberScope } from "../shared/access";
import { readApiError } from "../shared/apiError";
import { isNonNegativeSafeInteger, isRecord, isTimestamp } from "../shared/decoders";

type Schemas = components["schemas"];
export type RecordKind = Schemas["RecordKind"];
export type RecordComment = Schemas["Comment"];
export type CommentThread = Schemas["CommentThread"];
export type CommentPerson = Schemas["PersonRef"];

/** Longest comment, in characters, as the API accepts it. */
export const COMMENT_MAX = 4000;
/** Most members one comment may mention. */
export const MENTIONS_MAX = 10;

const commentsPath = "/api/comments";
const recordKinds: readonly RecordKind[] = ["control", "policy", "risk", "evidence_request", "vendor"];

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

function isPerson(value: unknown): value is CommentPerson {
  return isRecord(value) && isText(value.id) && typeof value.displayName === "string"
    && (value.active === undefined || typeof value.active === "boolean");
}

function decodeComment(value: unknown): RecordComment {
  if (!isRecord(value) || !isId(value.id) || !isPerson(value.author) || !isText(value.body)
    || !isTimestamp(value.createdAt) || !Array.isArray(value.mentions) || !value.mentions.every(isPerson)
    || typeof value.mentionOpen !== "boolean") {
    throw new CommentsScopeError();
  }
  return {
    id: value.id,
    author: value.author,
    body: value.body,
    createdAt: value.createdAt,
    mentions: value.mentions,
    mentionOpen: value.mentionOpen,
  };
}

function decodeThread(payload: unknown, access: WorkspaceAccess, kind: RecordKind, recordId: string): CommentThread {
  if (!isRecord(payload) || !isRecord(payload.record)) throw new CommentsScopeError();
  const received = decodeWorkspaceAccess(payload.access);
  if (!sameMemberScope(received, access)) throw new CommentsScopeError();
  const { record, total, comments, nextBefore, mentionable } = payload;
  if (record.kind !== kind || record.id !== recordId || !isText(record.title)
    || !(record.controlId === null || isId(record.controlId)) || !recordKinds.includes(record.kind as RecordKind)
    || !isNonNegativeSafeInteger(total) || !Array.isArray(comments)
    || !(nextBefore === null || isId(nextBefore)) || !Array.isArray(mentionable) || !mentionable.every(isPerson)) {
    throw new CommentsScopeError();
  }
  return {
    access: received,
    record: { kind, id: recordId, title: record.title, controlId: record.controlId },
    total,
    comments: comments.map(decodeComment),
    nextBefore,
    mentionable,
  };
}

/** Reads one page of a record's comments, newest first, with the members who may be mentioned there. */
export async function loadComments(
  access: WorkspaceAccess,
  kind: RecordKind,
  recordId: string,
  before: string | null,
  signal: AbortSignal,
): Promise<CommentThread> {
  const params = new URLSearchParams({ recordKind: kind, recordId });
  if (before) params.set("before", before);
  const response = await fetch(`${commentsPath}?${params}`, { signal, cache: "no-store" });
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json().catch(() => undefined);
  return decodeThread(payload, access, kind, recordId);
}

async function postComment(path: string, body: unknown, signal: AbortSignal): Promise<RecordComment> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    cache: "no-store",
    signal,
    body: JSON.stringify(body),
  });
  if (!response.ok) throw await readApiError(response);
  const payload: unknown = await response.json().catch(() => undefined);
  return decodeComment(payload);
}

/** Adds a comment to a record, mentioning `mentionMemberIds`. An exact retry with the same request ID answers the saved comment. */
export function addComment(
  access: WorkspaceAccess,
  input: { kind: RecordKind; recordId: string; body: string; mentionMemberIds: readonly string[]; requestId: string },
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
  };
  return postComment(commentsPath, body, signal);
}

/** Marks the signed-in member's mention in a comment done; it leaves their My work. */
export function markMentionDone(access: WorkspaceAccess, commentId: string, signal: AbortSignal): Promise<RecordComment> {
  const body: Schemas["MentionDone"] = { workspaceId: access.workspaceId, memberId: access.memberId };
  return postComment(`${commentsPath}/${encodeURIComponent(commentId)}/done`, body, signal);
}

/** How the composer writes a mention token into its draft before it is sent: `<@member-id>`. */
const MENTION_TOKEN = /<@([^<>\s]+)>/g;

/** The serialized token the composer inserts for a mentioned member. */
export function mentionToken(memberId: string): string {
  return `<@${memberId}>`;
}

/**
 * Turns the composer's draft into what is sent: each mention token becomes `@Name` in the text, and
 * the mentioned members are listed once each, in the order named.
 */
export function draftToComment(draft: string, people: readonly CommentPerson[]): { body: string; mentionMemberIds: string[] } {
  const byId = new Map(people.map((person) => [person.id, person]));
  const mentioned: string[] = [];
  const body = draft.replace(MENTION_TOKEN, (token, id: string) => {
    const person = byId.get(id);
    if (!person) return token;
    if (!mentioned.includes(id)) mentioned.push(id);
    return `@${person.displayName || "member"}`;
  }).trim();
  return { body, mentionMemberIds: mentioned };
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
