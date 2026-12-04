import type { WorkspaceAccess } from "../api";
import { isAuditEngagement, isEngagementReviewer, isMember, isRecord, sameAccess } from "./helpers";
import { fetchJson } from "./transport";
import type { AuditEngagement, EngagementReviewer, InvitedPerson, InvitedReviewer } from "./types";

type EngagementCommand = "release" | "complete" | "reopen" | "access";

function engagementPath(engagementId: string, suffix: string) {
  return `/api/audit-engagements/${encodeURIComponent(engagementId)}/${suffix}`;
}

function post(access: WorkspaceAccess, path: string, body: object, signal: AbortSignal) {
  return fetchJson(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
    signal,
  });
}

function decodeEngagement(payload: unknown, access: WorkspaceAccess, engagementId: string): AuditEngagement {
  if (!isAuditEngagement(payload) || payload.id !== engagementId || payload.workspaceId !== access.workspaceId) {
    throw new Error("Invalid audit engagement");
  }
  return payload;
}

/** Release, complete, reopen or extend: each answers the engagement as it now stands. */
export async function changeEngagement(
  access: WorkspaceAccess,
  engagementId: string,
  command: EngagementCommand,
  body: { reason?: string; accessEndsOn?: string },
  signal: AbortSignal,
): Promise<AuditEngagement> {
  return decodeEngagement(await post(access, engagementPath(engagementId, command), body, signal), access, engagementId);
}

function isOneTimeCode(value: unknown) {
  return isRecord(value) && typeof value.code === "string" && /^[0-9a-f]{64}$/.test(value.code)
    && typeof value.expiresAt === "string" && Number.isFinite(Date.parse(value.expiresAt));
}

export async function inviteReviewer(
  access: WorkspaceAccess,
  engagementId: string,
  input: { requestId: string; lead: boolean; person: InvitedPerson },
  signal: AbortSignal,
): Promise<InvitedReviewer> {
  const payload = await post(access, engagementPath(engagementId, "reviewers"), input, signal);
  const expectedId = input.person.kind === "member" ? input.person.memberId : input.person.newMemberId;
  if (!isRecord(payload) || !isMember(payload.access) || !sameAccess(payload.access, access)
    || !isEngagementReviewer(payload.reviewer) || payload.reviewer.memberId !== expectedId
    || (payload.accessCode != null && !isOneTimeCode(payload.accessCode))) {
    throw new Error("Invalid invited reviewer");
  }
  return {
    access: payload.access,
    reviewer: payload.reviewer,
    accessCode: payload.accessCode == null ? null : payload.accessCode as InvitedReviewer["accessCode"],
  };
}

export async function removeReviewer(
  access: WorkspaceAccess,
  engagementId: string,
  memberId: string,
  signal: AbortSignal,
): Promise<EngagementReviewer> {
  const path = engagementPath(engagementId, `reviewers/${encodeURIComponent(memberId)}/remove`);
  const payload = await post(access, path, {}, signal);
  if (!isEngagementReviewer(payload) || payload.memberId !== memberId || payload.removedAt === null) {
    throw new Error("Invalid removed reviewer");
  }
  return payload;
}
