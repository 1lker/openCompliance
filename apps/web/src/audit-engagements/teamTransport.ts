import type { WorkspaceAccess } from "../api";
import { sameMemberScope } from "../shared/access";
import type { components } from "../generated/schema";
import { isNullableString, isRecord, isTimestamp, isValidId } from "../shared/decoders";
import { isAuditEngagement, isEngagementReviewer, isMember } from "./helpers";
import { fetchJson, parseErrorResponse } from "./transport";
import type {
  AuditEngagement,
  AuditSelection,
  EngagementReviewer,
  EvidenceRequestUploadSelection,
  InvitedPerson,
  InvitedReviewer,
  ManualEvidenceSelection,
  PolicyRosterSelection,
  PolicyVersionSelection,
  ProwlerEvidenceSelection,
} from "./types";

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
    && isTimestamp(value.expiresAt);
}

export async function inviteReviewer(
  access: WorkspaceAccess,
  engagementId: string,
  input: { requestId: string; lead: boolean; person: InvitedPerson },
  signal: AbortSignal,
): Promise<InvitedReviewer> {
  const payload = await post(access, engagementPath(engagementId, "reviewers"), input, signal);
  const expectedId = input.person.kind === "member" ? input.person.memberId : input.person.newMemberId;
  if (!isRecord(payload) || !isMember(payload.access) || !sameMemberScope(payload.access, access)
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

/** An active reviewer member of the workspace, as the reviewer directory lists them. */
export type WorkspaceReviewer = components["schemas"]["WorkspaceReviewer"];
type ReviewerSignInMethod = components["schemas"]["SignInMethod"];

function isWorkspaceReviewer(value: unknown): value is WorkspaceReviewer {
  return isRecord(value) && isValidId(value.memberId) && isNullableString(value.displayName)
    && isNullableString(value.contactEmail);
}

/**
 * One page of the reviewer directory: the workspace's active reviewers in member ID order and how the
 * workspace signs in. Readable with program management, so no workspace administration is needed.
 */
export async function listAuditReviewers(
  access: WorkspaceAccess,
  after: string | null,
  signal: AbortSignal,
): Promise<{ signInMethod: ReviewerSignInMethod; reviewers: WorkspaceReviewer[]; nextAfter: string | null }> {
  const query = after === null ? "" : `?after=${encodeURIComponent(after)}`;
  const payload = await fetchJson(`/api/audit-engagements/reviewers${query}`, { signal });
  if (!isRecord(payload) || !isMember(payload.access) || !sameMemberScope(payload.access, access)
    || (payload.signInMethod !== "oidc" && payload.signInMethod !== "accessCode")
    || !Array.isArray(payload.reviewers) || !payload.reviewers.every(isWorkspaceReviewer)
    || !(payload.nextAfter === null || isValidId(payload.nextAfter))) {
    throw new Error("Invalid reviewer directory");
  }
  return { signInMethod: payload.signInMethod, reviewers: payload.reviewers, nextAfter: payload.nextAfter };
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

/**
 * Adds checks, external reports, manual evidence, Prowler evidence, an applicability statement,
 * published policies, frozen policy versions, dated policy acknowledgement rosters, risks,
 * governance records and pinned document versions to the engagement; it answers the engagement as
 * it now stands. `added` is false when the engagement already held every item (200), so nothing changed.
 */
export async function addEngagementEvidence(
  access: WorkspaceAccess,
  engagementId: string,
  input: {
    policyIds: string[];
    policyVersionSelections?: PolicyVersionSelection[];
    policyRosterSelections?: PolicyRosterSelection[];
    controlIds?: string[];
    riskIds?: string[];
    governancePins?: { id: string; revision: number }[];
    internalAuditIds?: string[];
    managementReviewIds?: string[];
    nonconformityIds?: string[];
    documentVersionSelections: { controlId: string; pinId: string }[];
    evidenceRequestUploadSelections?: EvidenceRequestUploadSelection[];
    selections?: AuditSelection[];
    manualEvidenceSelections?: ManualEvidenceSelection[];
    prowlerEvidenceSelections?: ProwlerEvidenceSelection[];
    applicabilityStatementId?: string;
  },
  signal: AbortSignal,
): Promise<{ engagement: AuditEngagement; added: boolean }> {
  const response = await fetch(engagementPath(engagementId, "evidence"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...input }),
    signal,
    cache: "no-store",
  });
  if (!response.ok) throw await parseErrorResponse(response);
  return { engagement: decodeEngagement(await response.json(), access, engagementId), added: response.status === 201 };
}

/** What an engagement assures besides its type, as a change of the type sends it back. */
function keptAssurance(engagement: AuditEngagement) {
  const pack = engagement.frameworkPack;
  return {
    ...(pack ? { frameworkPack: { origin: pack.origin, framework: pack.framework, edition: pack.edition } } : {}),
    scopeEntryIds: (engagement.scopeEntries ?? []).map((entry) => entry.id),
    ...(engagement.auditorFirm ? { auditorFirm: engagement.auditorFirm } : {}),
  };
}

/** Changes whenever one of the values changes that `setAuditType` names as read. */
export function assuranceRevision(engagement: AuditEngagement): string {
  return JSON.stringify([engagement.assuranceType, keptAssurance(engagement)]);
}

/**
 * States the audit type of an engagement that has none and keeps its framework pack, scope and auditor firm: the
 * server replaces every assurance attribute, and refuses with `revision_changed` when one changed since it was read. After release the change is logged with `reason`.
 */
export async function setAuditType(
  access: WorkspaceAccess,
  engagement: AuditEngagement,
  input: { assuranceType: string; reason?: string },
  signal: AbortSignal,
): Promise<AuditEngagement> {
  const kept = keptAssurance(engagement);
  const body = {
    ...kept,
    assuranceType: input.assuranceType,
    expected: { ...kept, assuranceType: engagement.assuranceType },
    ...(input.reason ? { reason: input.reason } : {}),
  };
  return decodeEngagement(await post(access, engagementPath(engagement.id, "assurance"), body, signal), access, engagement.id);
}
