import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, requestControlResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { isProgramRecordId, listProgramRecords, trimProgramText } from "../program-scope/transport";

type Schemas = components["schemas"];
type Create = paths["/api/program/policies"]["post"]["requestBody"]["content"]["application/json"];
type Append = paths["/api/program/policies/{id}/revisions"]["post"]["requestBody"]["content"]["application/json"];
type Review = paths["/api/program/policies/{id}/revisions/{revision}/review"]["post"]["requestBody"]["content"]["application/json"];
type Publish = paths["/api/program/policies/{id}/revisions/{revision}/publish"]["post"]["requestBody"]["content"]["application/json"];
export type Policy = Schemas["PolicySummary"];
export type PolicyDetail = Schemas["PolicyDetail"];
export type PolicyRevision = Schemas["PolicyRevision"];
export type PolicyDraft = Pick<Create, "title" | "content">;
export type PolicyReview = Pick<Review, "decision" | "reason">;
export type KnownPublication = { revision: number; publishedAt: string; exact?: PolicyRevision };
export type PolicyWrite = { kind: "create"; draft: PolicyDraft }
  | { kind: "revise"; base: PolicyRevision; draft: PolicyDraft }
  | { kind: "review"; base: PolicyRevision; review: PolicyReview }
  | { kind: "publish"; base: PolicyRevision };

const policiesPath = "/api/program/policies";
const stateLabels: Record<Policy["currentState"], string> = {
  draft: "Draft", approved: "Approved", changes_requested: "Changes requested", published: "Published",
};
const illegalContent = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;

function record(value: unknown) {
  if (typeof value !== "object" || value === null || Array.isArray(value)) throw new ControlScopeError();
  return value as Record<string, unknown>;
}

function timestamp(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

function revisionNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0 && value <= 2147483647;
}

function validTitle(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value === trimProgramText(value) && [...value].length <= 160 && !/\p{Cc}/u.test(value);
}

function validContent(value: unknown): value is string {
  return typeof value === "string" && trimProgramText(value).length > 0 && [...value].length <= 16000 && !illegalContent.test(value);
}

export function normalizePolicyDraft(title: string, content: string): PolicyDraft | undefined {
  const name = trimProgramText(title);
  const literal = content.replaceAll("\r\n", "\n");
  if (validTitle(name) && validContent(literal)) return { title: name, content: literal };
}

export function normalizePolicyReason(value: string): string | undefined {
  const reason = trimProgramText(value);
  if (reason && !reason.includes("\0") && [...reason].length <= 2000) return reason;
}

export function stateOfRevision(revision: PolicyRevision): Policy["currentState"] {
  return revision.publication ? "published" : revision.review?.decision ?? "draft";
}

export function policyStateLabel(state: Policy["currentState"]) {
  return stateLabels[state];
}

function decodeSummary(value: unknown): Policy {
  const { id, title, currentRevision, currentState, latestPublishedRevision, lastPublishedAt, createdAt, createdByMemberId } = record(value);
  if (!isProgramRecordId(id) || !validTitle(title) || !revisionNumber(currentRevision)
    || typeof currentState !== "string" || !Object.hasOwn(stateLabels, currentState)
    || !timestamp(createdAt) || !isValidMemberId(createdByMemberId)) throw new ControlScopeError();
  if (latestPublishedRevision !== null && (!revisionNumber(latestPublishedRevision) || latestPublishedRevision > currentRevision)) throw new ControlScopeError();
  if (lastPublishedAt !== null && !timestamp(lastPublishedAt)) throw new ControlScopeError();
  if ((latestPublishedRevision === null) !== (lastPublishedAt === null)) throw new ControlScopeError();
  if ((latestPublishedRevision === currentRevision) !== (currentState === "published")) throw new ControlScopeError();
  return { id, title, currentRevision, currentState: currentState as Policy["currentState"], latestPublishedRevision,
    lastPublishedAt, createdAt, createdByMemberId };
}

function decodeRevision(value: unknown, expectedId?: string): PolicyRevision {
  const { policyId, revision, title, content, createdAt, createdByMemberId, review, publication } = record(value);
  if (!isProgramRecordId(policyId) || (expectedId !== undefined && policyId !== expectedId) || !revisionNumber(revision)
    || !validTitle(title) || !validContent(content) || !timestamp(createdAt) || !isValidMemberId(createdByMemberId)) throw new ControlScopeError();
  let reviewReceipt: PolicyRevision["review"] = null;
  let publicationReceipt: PolicyRevision["publication"] = null;
  if (review !== null) {
    const { decision, reason, reviewedAt, reviewedByMemberId } = record(review);
    if ((decision !== "approved" && decision !== "changes_requested") || typeof reason !== "string" || normalizePolicyReason(reason) !== reason
      || !timestamp(reviewedAt) || !isValidMemberId(reviewedByMemberId)) throw new ControlScopeError();
    reviewReceipt = { decision, reason, reviewedAt, reviewedByMemberId };
  }
  if (publication !== null) {
    const { publishedAt, publishedByMemberId } = record(publication);
    if (reviewReceipt?.decision !== "approved" || !timestamp(publishedAt) || !isValidMemberId(publishedByMemberId)) throw new ControlScopeError();
    publicationReceipt = { publishedAt, publishedByMemberId };
  }
  return { policyId, revision, title, content, createdAt, createdByMemberId, review: reviewReceipt, publication: publicationReceipt };
}

function sameDraft(left: PolicyDraft, right: PolicyDraft) {
  return left.title === right.title && left.content === right.content;
}

function sameRevision(left: PolicyRevision, right: PolicyRevision) {
  return left.policyId === right.policyId && left.revision === right.revision && sameDraft(left, right)
    && left.createdAt === right.createdAt && left.createdByMemberId === right.createdByMemberId;
}

function sameReview(left: PolicyRevision, right: PolicyRevision) {
  return left.review?.decision === right.review?.decision && left.review?.reason === right.review?.reason
    && left.review?.reviewedByMemberId === right.review?.reviewedByMemberId && left.review?.reviewedAt === right.review?.reviewedAt;
}

function samePublication(left: PolicyRevision, right: PolicyRevision) {
  return left.publication?.publishedAt === right.publication?.publishedAt && left.publication?.publishedByMemberId === right.publication?.publishedByMemberId;
}

export function listPolicies(access: WorkspaceAccess, before: string | null, signal: AbortSignal) {
  return listProgramRecords(policiesPath, "policies", decodeSummary, access, before, signal);
}

export function listPolicyRevisions(access: WorkspaceAccess, id: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(`${policiesPath}/${encodeURIComponent(id)}/revisions`, "revisions", (value) => {
    const revision = decodeRevision(value, id);
    return { ...revision, id: String(revision.revision) };
  }, access, before, signal);
}

export function knownPublication(revision: PolicyRevision | null): KnownPublication | undefined {
  if (revision?.publication) return { revision: revision.revision, publishedAt: revision.publication.publishedAt, exact: revision };
}

function retainsPublication(anchored: KnownPublication, latest: PolicyRevision | null) {
  const exact = anchored.exact;
  return latest !== null && (latest.revision > anchored.revision || (latest.revision === anchored.revision
    && latest.publication?.publishedAt === anchored.publishedAt
    && (!exact || (sameRevision(exact, latest) && sameReview(exact, latest) && samePublication(exact, latest)))));
}

export async function readPolicy(access: WorkspaceAccess, id: string, signal: AbortSignal,
  receipt?: PolicyRevision, verifiedPublication?: KnownPublication): Promise<PolicyDetail> {
  const { payload, status } = await requestControlResponse(`${policiesPath}/${encodeURIComponent(id)}`, access, { signal });
  const policy = decodeSummary(payload.policy);
  const currentRevision = decodeRevision(payload.currentRevision, id);
  const lastPublishedRevision = payload.lastPublishedRevision === null ? null : decodeRevision(payload.lastPublishedRevision, id);
  if (status !== 200 || policy.id !== id || currentRevision.revision !== policy.currentRevision || currentRevision.title !== policy.title
    || stateOfRevision(currentRevision) !== policy.currentState
    || (lastPublishedRevision?.revision ?? null) !== policy.latestPublishedRevision
    || (lastPublishedRevision?.publication?.publishedAt ?? null) !== policy.lastPublishedAt) throw new ControlScopeError();
  if (lastPublishedRevision && lastPublishedRevision.revision === currentRevision.revision
    && (!sameRevision(lastPublishedRevision, currentRevision) || !sameReview(lastPublishedRevision, currentRevision)
      || !samePublication(lastPublishedRevision, currentRevision))) throw new ControlScopeError();
  if (verifiedPublication && !retainsPublication(verifiedPublication, lastPublishedRevision)) {
    throw new Error("The latest publication could not be confirmed");
  }
  if (receipt) {
    const publication = knownPublication(receipt);
    if (receipt.policyId !== id) throw new ControlScopeError();
    if (currentRevision.revision < receipt.revision
      || (currentRevision.revision === receipt.revision && (!sameRevision(receipt, currentRevision)
        || (receipt.review && !sameReview(receipt, currentRevision)) || (receipt.publication && !samePublication(receipt, currentRevision))))
      || (publication && !retainsPublication(publication, lastPublishedRevision))) {
      throw new Error("The saved revision could not be confirmed");
    }
  }
  return { access, policy, currentRevision, lastPublishedRevision };
}

export async function writePolicy(access: WorkspaceAccess, write: PolicyWrite, requestId: string, signal: AbortSignal) {
  const actor = { workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const base = write.kind === "create" ? undefined : write.base;
  const path = base ? `${policiesPath}/${encodeURIComponent(base.policyId)}/revisions` : policiesPath;
  let body: Create | Append | Review | Publish;
  let endpoint = path;
  switch (write.kind) {
    case "create": body = { ...actor, ...write.draft }; break;
    case "revise": body = { ...actor, ...write.draft, expectedRevision: write.base.revision }; break;
    case "review":
      endpoint = `${path}/${write.base.revision}/review`;
      body = { ...actor, ...write.review };
      break;
    case "publish":
      endpoint = `${path}/${write.base.revision}/publish`;
      body = actor;
  }
  const { payload, status } = await requestControlResponse(endpoint, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const saved = decodeRevision(payload.revision, base?.policyId);
  if (write.kind === "create" || write.kind === "revise") {
    if (saved.revision !== (base?.revision ?? 0) + 1 || saved.createdByMemberId !== access.memberId || !sameDraft(write.draft, saved)
      || (status === 201 && stateOfRevision(saved) !== "draft")) throw new ControlScopeError();
  } else if (!sameRevision(write.base, saved)) {
    throw new ControlScopeError();
  } else if (write.kind === "review") {
    if (saved.review?.decision !== write.review.decision || saved.review.reason !== write.review.reason
      || saved.review.reviewedByMemberId !== access.memberId || (status === 201 && saved.publication !== null)) throw new ControlScopeError();
  } else if (!sameReview(write.base, saved) || saved.publication?.publishedByMemberId !== access.memberId) {
    throw new ControlScopeError();
  }
  return saved;
}
