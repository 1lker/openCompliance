import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { peopleOf, type OptionalPeople } from "../people/personRecord";
import { isProgramRecordId, listProgramRecords, trimProgramText } from "../program-scope/transport";

type Schemas = components["schemas"];
type Create = paths["/api/program/policies"]["post"]["requestBody"]["content"]["application/json"];
type Append = paths["/api/program/policies/{id}/revisions"]["post"]["requestBody"]["content"]["application/json"];
type Review = paths["/api/program/policies/{id}/revisions/{revision}/review"]["post"]["requestBody"]["content"]["application/json"];
type Publish = paths["/api/program/policies/{id}/revisions/{revision}/publish"]["post"]["requestBody"]["content"]["application/json"];
type Submit = paths["/api/program/policies/{id}/revisions/{revision}/submit"]["post"]["requestBody"]["content"]["application/json"];
export type Policy = OptionalPeople<Schemas["PolicySummary"], "owner" | "createdBy">;
export type PolicyDetail = Omit<Schemas["PolicyDetail"], "policy" | "currentRevision" | "inForceRevision" | "lastPublishedRevision"> & {
  policy: Policy;
  currentRevision: PolicyRevision;
  inForceRevision: PolicyRevision | null;
  lastPublishedRevision: PolicyRevision | null;
};
type RevisionSchema = Schemas["PolicyRevision"];
/** A revision whose people may be missing, as on a server that sends only member IDs. */
export type PolicyRevision = Omit<OptionalPeople<RevisionSchema, "createdBy">, "submission" | "review" | "publication"> & {
  submission: OptionalPeople<NonNullable<RevisionSchema["submission"]>, "submittedBy"> | null;
  review: OptionalPeople<NonNullable<RevisionSchema["review"]>, "reviewedBy"> | null;
  publication: OptionalPeople<NonNullable<RevisionSchema["publication"]>, "publishedBy"> | null;
};
export type PolicyDraft = Pick<Create, "title" | "content">;
export type PolicyChange = Pick<Append, "changeClass" | "changeReason">;
export type PolicyReview = Pick<Review, "decision" | "reason" | "singleOperator" | "effectiveFrom" | "nextReviewOn">;
export type PolicyState = Policy["currentState"];
export type PolicyComparison = Schemas["PolicyComparison"];
export type KnownPublication = { revision: number; publishedAt: string; exact?: PolicyRevision };
export type PolicyWrite = { kind: "create"; draft: PolicyDraft }
  | { kind: "revise"; base: PolicyRevision; draft: PolicyDraft; change: PolicyChange }
  | { kind: "submit"; base: PolicyRevision }
  | { kind: "review"; base: PolicyRevision; review: PolicyReview }
  | { kind: "publish"; base: PolicyRevision };

const policiesPath = "/api/program/policies";
const stateLabels: Record<PolicyState, string> = {
  draft: "Draft", in_review: "In review", changes_requested: "Changes requested", approved: "Approved",
  in_force: "In force", superseded: "Superseded", retired: "Retired",
};
const illegalContent = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;
/** Maximum character length for policy content and long-form compliance narratives. */
export const POLICY_CONTENT_MAX = 16_000;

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
  return typeof value === "string" && trimProgramText(value).length > 0 && [...value].length <= POLICY_CONTENT_MAX && !illegalContent.test(value);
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

export function stateOfRevision(revision: PolicyRevision): PolicyState {
  return revision.state;
}

function optionalDate(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

function optionalRevision(value: unknown): value is number | null {
  return value === null || revisionNumber(value);
}

function knownState(value: unknown): value is PolicyState {
  return typeof value === "string" && Object.hasOwn(stateLabels, value);
}

function decodeSummary(value: unknown): Policy {
  const raw = record(value);
  const { id, title, currentRevision, currentState, latestPublishedRevision, lastPublishedAt, createdAt, createdByMemberId,
    ownerMemberId, reviewIntervalMonths, inForceRevision, effectiveFrom, nextReviewOn, reviewDue, retiredAt } = raw;
  const people = peopleOf(raw, { owner: "ownerMemberId", createdBy: "createdByMemberId" });
  if (!people) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !validTitle(title) || !revisionNumber(currentRevision) || !knownState(currentState)
    || !timestamp(createdAt) || !isValidMemberId(createdByMemberId) || !isValidMemberId(ownerMemberId)
    || !optionalRevision(reviewIntervalMonths) || !optionalRevision(inForceRevision) || !optionalDate(effectiveFrom)
    || !optionalDate(nextReviewOn) || typeof reviewDue !== "boolean" || (retiredAt !== null && !timestamp(retiredAt))) throw new ControlScopeError();
  if (latestPublishedRevision !== null && (!revisionNumber(latestPublishedRevision) || latestPublishedRevision > currentRevision)) throw new ControlScopeError();
  if (lastPublishedAt !== null && !timestamp(lastPublishedAt)) throw new ControlScopeError();
  if ((latestPublishedRevision === null) !== (lastPublishedAt === null)) throw new ControlScopeError();
  if ((inForceRevision === null) !== (effectiveFrom === null)) throw new ControlScopeError();
  return { ...people, id, title, currentRevision, currentState, latestPublishedRevision, lastPublishedAt, createdAt, createdByMemberId,
    ownerMemberId, reviewIntervalMonths, inForceRevision, effectiveFrom, nextReviewOn, reviewDue, retiredAt };
}

/** The people of a revision or one of its receipts; throws when one names another member. */
function receiptPeople<K extends string>(value: Record<string, unknown>, fields: Record<K, string>) {
  const people = peopleOf(value, fields);
  if (!people) throw new ControlScopeError();
  return people;
}

function decodeRevision(value: unknown, expectedId?: string): PolicyRevision {
  const raw = record(value);
  const { policyId, revision, title, content, createdAt, createdByMemberId, state, change, submission, review, publication } = raw;
  const people = receiptPeople(raw, { createdBy: "createdByMemberId" });
  if (!isProgramRecordId(policyId) || (expectedId !== undefined && policyId !== expectedId) || !revisionNumber(revision)
    || !validTitle(title) || !validContent(content) || !timestamp(createdAt) || !isValidMemberId(createdByMemberId)
    || !knownState(state)) throw new ControlScopeError();
  let changeReceipt: PolicyRevision["change"] = null;
  let submissionReceipt: PolicyRevision["submission"] = null;
  let reviewReceipt: PolicyRevision["review"] = null;
  let publicationReceipt: PolicyRevision["publication"] = null;
  if (change !== null) {
    const { class: kind, reason } = record(change);
    if ((kind !== "material" && kind !== "minor") || (reason !== null && (typeof reason !== "string" || normalizePolicyReason(reason) !== reason))
      || (kind === "minor" && reason === null)) throw new ControlScopeError();
    changeReceipt = { class: kind, reason };
  }
  if (submission !== null) {
    const { submittedAt, submittedByMemberId } = record(submission);
    if (!timestamp(submittedAt) || !isValidMemberId(submittedByMemberId)) throw new ControlScopeError();
    submissionReceipt = { ...receiptPeople(record(submission), { submittedBy: "submittedByMemberId" }), submittedAt, submittedByMemberId };
  }
  if (review !== null) {
    const { decision, reason, reviewedAt, reviewedByMemberId, singleOperator } = record(review);
    if ((decision !== "approved" && decision !== "changes_requested") || typeof reason !== "string" || normalizePolicyReason(reason) !== reason
      || !timestamp(reviewedAt) || !isValidMemberId(reviewedByMemberId) || typeof singleOperator !== "boolean") throw new ControlScopeError();
    reviewReceipt = {
      ...receiptPeople(record(review), { reviewedBy: "reviewedByMemberId" }), decision, reason, reviewedAt, reviewedByMemberId, singleOperator,
    };
  }
  if (publication !== null) {
    const { publishedAt, publishedByMemberId, effectiveFrom, nextReviewOn, supersedesRevision, approvalRecorded } = record(publication);
    if (reviewReceipt?.decision !== "approved" || !timestamp(publishedAt) || !isValidMemberId(publishedByMemberId)
      || !isControlDate(effectiveFrom) || !optionalDate(nextReviewOn) || !optionalRevision(supersedesRevision)
      || typeof approvalRecorded !== "boolean") throw new ControlScopeError();
    publicationReceipt = {
      ...receiptPeople(record(publication), { publishedBy: "publishedByMemberId" }),
      publishedAt, publishedByMemberId, effectiveFrom, nextReviewOn, supersedesRevision, approvalRecorded,
    };
  }
  return { ...people, policyId, revision, title, content, createdAt, createdByMemberId, state, change: changeReceipt, submission: submissionReceipt,
    review: reviewReceipt, publication: publicationReceipt };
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
  const inForceRevision = payload.inForceRevision === null ? null : decodeRevision(payload.inForceRevision, id);
  if (status !== 200 || policy.id !== id || currentRevision.revision !== policy.currentRevision || currentRevision.title !== policy.title
    || stateOfRevision(currentRevision) !== policy.currentState
    || (lastPublishedRevision?.revision ?? null) !== policy.latestPublishedRevision
    || (lastPublishedRevision?.publication?.publishedAt ?? null) !== policy.lastPublishedAt
    || (inForceRevision?.revision ?? null) !== policy.inForceRevision) throw new ControlScopeError();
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
  return { access, policy, currentRevision, lastPublishedRevision, inForceRevision };
}

export async function writePolicy(access: WorkspaceAccess, write: PolicyWrite, requestId: string, signal: AbortSignal) {
  const actor = { workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const base = write.kind === "create" ? undefined : write.base;
  const path = base ? `${policiesPath}/${encodeURIComponent(base.policyId)}/revisions` : policiesPath;
  let body: Create | Append | Review | Publish | Submit;
  let endpoint = path;
  switch (write.kind) {
    case "create": body = { ...actor, ...write.draft }; break;
    case "revise": body = { ...actor, ...write.draft, ...write.change, expectedRevision: write.base.revision }; break;
    case "submit":
      endpoint = `${path}/${write.base.revision}/submit`;
      body = actor;
      break;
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
  } else if (write.kind === "submit") {
    if (saved.submission?.submittedByMemberId !== access.memberId) throw new ControlScopeError();
  } else if (write.kind === "review") {
    if (saved.review?.decision !== write.review.decision || saved.review.reason !== write.review.reason
      || saved.review.reviewedByMemberId !== access.memberId
      || (write.review.effectiveFrom ? saved.publication?.effectiveFrom !== write.review.effectiveFrom : status === 201 && saved.publication !== null)) throw new ControlScopeError();
  } else if (!sameReview(write.base, saved) || saved.publication?.publishedByMemberId !== access.memberId) {
    throw new ControlScopeError();
  }
  return saved;
}

export async function comparePolicyRevisions(access: WorkspaceAccess, id: string, from: number, to: number, signal: AbortSignal) {
  const query = new URLSearchParams({ from: String(from), to: String(to) });
  const { payload, status } = await requestControlResponse(`${policiesPath}/${encodeURIComponent(id)}/comparison?${query}`, access, { signal });
  const changes = payload.changes;
  if (status !== 200 || !Array.isArray(changes)) throw new ControlScopeError();
  return changes.map((value: unknown) => {
    const { kind, text } = record(value);
    if ((kind !== "unchanged" && kind !== "added" && kind !== "removed") || typeof text !== "string") throw new ControlScopeError();
    return { kind, text };
  }) as PolicyComparison["changes"];
}

export function policyExportPath(revision: PolicyRevision) {
  return `${policiesPath}/${encodeURIComponent(revision.policyId)}/revisions/${revision.revision}/export`;
}
