import { translate } from "../i18n/policiesRisksChecks";
import type { WorkspaceAccess } from "../api";
import { isValidMemberId } from "../assignment-members/transport";
import { isRevisionNumber } from "../controls/controlChoices";
import { ControlScopeError, isControlDate, requestControlResponse } from "../controls/transport";
import type { components, paths } from "../generated/schema";
import { peopleOf, personOf, type OptionalPeople } from "../people/personRecord";
import { decodeDescendingCursorPage, isProgramRecordId, listProgramRecords, type ScopePage } from "../program-scope/transport";
import { ALLOW_MISSING_CHARACTERS } from "../pdf-characters/missingCharacters";
import { readApiError } from "../shared/apiError";
import { isPolicyRecipientState } from "./recipientState";
import { isPolicyLanguage, sameSecondText, type PolicyLanguages, type PolicyText, type SecondText } from "./secondText";
import {
  codePointLength,
  isNonNegativeSafeInteger,
  isNullableString,
  isRecord, isRecordActorId,
  isTimestamp,
  isValidText,
  trimProgramText,
} from "../shared/decoders";
import { LONG_CONTENT_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import type { PersonRecord } from "../ui/Person";
import { csvSeparator } from "../shared/download";

type Schemas = components["schemas"];
type Create = paths["/api/program/policies"]["post"]["requestBody"]["content"]["application/json"];
type Review = paths["/api/program/policies/{id}/revisions/{revision}/review"]["post"]["requestBody"]["content"]["application/json"];
type Publish = paths["/api/program/policies/{id}/revisions/{revision}/publish"]["post"]["requestBody"]["content"]["application/json"];
type Submit = paths["/api/program/policies/{id}/revisions/{revision}/submit"]["post"]["requestBody"]["content"]["application/json"];
type BulkReassignPolicyOwner = paths["/api/program/policies/reassign-owner"]["post"]["requestBody"]["content"]["application/json"];
type ImportPolicy = paths["/api/program/policies/import"]["post"]["requestBody"]["content"]["application/json"];
export type ReassignedPolicy = Schemas["ReassignedPolicy"];
export type SkippedPolicyOwner = Schemas["SkippedPolicyOwner"];
export type BulkPolicyOwnerOutcome = Schemas["BulkPolicyOwnerOutcome"];
export type TrustCenterPublication = Schemas["TrustCenterPublication"];
const TRUST_CENTER_PUBLICATIONS: readonly TrustCenterPublication[] = ["automatic", "manual", "waiting", "hidden_automatic", "hidden_manual"];
/**
 * A listed policy. `acknowledgements` comes with the register's list only: who the revision in force is assigned to
 * now and how many acknowledged it (absent while nothing is in force, and on policies read any other way).
 */
export type Policy = OptionalPeople<Schemas["PolicySummary"], "owner" | "createdBy"> & {
  acknowledgements?: { assigned: number; acknowledged: number };
};
export type PolicyDetail = Omit<Schemas["PolicyDetail"], "policy" | "currentRevision" | "inForceRevision" | "lastPublishedRevision"> & {
  policy: Policy;
  currentRevision: PolicyRevision;
  inForceRevision: PolicyRevision | null;
  lastPublishedRevision: PolicyRevision | null;
};
type RevisionSchema = Schemas["PolicyRevision"];
/** A revision whose people may be missing, as on a server that sends only member IDs. */
export type PolicyRevision = Omit<OptionalPeople<RevisionSchema, "createdBy">, "submission" | "review" | "publication"> & {
  editedByMemberIds?: string[];
  submission: OptionalPeople<NonNullable<RevisionSchema["submission"]>, "submittedBy"> | null;
  review: OptionalPeople<NonNullable<RevisionSchema["review"]>, "reviewedBy"> | null;
  publication: OptionalPeople<NonNullable<RevisionSchema["publication"]>, "publishedBy"> | null;
};
export type PolicyListPage = ScopePage<Policy> & { owners?: PersonRecord[] };
/**
 * A draft's text. `textsMatch`: the author read both texts and they say the same, so neither is marked as possibly
 * outdated; `false` when someone else changed a text at the same time and nobody compared the two.
 */
export type PolicyDraft = Pick<Create, "title" | "content"> & { secondText?: SecondText; textsMatch?: boolean };
export type PolicyChange = { changeClass: "material" | "minor"; changeReason?: string | null };
export type PolicyReview = Pick<Review, "decision" | "reason" | "singleOperator" | "effectiveFrom" | "nextReviewOn">;
export type PolicyState = Policy["currentState"];
export type PolicyReviewFilter = "overdue" | "scheduled" | "none";
export type PolicyListFilters = {
  q?: string;
  state?: readonly PolicyState[];
  owner?: readonly string[];
  review?: readonly PolicyReviewFilter[];
};
export type PolicyComparison = Schemas["PolicyComparison"];
/** The starter template a policy was started from, and the version this release ships of it. */
export type PolicyTemplateOrigin = Schemas["PolicyTemplateOrigin"];
/** The shipped template and version a new draft is started from. */
export type TemplateStart = Schemas["TemplateStart"];
export type PolicyApprovalRecord = Schemas["PolicyApprovalRecord"];
export type PolicyTimelineQueryEcho = Schemas["PolicyTimelineQueryEcho"];
export type PolicyTimelineVersion = Schemas["PolicyTimelineVersion"];
export type PolicyTimelineResponse = Schemas["PolicyTimelineResponse"];
export type PolicyRosterCounts = Schemas["PolicyRosterCounts"];
export type PolicyRosterRow = Schemas["PolicyRosterRow"];
export type PolicyRosterResponse = Schemas["PolicyRosterResponse"];
export type PolicyRosterSourceKind = Schemas["PolicyRosterSourceKind"];
export type PolicyRecipientState = Schemas["PolicyRecipientState"];
export type DownloadedExport = { blob: Blob; filename: string };
export type KnownPublication = { revision: number; publishedAt: string; exact?: PolicyRevision };
export type PolicyWrite = { kind: "create"; draft: PolicyDraft; template?: TemplateStart; onlyIfNew?: boolean }
  | { kind: "edit_draft"; base: PolicyRevision; draft: PolicyDraft; change?: PolicyChange }
  | { kind: "revise"; base: PolicyRevision; draft: PolicyDraft; change?: PolicyChange }
  | { kind: "submit"; base: PolicyRevision }
  | { kind: "review"; base: PolicyRevision; review: PolicyReview }
  | { kind: "publish"; base: PolicyRevision; effectiveFrom?: string; nextReviewOn?: string | null };

const policiesPath = "/api/program/policies";
const policyStates: Record<PolicyState, true> = {
  draft: true, in_review: true, changes_requested: true, approved: true,
  in_force: true, superseded: true, retired: true,
};
const illegalContent = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F]/u;

function record(value: unknown): Record<string, unknown> {
  if (!isRecord(value)) throw new ControlScopeError();
  return value;
}

function validTitle(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value === trimProgramText(value) && codePointLength(value) <= TITLE_MAX && !/\p{Cc}/u.test(value);
}

function validContent(value: unknown): value is string {
  return typeof value === "string" && trimProgramText(value).length > 0 && codePointLength(value) <= LONG_CONTENT_MAX && !illegalContent.test(value);
}

export function normalizePolicyDraft(title: string, content: string): PolicyDraft | undefined {
  const name = trimProgramText(title);
  const literal = content.replaceAll("\r\n", "\n");
  if (validTitle(name) && validContent(literal)) return { title: name, content: literal };
  return undefined;
}

/** A second text as it is saved, when both its languages are known and different and one of them prevails. */
export function normalizeSecondText(text: SecondText): SecondText | undefined {
  const { firstLanguage, language, prevailingLanguage } = text;
  const draft = normalizePolicyDraft(text.title, text.content);
  if (!draft || !isPolicyLanguage(firstLanguage) || !isPolicyLanguage(language) || firstLanguage === language
    || (prevailingLanguage !== firstLanguage && prevailingLanguage !== language)) return undefined;
  return { firstLanguage, language, title: draft.title, content: draft.content, prevailingLanguage };
}

/** The second text of a policy, absent for one in a single language, and refused when malformed. */
export function decodeSecondText(value: unknown): SecondText | undefined {
  if (value === undefined || value === null) return undefined;
  const { firstLanguage, language, title, content, prevailingLanguage } = record(value);
  if (!isPolicyLanguage(firstLanguage) || !isPolicyLanguage(language) || !validTitle(title) || !validContent(content)
    || !isPolicyLanguage(prevailingLanguage)) throw new ControlScopeError();
  const text = normalizeSecondText({ firstLanguage, language, title, content, prevailingLanguage });
  if (!text) throw new ControlScopeError();
  return text;
}

/** Whether a second text is absent or well formed. */
export function isOptionalSecondText(value: unknown): value is SecondText | null | undefined {
  try {
    decodeSecondText(value);
    return true;
  } catch {
    return false;
  }
}

/** The languages of a policy with two texts, absent for one in a single language, and refused when malformed. */
export function decodePolicyLanguages(value: unknown): PolicyLanguages | undefined {
  if (value === undefined || value === null) return undefined;
  const { first, second, prevailing, secondTitle } = record(value);
  if (!isPolicyLanguage(first) || !isPolicyLanguage(second) || first === second || !validTitle(secondTitle)
    || !isPolicyLanguage(prevailing) || (prevailing !== first && prevailing !== second)) throw new ControlScopeError();
  return { first, second, prevailing, secondTitle };
}

export function normalizePolicyReason(value: string): string | undefined {
  const reason = trimProgramText(value);
  if (isValidText(reason, TEXT_MAX)) return reason;
  return undefined;
}

export function stateOfRevision(revision: PolicyRevision): PolicyState {
  return revision.state;
}

function optionalDate(value: unknown): value is string | null {
  return value === null || isControlDate(value);
}

function optionalRevision(value: unknown): value is number | null {
  return value === null || isRevisionNumber(value);
}

function knownState(value: unknown): value is PolicyState {
  return typeof value === "string" && Object.hasOwn(policyStates, value);
}

function positiveVersion(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value > 0;
}

/** The template a policy came from: absent for a policy written from scratch, and refused when malformed. */
function decodeTemplateOrigin(value: unknown): PolicyTemplateOrigin | undefined {
  if (value === undefined || value === null) return undefined;
  const { id, version, language, title, latestVersion } = record(value);
  if (typeof id !== "string" || id === "" || typeof language !== "string" || language === "" || !positiveVersion(version)) throw new ControlScopeError();
  if ((title !== null && !validTitle(title)) || (latestVersion !== null && !positiveVersion(latestVersion))) throw new ControlScopeError();
  if ((title === null) !== (latestVersion === null)) throw new ControlScopeError();
  return { id, version, language, title, latestVersion };
}

/** How the policy is published on the Trust Center: null when it is not, and refused when malformed. */
function decodeTrustCenter(value: unknown): TrustCenterPublication | null {
  if (value === undefined || value === null) return null;
  const known = TRUST_CENTER_PUBLICATIONS.find((publication) => publication === value);
  if (!known) throw new ControlScopeError();
  return known;
}

/** True when this release ships a newer text of the template the policy was started from. */
export function hasNewerTemplate(origin: PolicyTemplateOrigin | null | undefined): origin is PolicyTemplateOrigin & { latestVersion: number } {
  return !!origin && origin.latestVersion !== null && origin.latestVersion > origin.version;
}

export function decodePolicySummary(value: unknown): Policy {
  const raw = record(value);
  const template = decodeTemplateOrigin(raw.template);
  const { id, title, currentRevision, currentState, latestPublishedRevision, lastPublishedAt, createdAt, createdByMemberId,
    ownerMemberId, reviewIntervalMonths, inForceRevision, effectiveFrom, nextReviewOn, reviewDue, retiredAt } = raw;
  const people = peopleOf(raw, { owner: "ownerMemberId", createdBy: "createdByMemberId" });
  if (!people) throw new ControlScopeError();
  if (!isProgramRecordId(id) || !validTitle(title) || !isRevisionNumber(currentRevision) || !knownState(currentState)
    || !isTimestamp(createdAt) || !isRecordActorId(createdByMemberId) || !isValidMemberId(ownerMemberId)
    || !optionalRevision(reviewIntervalMonths) || !optionalRevision(inForceRevision) || !optionalDate(effectiveFrom)
    || !optionalDate(nextReviewOn) || typeof reviewDue !== "boolean" || (retiredAt !== null && !isTimestamp(retiredAt))) throw new ControlScopeError();
  if (latestPublishedRevision !== null && (!isRevisionNumber(latestPublishedRevision) || latestPublishedRevision > currentRevision)) throw new ControlScopeError();
  if (lastPublishedAt !== null && !isTimestamp(lastPublishedAt)) throw new ControlScopeError();
  if ((latestPublishedRevision === null) !== (lastPublishedAt === null)) throw new ControlScopeError();
  if ((inForceRevision === null) !== (effectiveFrom === null)) throw new ControlScopeError();
  return { ...people, id, title, currentRevision, currentState, latestPublishedRevision, lastPublishedAt, createdAt, createdByMemberId,
    ownerMemberId, reviewIntervalMonths, inForceRevision, effectiveFrom, nextReviewOn, reviewDue, retiredAt,
    trustCenter: decodeTrustCenter(raw.trustCenter), ...(template ? { template } : {}) };
}

const decodeSummary = decodePolicySummary;

/** The people of a revision or one of its receipts; throws when one names another member. */
function receiptPeople<K extends string>(value: Record<string, unknown>, fields: Record<K, string>) {
  const people = peopleOf(value, fields);
  if (!people) throw new ControlScopeError();
  return people;
}

function decodeRevision(value: unknown, expectedId?: string): PolicyRevision {
  const raw = record(value);
  const {
    policyId, revision, title, content, createdAt, createdByMemberId, editedByMemberIds, draftEdits, state, change, submission, review, publication,
  } = raw;
  const people = receiptPeople(raw, { createdBy: "createdByMemberId" });
  if (!isProgramRecordId(policyId) || (expectedId !== undefined && policyId !== expectedId) || !isRevisionNumber(revision)
    || !validTitle(title) || !validContent(content) || !isTimestamp(createdAt) || !isRecordActorId(createdByMemberId)
    || !isNonNegativeSafeInteger(draftEdits)
    || !knownState(state)) throw new ControlScopeError();
  if (editedByMemberIds !== undefined && (!Array.isArray(editedByMemberIds) || !editedByMemberIds.every(isRecordActorId))) {
    throw new ControlScopeError();
  }
  const secondText = decodeSecondText(raw.secondText);
  const { outdatedLanguage } = raw;
  if (outdatedLanguage !== undefined && outdatedLanguage !== null && outdatedLanguage !== secondText?.firstLanguage
    && outdatedLanguage !== secondText?.language) throw new ControlScopeError();
  const participants = raw.participants;
  if (participants !== undefined && (!Array.isArray(participants) || !participants.every((entry) =>
    isRecord(entry) && isRecord(entry.person) && isValidMemberId(entry.person.id)
    && typeof entry.person.displayName === "string" && ["approver", "signatory"].includes(String(entry.duty))
    && (entry.requestId === null || isProgramRecordId(entry.requestId))
    && (entry.signedAt === null || isTimestamp(entry.signedAt))
    && (entry.decision === null || entry.decision === "approved" || entry.decision === "changes_requested")
  ))) throw new ControlScopeError();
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
    if (!isTimestamp(submittedAt) || !isRecordActorId(submittedByMemberId)) throw new ControlScopeError();
    submissionReceipt = { ...receiptPeople(record(submission), { submittedBy: "submittedByMemberId" }), submittedAt, submittedByMemberId };
  }
  if (review !== null) {
    const { decision, reason, reviewedAt, reviewedByMemberId, singleOperator } = record(review);
    if ((decision !== "approved" && decision !== "changes_requested") || typeof reason !== "string" || normalizePolicyReason(reason) !== reason
      || !isTimestamp(reviewedAt) || !isValidMemberId(reviewedByMemberId) || typeof singleOperator !== "boolean") throw new ControlScopeError();
    reviewReceipt = {
      ...receiptPeople(record(review), { reviewedBy: "reviewedByMemberId" }), decision, reason, reviewedAt, reviewedByMemberId, singleOperator,
    };
  }
  if (publication !== null) {
    const { publishedAt, publishedByMemberId, effectiveFrom, nextReviewOn, supersedesRevision, approvalRecorded } = record(publication);
    if (reviewReceipt?.decision !== "approved" || !isTimestamp(publishedAt) || !isValidMemberId(publishedByMemberId)
      || !isControlDate(effectiveFrom) || !optionalDate(nextReviewOn) || !optionalRevision(supersedesRevision)
      || typeof approvalRecorded !== "boolean") throw new ControlScopeError();
    publicationReceipt = {
      ...receiptPeople(record(publication), { publishedBy: "publishedByMemberId" }),
      publishedAt, publishedByMemberId, effectiveFrom, nextReviewOn, supersedesRevision, approvalRecorded,
    };
  }
  return {
    ...people,
    policyId,
    revision,
    title,
    content,
    ...(secondText ? { secondText } : {}),
    ...(isPolicyLanguage(outdatedLanguage) ? { outdatedLanguage } : {}),
    createdAt,
    createdByMemberId,
    ...(participants ? { participants: participants as PolicyRevision["participants"] } : {}),
    ...(editedByMemberIds !== undefined ? { editedByMemberIds: editedByMemberIds as string[] } : {}),
    draftEdits,
    state,
    change: changeReceipt,
    submission: submissionReceipt,
    review: reviewReceipt,
    publication: publicationReceipt,
  };
}

function sameDraft(left: PolicyText, right: PolicyText) {
  return left.title === right.title && left.content === right.content && sameSecondText(left.secondText, right.secondText);
}

function sameRevision(left: PolicyRevision, right: PolicyRevision) {
  return left.policyId === right.policyId && left.revision === right.revision && sameDraft(left, right)
    && left.draftEdits === right.draftEdits
    && left.createdAt === right.createdAt && left.createdByMemberId === right.createdByMemberId;
}

function sameReview(left: PolicyRevision, right: PolicyRevision) {
  return left.review?.decision === right.review?.decision && left.review?.reason === right.review?.reason
    && left.review?.reviewedByMemberId === right.review?.reviewedByMemberId && left.review?.reviewedAt === right.review?.reviewedAt;
}

function samePublication(left: PolicyRevision, right: PolicyRevision) {
  return left.publication?.publishedAt === right.publication?.publishedAt && left.publication?.publishedByMemberId === right.publication?.publishedByMemberId;
}

function decodeOwnerRef(value: unknown): PersonRecord {
  if (!isRecord(value) || !isValidMemberId(value.id)) throw new ControlScopeError();
  const decoded = personOf(value, value.id);
  if (!decoded) throw new ControlScopeError();
  return decoded;
}

export async function listPolicies(
  access: WorkspaceAccess,
  before: string | null,
  signal: AbortSignal,
  queryOrFilters?: string | PolicyListFilters,
): Promise<PolicyListPage> {
  const filters: PolicyListFilters = typeof queryOrFilters === "string"
    ? { q: queryOrFilters }
    : (queryOrFilters ?? {});
  const params = new URLSearchParams();
  const trimmed = filters.q?.trim() ?? "";
  if (trimmed) params.set("q", trimmed);
  if (filters.state && filters.state.length > 0) params.set("state", filters.state.join(","));
  if (filters.owner && filters.owner.length > 0) params.set("owner", filters.owner.join(","));
  if (filters.review && filters.review.length > 0) params.set("review", filters.review.join(","));
  if (before !== null) params.set("before", before);
  const qs = params.toString();
  const path = qs ? `${policiesPath}?${qs}` : policiesPath;
  const { payload, status } = await requestControlResponse(path, access, { signal });
  if (status !== 200) throw new ControlScopeError();
  const page = decodeDescendingCursorPage(payload, "policies", before, decodeSummary, () => new ControlScopeError());
  const rawOwners = isRecord(payload) ? payload.owners : undefined;
  if (rawOwners !== undefined && !Array.isArray(rawOwners)) throw new ControlScopeError();
  const owners = rawOwners ? rawOwners.map(decodeOwnerRef) : undefined;
  const counted = withAcknowledgements(page, isRecord(payload) ? payload.acknowledgements : undefined);
  return owners !== undefined ? { ...counted, owners } : counted;
}

/** Puts each listed policy's acknowledgement counts on it when they are for its revision in force. */
function withAcknowledgements(page: ScopePage<Policy>, raw: unknown): ScopePage<Policy> {
  if (raw === undefined) return page;
  if (!Array.isArray(raw)) throw new ControlScopeError();
  const counts = new Map<string, { revision: number; assigned: number; acknowledged: number }>();
  for (const value of raw) {
    if (!isRecord(value)) throw new ControlScopeError();
    const { policyId, revision, assigned, acknowledged } = value;
    if (!isProgramRecordId(policyId) || !isNonNegativeSafeInteger(revision) || !isNonNegativeSafeInteger(assigned)
      || !isNonNegativeSafeInteger(acknowledged) || acknowledged > assigned) throw new ControlScopeError();
    counts.set(policyId, { revision, assigned, acknowledged });
  }
  return {
    ...page,
    items: page.items.map((policy) => {
      const count = counts.get(policy.id);
      return count && count.revision === policy.inForceRevision
        ? { ...policy, acknowledgements: { assigned: count.assigned, acknowledged: count.acknowledged } }
        : policy;
    }),
  };
}

function isReassignedPolicy(value: unknown): value is ReassignedPolicy {
  return isRecord(value) && isProgramRecordId(value.id);
}

function isSkippedPolicyOwner(value: unknown): value is SkippedPolicyOwner {
  return isRecord(value)
    && isProgramRecordId(value.id)
    && (value.reason === "unchanged" || value.reason === "retired");
}

function decodeBulkPolicyOwnerOutcome(
  payload: Record<string, unknown>,
  access: WorkspaceAccess,
  sentPolicyIds: readonly string[],
): BulkPolicyOwnerOutcome {
  const { updated, skipped } = payload;
  if (!Array.isArray(updated) || !Array.isArray(skipped)) {
    throw new ControlScopeError();
  }
  const known = new Set(sentPolicyIds);
  const seen = new Set<string>();
  const decodedUpdated: ReassignedPolicy[] = [];
  for (const item of updated) {
    if (!isReassignedPolicy(item) || !known.has(item.id) || seen.has(item.id)) {
      throw new ControlScopeError();
    }
    seen.add(item.id);
    decodedUpdated.push({ id: item.id });
  }
  const decodedSkipped: SkippedPolicyOwner[] = [];
  for (const item of skipped) {
    if (!isSkippedPolicyOwner(item) || !known.has(item.id) || seen.has(item.id)) {
      throw new ControlScopeError();
    }
    seen.add(item.id);
    decodedSkipped.push({ id: item.id, reason: item.reason });
  }
  return { access, updated: decodedUpdated, skipped: decodedSkipped };
}

export async function reassignPolicyOwners(
  access: WorkspaceAccess,
  policyIds: readonly string[],
  ownerMemberId: string,
  requestId: string,
  signal: AbortSignal,
): Promise<BulkPolicyOwnerOutcome> {
  const body: BulkReassignPolicyOwner = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    policyIds: [...policyIds],
    ownerMemberId,
  };
  const { payload, status } = await requestControlResponse(`${policiesPath}/reassign-owner`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  return decodeBulkPolicyOwnerOutcome(payload, access, policyIds);
}

export function listPolicyRevisions(access: WorkspaceAccess, id: string, before: string | null, signal: AbortSignal) {
  return listProgramRecords(`${policiesPath}/${encodeURIComponent(id)}/revisions`, "revisions", (value) => {
    const revision = decodeRevision(value, id);
    return { ...revision, id: String(revision.revision) };
  }, access, before, signal);
}

export function knownPublication(revision: PolicyRevision | null): KnownPublication | undefined {
  if (revision?.publication) return { revision: revision.revision, publishedAt: revision.publication.publishedAt, exact: revision };
  return undefined;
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
    throw new Error(translate("policies.theLatestPublicationCouldNotBeConfirmed"));
  }
  if (receipt) {
    const publication = knownPublication(receipt);
    if (receipt.policyId !== id) throw new ControlScopeError();
    if (currentRevision.revision < receipt.revision
      || (currentRevision.revision === receipt.revision && (!sameRevision(receipt, currentRevision)
        || (receipt.review && !sameReview(receipt, currentRevision)) || (receipt.publication && !samePublication(receipt, currentRevision))))
      || (publication && !retainsPublication(publication, lastPublishedRevision))) {
      throw new Error(translate("policies.theSavedRevisionCouldNotBeConfirmed"));
    }
  }
  return { access, policy, currentRevision, lastPublishedRevision, inForceRevision };
}

/** The text a write sends. A policy in one language sends what it always did; going back to one text is said on its own. */
function revisedText(base: PolicyRevision | undefined, { title, content, secondText, textsMatch }: PolicyDraft) {
  return {
    title,
    content,
    ...(secondText ? { secondText } : {}),
    ...(base?.secondText && !secondText ? { removeSecondText: true } : {}),
    ...(base && secondText && textsMatch !== undefined ? { textsMatch } : {}),
  };
}

export async function writePolicy(access: WorkspaceAccess, write: PolicyWrite, requestId: string, signal: AbortSignal) {
  const actor = { workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const base = write.kind === "create" ? undefined : write.base;
  const path = base ? `${policiesPath}/${encodeURIComponent(base.policyId)}/revisions` : policiesPath;
  let body: Create | Record<string, unknown> | Review | Publish | Submit;
  let endpoint = path;
  switch (write.kind) {
    case "create": body = { ...actor, ...revisedText(undefined, write.draft), ...(write.template ? { template: write.template } : {}), ...(write.onlyIfNew ? { onlyIfNew: true } : {}) }; break;
    case "edit_draft":
      body = {
        ...actor,
        ...revisedText(write.base, write.draft),
        ...(write.change ?? {}),
        expectedRevision: write.base.revision,
        inPlace: true,
        expectedDraftEdits: write.base.draftEdits,
      };
      break;
    case "revise":
      body = {
        ...actor,
        ...revisedText(write.base, write.draft),
        ...(write.change ?? {}),
        expectedRevision: write.base.revision,
      };
      break;
    case "submit":
      endpoint = `${path}/${write.base.revision}/submit`;
      body = { ...actor, expectedDraftEdits: write.base.draftEdits };
      break;
    case "review":
      endpoint = `${path}/${write.base.revision}/review`;
      body = { ...actor, ...write.review, expectedDraftEdits: write.base.draftEdits };
      break;
    case "publish":
      endpoint = `${path}/${write.base.revision}/publish`;
      body = {
        ...actor,
        ...(write.effectiveFrom ? { effectiveFrom: write.effectiveFrom } : {}),
        ...(write.nextReviewOn !== undefined ? { nextReviewOn: write.nextReviewOn } : {}),
      };
  }
  const { payload, status } = await requestControlResponse(endpoint, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const saved = decodeRevision(payload.revision, base?.policyId);
  if (write.kind === "edit_draft") {
    if (saved.revision !== write.base.revision || saved.createdByMemberId !== write.base.createdByMemberId || !sameDraft(write.draft, saved)) {
      throw new ControlScopeError();
    }
  } else if (write.kind === "create" || write.kind === "revise") {
    if (saved.revision !== (base?.revision ?? 0) + 1 || saved.createdByMemberId !== access.memberId || !sameDraft(write.draft, saved)
      || (status === 201 && stateOfRevision(saved) !== "draft")) throw new ControlScopeError();
  } else if (!sameRevision(write.base, saved)) {
    throw new ControlScopeError();
  } else if (write.kind === "submit") {
    if (saved.submission?.submittedByMemberId !== access.memberId) throw new ControlScopeError();
  } else if (write.kind === "review") {
    const vote = saved.participants?.find((p) => p.duty === "approver" && p.person.id === access.memberId);
    const decision = vote ?? saved.review;
    if (decision?.decision !== write.review.decision || decision.reason !== write.review.reason
      || (!vote && saved.review?.reviewedByMemberId !== access.memberId)
      || (write.review.effectiveFrom ? saved.publication?.effectiveFrom !== write.review.effectiveFrom : status === 201 && saved.publication !== null)) throw new ControlScopeError();
  } else if (
    !sameReview(write.base, saved)
    || (write.base.publication !== null
      ? !samePublication(write.base, saved)
      : saved.publication?.publishedByMemberId !== access.memberId)
    || (write.effectiveFrom && saved.publication?.effectiveFrom !== write.effectiveFrom)
  ) {
    throw new ControlScopeError();
  }
  return saved;
}

export async function comparePolicyRevisions(access: WorkspaceAccess, id: string, from: number, to: number, signal: AbortSignal) {
  const query = new URLSearchParams({ from: String(from), to: String(to) });
  const { payload, status } = await requestControlResponse(`${policiesPath}/${encodeURIComponent(id)}/comparison?${query}`, access, { signal });
  if (status !== 200) throw new ControlScopeError();
  const second = payload.secondTextChanges;
  return {
    changes: decodeTextChanges(payload.changes),
    ...(second === undefined || second === null ? {} : { secondTextChanges: decodeTextChanges(second) }),
  };
}

function decodeTextChanges(changes: unknown): PolicyComparison["changes"] {
  if (!Array.isArray(changes)) throw new ControlScopeError();
  return changes.map((value: unknown) => {
    const { kind, text } = record(value);
    if ((kind !== "unchanged" && kind !== "added" && kind !== "removed") || typeof text !== "string") throw new ControlScopeError();
    return { kind, text };
  });
}

/** The policy's current text beside the template text this release ships. Nothing is applied to the policy. */
export async function comparePolicyWithTemplate(access: WorkspaceAccess, id: string, signal: AbortSignal) {
  const { payload, status } = await requestControlResponse(`${policiesPath}/${encodeURIComponent(id)}/template-comparison`, access, { signal });
  if (status !== 200) throw new ControlScopeError();
  const template = decodeTemplateOrigin(payload.template);
  if (!template) throw new ControlScopeError();
  return { template, changes: decodeTextChanges(payload.changes) };
}

export function policyExportPath(revision: PolicyRevision) {
  return `${policiesPath}/${encodeURIComponent(revision.policyId)}/revisions/${revision.revision}/export`;
}

export function policyPdfPath(revision: PolicyRevision) {
  return `${policiesPath}/${encodeURIComponent(revision.policyId)}/revisions/${revision.revision}/pdf`;
}

/** The formats a revision downloads in. */
export type PolicyDownloadFormat = "markdown" | "pdf";

const DOWNLOADS: Record<PolicyDownloadFormat, { path: (revision: PolicyRevision) => string; fallback: string }> = {
  markdown: { path: policyExportPath, fallback: "policy.md" },
  pdf: { path: policyPdfPath, fallback: "policy.pdf" },
};

/** A revision as a Markdown or PDF file, read first so a failure is reported on the page instead of replacing it. */
export async function downloadPolicyRevision(
  revision: PolicyRevision,
  format: PolicyDownloadFormat,
  signal: AbortSignal,
  allowMissingCharacters = false,
): Promise<DownloadedExport> {
  const { path, fallback } = DOWNLOADS[format];
  const query = allowMissingCharacters ? `?${ALLOW_MISSING_CHARACTERS}` : "";
  const response = await fetch(path(revision) + query, { method: "GET", cache: "no-store", signal });
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  const blob = await response.blob();
  return { blob, filename: parseContentDispositionFilename(response.headers.get("content-disposition"), fallback) };
}

/** One PDF of every policy in force, each at its in-force revision. */
export const policiesInForcePdfPath = `${policiesPath}/in-force/pdf`;

/** What a batch does to the current revision of each selected policy: approve it, or put it in force today. */
export type PolicyBatchDecision =
  | { kind: "approve"; reason: string; effectiveFrom: string; singleOperator: boolean; expectedDraftEdits?: number }
  | { kind: "publish" };

/**
 * Approves or puts in force the current revision of one policy, with the same request and the same checks as the
 * policy record does one at a time. A single-operator approval is sent only for a revision the member wrote or edited.
 */
export async function decidePolicyRevision(
  access: WorkspaceAccess,
  policyId: string,
  revision: number,
  decision: PolicyBatchDecision,
  requestId: string,
  signal: AbortSignal,
): Promise<void> {
  const actor = { workspaceId: access.workspaceId, memberId: access.memberId, requestId };
  const path = `${policiesPath}/${encodeURIComponent(policyId)}/revisions/${revision}/${decision.kind === "approve" ? "review" : "publish"}`;
  const body: Review | Publish = decision.kind === "approve"
    ? {
      ...actor,
      decision: "approved",
      reason: decision.reason,
      effectiveFrom: decision.effectiveFrom,
      nextReviewOn: null,
      singleOperator: decision.singleOperator,
      expectedDraftEdits: decision.expectedDraftEdits,
    }
    : actor;
  const { payload, status } = await requestControlResponse(path, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const saved = decodeRevision(payload.revision, policyId);
  if (saved.revision !== revision) throw new ControlScopeError();
}

/**
 * Reads one Markdown or Word file into a new policy draft; a PDF comes as the Markdown read from it. The server titles
 * the draft by its first heading, or else by the file name, and answers the draft it saved.
 */
export async function importPolicyFile(
  access: WorkspaceAccess,
  file: File,
  requestId: string,
  signal: AbortSignal,
): Promise<{ draft: PolicyRevision; /** The pictures of a Word file that its draft does not hold. */ picturesLeftOut: number }> {
  const body: ImportPolicy = {
    workspaceId: access.workspaceId,
    memberId: access.memberId,
    requestId,
    fileName: file.name,
    fileContent: await base64Of(file),
  };
  const { payload, status } = await requestControlResponse(`${policiesPath}/import`, access, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal,
  });
  if (status !== 200 && status !== 201) throw new ControlScopeError();
  const saved = decodeRevision(payload.revision);
  if (saved.revision !== 1 || saved.createdByMemberId !== access.memberId) throw new ControlScopeError();
  return { draft: saved, picturesLeftOut: Number(payload.picturesLeftOut) || 0 };
}

async function base64Of(file: Blob): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let start = 0; start < bytes.length; start += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(start, start + 0x8000));
  }
  return btoa(binary);
}

/** One PDF of every policy in force, or `undefined` when no policy is in force yet. */
export async function downloadPoliciesInForce(
  signal: AbortSignal,
  allowMissingCharacters = false,
): Promise<DownloadedExport | undefined> {
  const query = allowMissingCharacters ? `?${ALLOW_MISSING_CHARACTERS}` : "";
  const response = await fetch(policiesInForcePdfPath + query, { method: "GET", cache: "no-store", signal });
  if (response.status === 409) return undefined;
  if (!response.ok) throw await readApiError(response, { includePayload: true });
  const blob = await response.blob();
  return {
    blob,
    filename: parseContentDispositionFilename(response.headers.get("content-disposition"), "policies-in-force.pdf"),
  };
}

const SHA256_PATTERN = /^sha256:[0-9a-f]{64}$/;

function isDigest(value: unknown): value is string {
  return typeof value === "string" && SHA256_PATTERN.test(value);
}

function isSourceKind(value: unknown): value is PolicyRosterSourceKind {
  return value === "group" || value === "direct";
}

function isRosterPersonId(value: unknown): value is string {
  return (
    isProgramRecordId(value) ||
    (typeof value === "string" &&
      value.startsWith("member:") &&
      isValidMemberId(value.slice("member:".length)))
  );
}

export function decodeRosterCounts(value: unknown): PolicyRosterCounts {
  const raw = record(value);
  const { acknowledged, excluded, notRequired, overdue, pending, requiredTotal, total } = raw;
  if (
    !isNonNegativeSafeInteger(acknowledged) ||
    !isNonNegativeSafeInteger(excluded) ||
    !isNonNegativeSafeInteger(notRequired) ||
    !isNonNegativeSafeInteger(overdue) ||
    !isNonNegativeSafeInteger(pending) ||
    !isNonNegativeSafeInteger(requiredTotal) ||
    !isNonNegativeSafeInteger(total)
  ) {
    throw new ControlScopeError();
  }
  return { acknowledged, excluded, notRequired, overdue, pending, requiredTotal, total };
}

function decodeApprovalRecord(value: unknown): PolicyApprovalRecord {
  const raw = record(value);
  const {
    decision,
    reason,
    reviewedAt,
    reviewedByMemberId,
    reviewedBy,
    singleOperator,
    publishedAt,
    publishedByMemberId,
    publishedBy,
    approvalRecorded,
  } = raw;
  if (
    (decision !== "approved" && decision !== "changes_requested") ||
    typeof reason !== "string" ||
    !isTimestamp(reviewedAt) ||
    !isValidMemberId(reviewedByMemberId) ||
    typeof singleOperator !== "boolean" ||
    (publishedAt !== null && !isTimestamp(publishedAt)) ||
    (publishedByMemberId !== null && !isValidMemberId(publishedByMemberId)) ||
    typeof approvalRecorded !== "boolean"
  ) {
    throw new ControlScopeError();
  }
  const decodedReviewer = personOf(reviewedBy, reviewedByMemberId);
  if (!decodedReviewer) throw new ControlScopeError();
  const decodedPublisher =
    publishedByMemberId === null
      ? (publishedBy === null || publishedBy === undefined ? null : undefined)
      : personOf(publishedBy, publishedByMemberId);
  if (decodedPublisher === undefined) throw new ControlScopeError();
  return {
    decision,
    reason,
    reviewedAt,
    reviewedByMemberId,
    reviewedBy: decodedReviewer,
    singleOperator,
    publishedAt,
    publishedByMemberId,
    publishedBy: decodedPublisher,
    approvalRecorded,
  };
}

function decodeTimelineVersion(value: unknown): PolicyTimelineVersion {
  const raw = record(value);
  const {
    revision,
    title,
    state,
    change,
    revisionDigest,
    effectiveFrom,
    supersededOn,
    inForceForQuery,
    approval,
  } = raw;
  if (
    !isRevisionNumber(revision) ||
    !validTitle(title) ||
    !knownState(state) ||
    !isDigest(revisionDigest) ||
    !optionalDate(effectiveFrom) ||
    !optionalDate(supersededOn) ||
    typeof inForceForQuery !== "boolean"
  ) {
    throw new ControlScopeError();
  }
  let decodedChange: PolicyTimelineVersion["change"] = null;
  if (change !== null) {
    const changeRaw = record(change);
    if ((changeRaw.class !== "material" && changeRaw.class !== "minor") || !isNullableString(changeRaw.reason)) {
      throw new ControlScopeError();
    }
    decodedChange = { class: changeRaw.class, reason: changeRaw.reason };
  }
  return {
    revision,
    title,
    state,
    change: decodedChange,
    revisionDigest,
    effectiveFrom,
    supersededOn,
    inForceForQuery,
    approval: approval === null ? null : decodeApprovalRecord(approval),
  };
}

export async function readPolicyTimeline(
  access: WorkspaceAccess,
  policyId: string,
  query: { asOf?: string; from?: string; to?: string },
  signal: AbortSignal,
): Promise<PolicyTimelineResponse> {
  const params = new URLSearchParams();
  if (query.asOf) params.set("asOf", query.asOf);
  if (query.from) params.set("from", query.from);
  if (query.to) params.set("to", query.to);
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(
    `${policiesPath}/${encodeURIComponent(policyId)}/timeline${suffix}`,
    access,
    { signal },
  );
  if (status !== 200 || payload.policyId !== policyId || !Array.isArray(payload.versions) || !Array.isArray(payload.inForceRevisions)) {
    throw new ControlScopeError();
  }
  const queryEcho = record(payload.query);
  if (!optionalDate(queryEcho.asOf) || !optionalDate(queryEcho.from) || !optionalDate(queryEcho.to)) {
    throw new ControlScopeError();
  }
  const inForceRevisions = payload.inForceRevisions.map((item) => {
    if (!isRevisionNumber(item)) throw new ControlScopeError();
    return item;
  });
  return {
    access,
    policyId,
    query: { asOf: queryEcho.asOf, from: queryEcho.from, to: queryEcho.to },
    inForceRevisions,
    versions: payload.versions.map(decodeTimelineVersion),
  };
}

function decodeRosterRow(value: unknown): PolicyRosterRow {
  const raw = record(value);
  const {
    personId,
    memberId,
    displayName,
    email,
    sourceKind,
    sourceGroupName,
    addedAt,
    dueOn,
    state,
    acknowledgedAt,
    revisionDigest,
    reason,
    acknowledgedLanguage,
  } = raw;
  if (
    !isRosterPersonId(personId) ||
    (memberId !== null && !isValidMemberId(memberId)) ||
    typeof displayName !== "string" ||
    !displayName.trim() ||
    !isNullableString(email) ||
    !isSourceKind(sourceKind) ||
    !isNullableString(sourceGroupName) ||
    !isTimestamp(addedAt) ||
    !optionalDate(dueOn) ||
    !isPolicyRecipientState(state) ||
    (acknowledgedAt !== null && !isTimestamp(acknowledgedAt)) ||
    (revisionDigest !== null && !isDigest(revisionDigest)) ||
    !isNullableString(reason) ||
    (acknowledgedLanguage !== undefined && acknowledgedLanguage !== null && !isPolicyLanguage(acknowledgedLanguage))
  ) {
    throw new ControlScopeError();
  }
  return {
    personId,
    memberId,
    displayName,
    email,
    sourceKind,
    sourceGroupName,
    addedAt,
    dueOn,
    state,
    acknowledgedAt,
    revisionDigest,
    reason,
    ...(acknowledgedLanguage ? { acknowledgedLanguage } : {}),
  };
}

export async function readPolicyRevisionRoster(
  access: WorkspaceAccess,
  policyId: string,
  revision: number,
  options: { asOf?: string; roundId?: string },
  signal: AbortSignal,
): Promise<PolicyRosterResponse> {
  const params = new URLSearchParams();
  if (options.asOf) params.set("asOf", options.asOf);
  if (options.roundId) params.set("roundId", options.roundId);
  const suffix = params.toString() ? `?${params}` : "";
  const { payload, status } = await requestControlResponse(
    `${policiesPath}/${encodeURIComponent(policyId)}/revisions/${revision}/roster${suffix}`,
    access,
    { signal },
  );
  if (
    status !== 200 ||
    payload.policyId !== policyId ||
    payload.revision !== revision ||
    !validTitle(payload.policyTitle) ||
    !isDigest(payload.revisionDigest) ||
    !isDigest(payload.rosterDigest) ||
    !isControlDate(payload.effectiveFrom) ||
    !optionalDate(payload.supersededOn) ||
    !isControlDate(payload.asOfOn) ||
    (payload.roundId !== null && !isProgramRecordId(payload.roundId)) ||
    !optionalRevision(payload.roundNumber) ||
    !Array.isArray(payload.rows)
  ) {
    throw new ControlScopeError();
  }
  return {
    access,
    policyId,
    policyTitle: payload.policyTitle,
    revision,
    revisionDigest: payload.revisionDigest,
    rosterDigest: payload.rosterDigest,
    effectiveFrom: payload.effectiveFrom,
    supersededOn: payload.supersededOn,
    asOfOn: payload.asOfOn,
    roundId: payload.roundId,
    roundNumber: payload.roundNumber,
    counts: decodeRosterCounts(payload.counts),
    rows: payload.rows.map(decodeRosterRow),
  };
}

export function parseContentDispositionFilename(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const quoted = /filename="([^"]+)"/.exec(header);
  if (quoted?.[1]) return quoted[1];
  const bare = /filename=([^;\s]+)/.exec(header);
  if (bare?.[1]) return bare[1];
  return fallback;
}

export async function exportPolicyRevisionRoster(
  access: WorkspaceAccess,
  policyId: string,
  revision: number,
  options: { format: "csv" | "json"; asOf?: string; roundId?: string },
  signal: AbortSignal,
): Promise<DownloadedExport> {
  if (access.role !== "operator") throw new ControlScopeError();
  const params = new URLSearchParams({ format: options.format });
  if (options.asOf) params.set("asOf", options.asOf);
  if (options.roundId) params.set("roundId", options.roundId);
  if (options.format === "csv") params.set("separator", csvSeparator());
  const response = await fetch(
    `${policiesPath}/${encodeURIComponent(policyId)}/revisions/${revision}/roster/export?${params}`,
    { method: "GET", cache: "no-store", signal },
  );
  if (!response.ok) {
    throw await readApiError(response, { includePayload: true });
  }
  const blob = await response.blob();
  const fallback = `policy-${policyId}-r${revision}-roster-${options.asOf ?? "latest"}.${options.format}`;
  return {
    blob,
    filename: parseContentDispositionFilename(response.headers.get("content-disposition"), fallback),
  };
}
