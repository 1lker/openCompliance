import { INVENTORY_PROVIDERS } from "../connectors/transport";
import type { WorkspaceAccess } from "../api";
import { isControlDate, requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isPersonOf } from "../people/personRecord";
import { isNonBlankString, isNonNegativeSafeInteger, isOneOf, isRecord, isTimestamp } from "../shared/decoders";

export type AccessReview = components["schemas"]["AccessReview"];
export type AccessReviewAccount = components["schemas"]["AccessReviewAccount"];
export type AccessReviewServiceAccount = components["schemas"]["AccessReviewServiceAccount"];
export type AccessReviewStatus = components["schemas"]["AccessReviewStatus"];
export type AccessReviewSource = components["schemas"]["AccessReviewSource"];
export type AccessDecision = components["schemas"]["AccessDecision"];
export type AccessReviewAccountState = components["schemas"]["AccessReviewAccountState"];
export type PastedAccount = components["schemas"]["PastedAccount"];
export type AccessReviewSchedule = components["schemas"]["AccessReviewSchedule"];
export type EvidenceInterval = components["schemas"]["EvidenceInterval"];
type AccessReviewEvidence = components["schemas"]["AccessReviewEvidence"];
type AccessReviewFormerManager = components["schemas"]["AccessReviewFormerManager"];
type AccessReviewControl = components["schemas"]["AccessReviewControl"];
type StartBody = components["schemas"]["StartAccessReview"];
type DecisionBody = components["schemas"]["RecordAccessDecision"];
type RemovalBody = components["schemas"]["RecordAccessRemoval"];

export type AccessReviewPage = { items: AccessReview[]; nextBefore: string | null };
export type AccessReviewDetail = {
  review: AccessReview;
  accounts: AccessReviewAccount[];
  /** When the newest decision on these accounts was recorded; it names the state a signer read. */
  latestDecisionAt: string | null;
  /** Whether `accounts` is the whole list, not only the part the viewer reviews. */
  allAccounts: boolean;
  canDecide: boolean;
  canSignOff: boolean;
  signsAsParticipant: boolean;
  lacksSigner: boolean;
  /** It lacks a signer only until somebody else decides the accounts with `decideAgain` again. */
  needsOtherDecision: boolean;
  /** Everybody who may still sign the open review off took part in it. */
  participantSigns: boolean;
  /** The members who may sign the open review off; empty for a reader of only a part of it. */
  nextSigners: components["schemas"]["PersonRef"][];
  /** The people list is missing, incomplete or too old to name every leaver; only told to those who read it. */
  leaversUnread: boolean;
  /** Program managers who could have signed instead of somebody who took part, but lost the role while it was open. */
  formerManagers: AccessReviewFormerManager[];
  /** Where program management added the signed-off review as evidence, and the control to offer first. */
  evidence: AccessReviewEvidence | null;
  suggestedControl: AccessReviewControl | null;
};
export type NewAccessReview = Omit<StartBody, "workspaceId" | "memberId" | "requestId">;

const reviewsPath = "/api/access-reviews";
const STATUSES = ["in_review", "completed"] as const satisfies readonly AccessReviewStatus[];
const SOURCES = ["workspace_members", "pasted_list", "csv", "connected"] as const satisfies readonly AccessReviewSource[];
const DECISIONS = ["keep", "change", "revoke"] as const satisfies readonly AccessDecision[];
const DEPARTURES = ["left", "last_day_passed", "leaving"] as const satisfies readonly components["schemas"]["AccessReviewDepartureState"][];
const ACCOUNT_STATES = ["to_decide", "kept", "changed", "removal_open", "removed"] as const satisfies readonly AccessReviewAccountState[];

export const INTERVALS = ["monthly", "quarterly", "half_yearly", "yearly"] as const satisfies readonly EvidenceInterval[];

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isPerson(value: unknown): value is components["schemas"]["PersonRef"] {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isOptional<T>(value: unknown, check: (item: unknown) => item is T): boolean {
  return value === undefined || value === null || check(value);
}

function isOptionalPerson(value: unknown): boolean {
  return value === undefined || value === null || isPerson(value);
}

function isSystemReviewers(value: unknown): value is AccessReview["systemReviewers"] {
  return Array.isArray(value) && value.every((item) => isRecord(item) && isNonBlankString(item.provider) && isPerson(item.reviewer));
}

function isRepeat(value: unknown): value is NonNullable<AccessReview["repeat"]> {
  return isRecord(value) && isOneOf(INTERVALS, value.interval) && isControlDate(value.nextOn);
}

function isAccessReview(value: unknown): value is AccessReview {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.systemName)
    && isOneOf(SOURCES, value.source) && isOptional(value.sourceNote, isNonBlankString)
    && (value.source !== "workspace_members") === isNonBlankString(value.sourceNote)
    && isTimestamp(value.asOf) && isControlDate(value.dueOn)
    && isPerson(value.reviewer) && isPerson(value.startedBy)
    && isOneOf(STATUSES, value.status)
    && isOptionalPerson(value.signedOffBy) && isOptional(value.signedOffAt, isTimestamp)
    && typeof value.signerTookPart === "boolean"
    && (value.status === "completed") === isTimestamp(value.signedOffAt)
    && isNonNegativeSafeInteger(value.accountCount) && isNonNegativeSafeInteger(value.decidedCount)
    && isNonNegativeSafeInteger(value.openChangeCount) && value.openChangeCount <= value.decidedCount
    && isNonNegativeSafeInteger(value.revokedCount) && isNonNegativeSafeInteger(value.openRemovalCount)
    && value.decidedCount <= value.accountCount && value.revokedCount <= value.decidedCount
    && value.openRemovalCount <= value.revokedCount && typeof value.overdue === "boolean"
    && isSystemReviewers(value.systemReviewers) && isOptional(value.repeat, isRepeat);
}

const GRANT_KINDS = ["control", "request", "rule"] as const;

function isServiceGrant(value: unknown): boolean {
  return isRecord(value) && isOneOf(GRANT_KINDS, value.kind) && isNonBlankString(value.id) && typeof value.title === "string";
}

/** A service account frozen in a members review: who created it, who answered for it then, and its access. */
function isServiceAccount(value: unknown): value is AccessReviewServiceAccount {
  return isRecord(value) && isId(value.id) && isPerson(value.createdBy) && isPerson(value.responsible)
    && typeof value.responsibleActive === "boolean" && isTimestamp(value.createdAt)
    && isOptional(value.lastRotatedAt, isTimestamp)
    && Array.isArray(value.scopes) && value.scopes.every(isNonBlankString)
    && Array.isArray(value.grants) && value.grants.every(isServiceGrant);
}

function isEarlierDecision(value: unknown): boolean {
  return isRecord(value) && isOneOf(DECISIONS, value.decision) && isOptional(value.reason, isNonBlankString)
    && isPerson(value.decidedBy) && isTimestamp(value.decidedAt) && isOptional(value.departure, isDeparture);
}

function isDeparture(value: unknown): value is NonNullable<AccessReviewAccount["departure"]> {
  return isRecord(value) && isOneOf(DEPARTURES, value.state) && isOptional(value.lastDay, isControlDate)
    && typeof value.hrActive === "boolean";
}

function isAccessReviewAccount(value: unknown): value is AccessReviewAccount {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.account)
    && isOptional(value.displayName, isNonBlankString) && isOptional(value.role, isNonBlankString)
    && isOptional(value.provider, isNonBlankString) && isOptional(value.email, isNonBlankString)
    && isOptional(value.fetchedAt, isTimestamp) && isOptional(value.lastActivity, isTimestamp)
    && (value.mfa == null || typeof value.mfa === "boolean")
    && (value.groups == null || (Array.isArray(value.groups) && value.groups.every(isNonBlankString)))
    && typeof value.isMember === "boolean" && isOneOf(ACCOUNT_STATES, value.state)
    && (value.decision === undefined || value.decision === null || isOneOf(DECISIONS, value.decision))
    && isOptional(value.reason, isNonBlankString) && isOptionalPerson(value.decidedBy)
    && isOptional(value.decidedAt, isTimestamp)
    && Array.isArray(value.earlierDecisions) && value.earlierDecisions.every(isEarlierDecision)
    && isOptional(value.removedOn, isControlDate) && isOptional(value.changedOn, isControlDate) && isOptional(value.changeReference, isNonBlankString)
    && isOptionalPerson(value.changeRecordedBy) && isOptional(value.changeRecordedAt, isTimestamp)
    && (value.changedOn == null || value.decision === "change")
    && isOptional(value.removalReference, isNonBlankString) && isOptionalPerson(value.removalRecordedBy)
    && isOptional(value.removalRecordedAt, isTimestamp) && typeof value.own === "boolean" && typeof value.decideAgain === "boolean"
    && isOptional(value.departure, isDeparture)
    && (value.serviceAccount == null || (isServiceAccount(value.serviceAccount) && !value.isMember && value.provider == null))
    && (value.state === "to_decide") === (value.decision == null)
    && (value.state === "changed") === (value.decision === "change")
    && (value.state === "kept") === (value.decision === "keep")
    && (value.state === "removed") === isControlDate(value.removedOn);
}

function isControl(value: unknown): value is AccessReviewControl {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.title);
}

function isFormerManager(value: unknown): value is AccessReviewFormerManager {
  return isRecord(value) && isPerson(value.person) && isTimestamp(value.endedAt);
}

function isEvidence(value: unknown): value is AccessReviewEvidence {
  return isRecord(value) && isId(value.documentId) && Array.isArray(value.controls) && value.controls.every(isControl);
}

function decodeDetail(payload: Record<string, unknown>): AccessReviewDetail {
  const { review, accounts, latestDecisionAt, allAccounts, canDecide, canSignOff, signsAsParticipant, lacksSigner, needsOtherDecision,
    participantSigns, nextSigners, leaversUnread, formerManagers, evidence, suggestedControl } = payload;
  if (!isAccessReview(review) || !Array.isArray(accounts) || !accounts.every(isAccessReviewAccount)
    || !(latestDecisionAt === null || isTimestamp(latestDecisionAt))
    || typeof allAccounts !== "boolean" || typeof canDecide !== "boolean" || typeof canSignOff !== "boolean" || typeof signsAsParticipant !== "boolean"
    || typeof lacksSigner !== "boolean" || typeof needsOtherDecision !== "boolean" || typeof participantSigns !== "boolean"
    || !Array.isArray(nextSigners) || !nextSigners.every(isPerson)
    || typeof leaversUnread !== "boolean"
    || !Array.isArray(formerManagers) || !formerManagers.every(isFormerManager)
    || (evidence !== null && !isEvidence(evidence)) || (suggestedControl !== null && !isControl(suggestedControl))) {
    throw new Error("Invalid access review");
  }
  return { review, accounts, latestDecisionAt, allAccounts, canDecide, canSignOff, signsAsParticipant, lacksSigner, needsOtherDecision,
    participantSigns, nextSigners, leaversUnread, formerManagers, evidence, suggestedControl };
}

type System = components["schemas"]["AccountSource"];

const ACCOUNT_PROVIDERS = [...INVENTORY_PROVIDERS, "slack"] as const;

function isSystem(value: unknown): value is System {
  return isRecord(value) && isOneOf(ACCOUNT_PROVIDERS, value.provider)
    && typeof value.expired === "boolean"
    && (value.collectedAt === null || isTimestamp(value.collectedAt))
    && (value.expiresAt === null ? !value.expired : value.collectedAt !== null && isTimestamp(value.expiresAt))
    && isOneOf(["healthy", "unchecked", "degraded", "failing"], value.health)
    && (value.coverage === null || value.coverage === "complete" || value.coverage === "incomplete");
}

export async function availableSystems(access: WorkspaceAccess, signal: AbortSignal): Promise<System[]> {
  const { systems } = await requestControlPayload(`${reviewsPath}/sources`, access, { signal });
  if (!Array.isArray(systems) || !systems.every(isSystem)
    || new Set(systems.map((item) => item.provider)).size !== systems.length) throw new Error("Invalid account sources");
  return systems;
}

export async function listAccessReviews(access: WorkspaceAccess, status: AccessReviewStatus, before: string | null,
  signal: AbortSignal): Promise<AccessReviewPage> {
  const query = new URLSearchParams({ status });
  if (before) query.set("before", before);
  const { reviews, nextBefore } = await requestControlPayload(`${reviewsPath}?${query}`, access, { signal });
  if (!Array.isArray(reviews) || !reviews.every(isAccessReview) || (nextBefore !== null && !isId(nextBefore))) {
    throw new Error("Invalid access review page");
  }
  return { items: reviews, nextBefore };
}

export async function readAccessReview(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<AccessReviewDetail> {
  const payload = await requestControlPayload(`${reviewsPath}/${encodeURIComponent(id)}`, access, { signal });
  return decodeDetail(payload);
}

async function post(access: WorkspaceAccess, path: string, body: object, signal: AbortSignal) {
  const payload = await requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
    signal,
  });
  return decodeDetail(payload);
}

export function startAccessReview(access: WorkspaceAccess, input: NewAccessReview, requestId: string,
  signal: AbortSignal): Promise<AccessReviewDetail> {
  return post(access, reviewsPath, { ...input, requestId }, signal);
}

export function recordAccessDecision(access: WorkspaceAccess, reviewId: string,
  input: Omit<DecisionBody, "workspaceId" | "memberId">, signal: AbortSignal): Promise<AccessReviewDetail> {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/decisions`, input, signal);
}

/** Keeps every account named, or none of them when one cannot be kept. */
export function keepAccessAccounts(access: WorkspaceAccess, reviewId: string, accountIds: string[], signal: AbortSignal): Promise<AccessReviewDetail> {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/decisions/keep`, { accountIds }, signal);
}

/** Records one decision and one reason on every account named, or on none of them when one cannot take it. */
export function decideAccessAccounts(access: WorkspaceAccess, reviewId: string,
  input: Omit<components["schemas"]["DecideAccessAccounts"], "workspaceId" | "memberId">, signal: AbortSignal): Promise<AccessReviewDetail> {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/decisions/several`, input, signal);
}

export function recordAccessRemoval(access: WorkspaceAccess, reviewId: string,
  input: Omit<RemovalBody, "workspaceId" | "memberId">, signal: AbortSignal): Promise<AccessReviewDetail> {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/removals`, input, signal);
}

export function recordAccessChange(access: WorkspaceAccess, reviewId: string,
  input: Omit<components["schemas"]["RecordAccessChange"], "workspaceId" | "memberId">, signal: AbortSignal) {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/changes`, input, signal);
}

export function exportAccessReview(access: WorkspaceAccess, reviewId: string, signal: AbortSignal) {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/export`, {}, signal);
}

export function signOffAccessReview(access: WorkspaceAccess, reviewId: string, confirmedKeepIds: string[],
  expectedLatestDecisionAt: string | null, signal: AbortSignal): Promise<AccessReviewDetail> {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/sign-off`, { confirmedKeepIds, expectedLatestDecisionAt }, signal);
}

/** Stores the signed-off review as a document, once, and pins it to the control. */
export function addAccessReviewEvidence(access: WorkspaceAccess, reviewId: string, controlId: string, signal: AbortSignal): Promise<AccessReviewDetail> {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/evidence`, { controlId }, signal);
}

const schedulesPath = `${reviewsPath}/schedules`;

function isSchedule(value: unknown): value is AccessReviewSchedule {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.systemName)
    && isOneOf(["workspace_members", "connected"], value.source)
    && Array.isArray(value.providers) && value.providers.every(isNonBlankString)
    && isPerson(value.reviewer) && isSystemReviewers(value.systemReviewers)
    && isOneOf(INTERVALS, value.interval) && isControlDate(value.nextOn) && isNonNegativeSafeInteger(value.dueDays)
    && typeof value.failed === "boolean" && Array.isArray(value.failedProviders) && value.failedProviders.every(isNonBlankString);
}

function decodeSchedules({ schedules }: Record<string, unknown>): AccessReviewSchedule[] {
  if (!Array.isArray(schedules) || !schedules.every(isSchedule)) throw new Error("Invalid access review schedules");
  return schedules;
}

/** The access reviews that repeat, the next to start first. */
export async function listAccessReviewSchedules(access: WorkspaceAccess, signal: AbortSignal): Promise<AccessReviewSchedule[]> {
  return decodeSchedules(await requestControlPayload(schedulesPath, access, { signal }));
}

/** Stops a review from repeating and answers with the ones that still do. */
export async function stopAccessReviewSchedule(access: WorkspaceAccess, id: string, signal: AbortSignal): Promise<AccessReviewSchedule[]> {
  return decodeSchedules(await requestControlPayload(`${schedulesPath}/${encodeURIComponent(id)}/stop`, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
    signal,
  }));
}

/**
 * Reads pasted lines as accounts: one per line, `account, name, role`, the name and role optional.
 * Blank lines are skipped. A line whose account repeats an earlier one, ignoring case, is a problem.
 */
export function parsePastedAccounts(text: string): { accounts: PastedAccount[]; lines: number[]; repeated: string | null } {
  const accounts: PastedAccount[] = [];
  /** The pasted line (1-based) each account came from, so a problem can name its row. */
  const lines: number[] = [];
  const seen = new Set<string>();
  let repeated: string | null = null;
  for (const [index, line] of text.split(/\r?\n/).entries()) {
    if (line.trim() === "") continue;
    const [account = "", displayName = "", ...role] = line.split(",").map((part) => part.trim());
    if (account === "") continue;
    const key = account.toLowerCase();
    if (seen.has(key)) {
      repeated ??= account;
      continue;
    }
    seen.add(key);
    const roleText = role.join(", ").trim();
    accounts.push({
      account,
      ...(displayName ? { displayName } : {}),
      ...(roleText ? { role: roleText } : {}),
    });
    lines.push(index + 1);
  }
  return { accounts, lines, repeated };
}
