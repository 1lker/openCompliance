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
type StartBody = components["schemas"]["StartAccessReview"];
type DecisionBody = components["schemas"]["RecordAccessDecision"];
type RemovalBody = components["schemas"]["RecordAccessRemoval"];

export type AccessReviewPage = { items: AccessReview[]; nextBefore: string | null };
export type AccessReviewDetail = {
  review: AccessReview;
  accounts: AccessReviewAccount[];
  canDecide: boolean;
  canSignOff: boolean;
};
export type NewAccessReview = Omit<StartBody, "workspaceId" | "memberId" | "requestId">;

const reviewsPath = "/api/access-reviews";
const STATUSES = ["in_review", "completed"] as const satisfies readonly AccessReviewStatus[];
const SOURCES = ["workspace_members", "pasted_list", "csv", "connected"] as const satisfies readonly AccessReviewSource[];
const DECISIONS = ["keep", "change", "revoke"] as const satisfies readonly AccessDecision[];
const ACCOUNT_STATES = ["to_decide", "kept", "changed", "removal_open", "removed"] as const satisfies readonly AccessReviewAccountState[];

function isId(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,18}$/.test(value);
}

function isPerson(value: unknown) {
  return isRecord(value) && typeof value.id === "string" && isPersonOf(value, value.id);
}

function isOptional<T>(value: unknown, check: (item: unknown) => item is T): boolean {
  return value === undefined || value === null || check(value);
}

function isOptionalPerson(value: unknown): boolean {
  return value === undefined || value === null || isPerson(value);
}

function isAccessReview(value: unknown): value is AccessReview {
  return isRecord(value) && isId(value.id) && isNonBlankString(value.systemName)
    && isOneOf(SOURCES, value.source) && isOptional(value.sourceNote, isNonBlankString)
    && (value.source !== "workspace_members") === isNonBlankString(value.sourceNote)
    && isTimestamp(value.asOf) && isControlDate(value.dueOn)
    && isPerson(value.reviewer) && isPerson(value.startedBy)
    && isOneOf(STATUSES, value.status)
    && isOptionalPerson(value.signedOffBy) && isOptional(value.signedOffAt, isTimestamp)
    && (value.status === "completed") === isTimestamp(value.signedOffAt)
    && isNonNegativeSafeInteger(value.accountCount) && isNonNegativeSafeInteger(value.decidedCount)
    && isNonNegativeSafeInteger(value.openChangeCount) && value.openChangeCount <= value.decidedCount
    && isNonNegativeSafeInteger(value.revokedCount) && isNonNegativeSafeInteger(value.openRemovalCount)
    && value.decidedCount <= value.accountCount && value.revokedCount <= value.decidedCount
    && value.openRemovalCount <= value.revokedCount && typeof value.overdue === "boolean";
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
    && isOptional(value.decidedAt, isTimestamp) && isOptional(value.removedOn, isControlDate)
    && isOptional(value.changedOn, isControlDate) && isOptional(value.changeReference, isNonBlankString)
    && isOptionalPerson(value.changeRecordedBy) && isOptional(value.changeRecordedAt, isTimestamp)
    && (value.changedOn == null || value.decision === "change")
    && isOptional(value.removalReference, isNonBlankString) && isOptionalPerson(value.removalRecordedBy)
    && isOptional(value.removalRecordedAt, isTimestamp) && typeof value.own === "boolean"
    && (value.serviceAccount == null || (isServiceAccount(value.serviceAccount) && !value.isMember && value.provider == null))
    && (value.state === "to_decide") === (value.decision == null)
    && (value.state === "changed") === (value.decision === "change")
    && (value.state === "kept") === (value.decision === "keep")
    && (value.state === "removed") === isControlDate(value.removedOn);
}

function decodeDetail(payload: Record<string, unknown>): AccessReviewDetail {
  const { review, accounts, canDecide, canSignOff } = payload;
  if (!isAccessReview(review) || !Array.isArray(accounts) || !accounts.every(isAccessReviewAccount)
    || typeof canDecide !== "boolean" || typeof canSignOff !== "boolean") {
    throw new Error("Invalid access review");
  }
  return { review, accounts, canDecide, canSignOff };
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

export function signOffAccessReview(access: WorkspaceAccess, reviewId: string, confirmedKeepIds: string[], signal: AbortSignal): Promise<AccessReviewDetail> {
  return post(access, `${reviewsPath}/${encodeURIComponent(reviewId)}/sign-off`, { confirmedKeepIds }, signal);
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
